/**
 * Host-side helpers for scanning the full registry dump.
 *
 * This module uses the GC and associative arrays, so it is not part of the
 * wasm build. The dump is read once and parsed in place: package facts contain
 * slices into the original text, and no per-package JSON DOM is created.
 */
module antispam.dump;

import std.file : exists, isDir, readText;
import std.path : buildPath;

import antispam.rules.author : AuthorContext, isActivePackage;
import antispam.rules.code : CodeStats;
import antispam.rules.dependencies : DepInfo, DepStats, analyzeDependencies;
import antispam.json_span;
import antispam.rules.package_info : PackageFacts, maxDependencies, parsePackage;
import antispam.rules.readme : ReadmeStats, analyzeReadme;
import antispam.repo : analyzeRepository;
import antispam.rules.scoring : Evaluation, RepoContext, ScoringConfig, scorePackage;
import antispam.text : Str, toLowerAscii;

private enum secondsPerDay = 86400L;
private enum recentWindowDays = 90L;

struct DumpData
{
    string raw;
    PackageFacts[] packages;
    long readmeBytes;
    size_t versionCount;
}

struct AuthorAggregate
{
    uint packageCount;
    uint activePackageCount;
    uint recentPackageCount;
    uint zeroDownloadPackages;
    long totalDownloads;
    long bestDownloads;
    long secondBestDownloads;
    long totalStars;
    uint firstPackageYear;
}

struct ScoredPackage
{
    PackageFacts facts;
    Evaluation evaluation;
    AuthorContext author;
    DepStats deps;
    ReadmeStats readme;
    CodeStats code;
}

private pure nothrow @nogc @trusted
string asString(Str s)
{
    // Package facts are slices of an immutable string read from disk.
    return cast(string) s;
}

private pure nothrow @nogc @safe
bool isActive(const ref PackageFacts p, long now)
{
    return isActivePackage(p.lastVersionUnix, now);
}

private pure nothrow @nogc @safe
bool isRecent(const ref PackageFacts p, long now)
{
    return p.firstVersionUnix > 0 &&
        p.firstVersionUnix >= now - recentWindowDays * secondsPerDay;
}

/// Current Unix time, host only.
long nowUnix() nothrow @nogc
{
    import core.stdc.time : time;
    return cast(long) time(null);
}

/**
 * Read and parse a dump file.
 *
 * The dump endpoint returns a JSON array. A wrapper object with a `packages`
 * array is also accepted for convenience.
 */
DumpData loadDump(string path)
{
    DumpData data;
    data.raw = readText(path);

    JsonSpan root;
    if (!parseRoot(data.raw, root))
        throw new Exception("Input is not valid JSON");

    Str array;
    if (root.isArray)
        array = root.raw;
    else if (root.isObject)
    {
        JsonSpan packages;
        if (!findField(root.raw, "packages", packages) || !packages.isArray)
            throw new Exception("Expected a package array or a 'packages' field");
        array = packages.raw;
    }
    else
        throw new Exception("Expected a JSON object or array");

    auto cursor = ArrayCursor(array);
    JsonSpan item;
    while (cursor.next(item))
    {
        PackageFacts facts;
        if (!parsePackage(item.raw, facts))
            continue;
        data.versionCount += facts.versionCount;
        data.readmeBytes += facts.readme.length;
        data.packages ~= facts;
    }

    return data;
}

private AuthorAggregate[string] aggregateAuthors(const PackageFacts[] packages,
    long now)
{
    AuthorAggregate[string] agg;

    foreach (ref p; packages)
    {
        string key = asString(p.owner);
        auto slot = key in agg;
        if (slot is null)
        {
            agg[key] = AuthorAggregate.init;
            slot = key in agg;
        }
        ref a = *slot;

        ++a.packageCount;
        if (isActive(p, now))
            ++a.activePackageCount;
        if (isRecent(p, now))
            ++a.recentPackageCount;
        if (p.downloadsTotal == 0)
            ++a.zeroDownloadPackages;

        a.totalDownloads += p.downloadsTotal;
        if (p.downloadsTotal >= a.bestDownloads)
        {
            a.secondBestDownloads = a.bestDownloads;
            a.bestDownloads = p.downloadsTotal;
        }
        else if (p.downloadsTotal > a.secondBestDownloads)
        {
            a.secondBestDownloads = p.downloadsTotal;
        }

        a.totalStars += p.stars > 0 ? p.stars : 0;
        if (a.firstPackageYear == 0 ||
            (p.firstVersionYear > 0 && p.firstVersionYear < a.firstPackageYear))
            a.firstPackageYear = p.firstVersionYear;
    }

    return agg;
}

/**
 * Case-folded lookup key for a package name. `analyzeDependencies` matches
 * dependency names with `ieq`, so the index has to be case-insensitive too or
 * a name that differs only in case reads as "unknown".
 */
private string depKey(Str name)
{
    auto lowered = new char[name.length];
    foreach (i, c; name)
        lowered[i] = toLowerAscii(c);
    return cast(string) lowered;
}

/// Map every package name to that package's own download count.
private long[string] buildDependencyIndex(const PackageFacts[] packages)
{
    long[string] downloads;

    foreach (ref p; packages)
    {
        if (p.name.length == 0)
            continue;
        string key = depKey(p.name);
        auto slot = key in downloads;
        if (slot is null)
            downloads[key] = p.downloadsTotal;
        else if (p.downloadsTotal > *slot)
            *slot = p.downloadsTotal;
    }

    return downloads;
}

private AuthorContext makeAuthorContext(const ref AuthorAggregate a,
    const ref PackageFacts p, long now)
{
    AuthorContext ctx;
    ctx.otherPackageCount = a.packageCount > 0 ? a.packageCount - 1 : 0;
    ctx.otherActivePackageCount = a.activePackageCount -
        (isActive(p, now) ? 1 : 0);
    ctx.otherRecentPackageCount = a.recentPackageCount -
        (isRecent(p, now) ? 1 : 0);
    ctx.otherZeroDownloadPackages = a.zeroDownloadPackages -
        (p.downloadsTotal == 0 ? 1 : 0);
    ctx.otherTotalDownloads = a.totalDownloads - p.downloadsTotal;
    ctx.otherBestDownloads = p.downloadsTotal >= a.bestDownloads
        ? a.secondBestDownloads : a.bestDownloads;
    ctx.otherTotalStars = a.totalStars - (p.stars > 0 ? p.stars : 0);
    ctx.firstPackageYear = a.firstPackageYear;
    return ctx;
}

private DepInfo[] dependencyContext(const ref PackageFacts p,
    ref DepInfo[maxDependencies] buffer, const ref long[string] index)
{
    size_t n = 0;
    foreach (i; 0 .. p.depCount)
    {
        if (n >= maxDependencies)
            break;
        string key = depKey(p.depNames[i]);
        auto slot = key in index;
        long downloads = slot is null ? 0 : *slot;
        buffer[n] = DepInfo(p.depNames[i], downloads);
        ++n;
    }
    return buffer[0 .. n];
}

unittest
{
    // A dependency's popularity must come from that dependency's own download
    // count. Indexing the downloads of the packages that depend on it instead
    // makes a popular dependency look unknown whenever its only dependent has
    // no downloads. Name lookup must also be case-insensitive, because
    // `analyzeDependencies` matches with `ieq`.
    import std.file : remove, tempDir, write;
    import std.path : buildPath;

    enum json = `[
      {"owner":"o","name":"dep","stats":{"downloads":{"total":500000}},
       "versions":[{"date":"2020-01-01T00:00:00Z","version":"1.0.0",
         "info":{"name":"dep","description":"a dependency","license":"MIT",
                 "authors":["a"]}}]},
      {"owner":"p","name":"user","stats":{"downloads":{"total":0}},
       "versions":[{"date":"2020-01-01T00:00:00Z","version":"1.0.0",
         "info":{"name":"user","description":"a user","license":"MIT",
                 "authors":["a"],"dependencies":{"Dep":"~>1.0.0"}}}]}
    ]`;

    auto path = buildPath(tempDir(), "dub-antispam-depindex-test.json");
    write(path, json);
    scope(exit) remove(path);

    auto scored = scoreDump(loadDump(path), ScoringConfig.init, 1_700_000_000);

    const(ScoredPackage)* user = null;
    foreach (ref sp; scored)
        if (sp.facts.name == "user")
            user = &sp;

    assert(user !is null, "package 'user' was not scored");
    assert(user.deps.count == 1);
    assert(user.deps.unknownCount == 0,
        "dependency with 500000 own downloads was treated as unknown");
    assert(user.deps.popularCount == 1,
        "dependency with 500000 own downloads was not counted as popular");
}

unittest
{
    // A package name from the dump must never reach outside `reposDir`:
    // `analyzeRepository` walks the directory it is given and runs `git -C` on
    // it, so a name such as `../outside` would scan an arbitrary path.
    import std.file : mkdirRecurse, rmdirRecurse, tempDir, write;
    import std.path : buildPath;

    auto root = buildPath(tempDir(), "dub-antispam-traversal-test");
    if (exists(root))
        rmdirRecurse(root);
    mkdirRecurse(root);
    scope(exit) rmdirRecurse(root);

    auto repos = buildPath(root, "repos");
    mkdirRecurse(repos);

    // The directory a "../" in the package name would resolve to.
    auto outside = buildPath(root, "outside");
    mkdirRecurse(outside);
    write(buildPath(outside, "secret.d"), "module secret;\nvoid main() {}\n");

    auto dumpPath = buildPath(root, "dump.json");
    write(dumpPath, `[{"owner":"o","name":"../outside",
      "versions":[{"date":"2020-01-01T00:00:00Z","version":"1.0.0",
        "info":{"name":"../outside","description":"d","license":"MIT",
                "authors":["a"]}}]}]`);

    auto scored = scoreDump(loadDump(dumpPath), ScoringConfig.init,
        1_700_000_000, repos);

    assert(scored.length == 1);
    assert(!scored[0].code.available,
        "a package name containing ../ must not scan outside reposDir");
    assert(!scored[0].evaluation.signals.codeAvailable,
        "a package name containing ../ must not scan outside reposDir");
}

/**
 * True when `name` is safe to use as a single directory entry under a
 * repositories root.
 *
 * Package names come from the registry, so a name containing a separator or
 * `..` would let `analyzeRepository` walk — and run `git -C` on — a directory
 * outside the repositories root.
 */
private bool isSafeRepoDirName(Str name) pure nothrow @safe
{
    if (name.length == 0 || name.length > 128)
        return false;
    foreach (c; name)
    {
        // `/` and `\` are separators, `:` is a drive letter or an NTFS
        // alternate-data-stream marker, NUL truncates a path in C APIs.
        if (c == '/' || c == '\\' || c == ':' || c == 0)
            return false;
    }
    return name != "." && name != "..";
}

/// Score every package in the dump. Repo creation dates are not in the dump,
/// so the timing signal is marked unavailable and its weight is renormalized.
///
/// If `reposDir` is supplied, a checkout named `<reposDir>/<package-name>` is
/// analyzed for code/git facts. Missing checkouts simply leave the code signal
/// unavailable for that package.
ScoredPackage[] scoreDump(const DumpData dump, ScoringConfig config,
    long now = 0, string reposDir = null)
{
    if (now == 0)
        now = nowUnix();

    auto authors = aggregateAuthors(dump.packages, now);
    auto depIndex = buildDependencyIndex(dump.packages);

    ScoredPackage[] scored;
    scored.reserve(dump.packages.length);

    foreach (ref p; dump.packages)
    {
        auto authorSlot = asString(p.owner) in authors;
        AuthorAggregate authorAgg = authorSlot is null
            ? AuthorAggregate.init : *authorSlot;

        AuthorContext author = makeAuthorContext(authorAgg, p, now);

        DepInfo[maxDependencies] depBuffer;
        DepInfo[] known = dependencyContext(p, depBuffer, depIndex);
        auto deps = analyzeDependencies(&p, known);
        auto readme = analyzeReadme(p.readme);
        RepoContext repo;
        repo.nowUnix = now;
        if (reposDir.length > 0 && isSafeRepoDirName(p.name))
        {
            auto repoPath = buildPath(reposDir, asString(p.name));
            if (exists(repoPath) && isDir(repoPath))
                repo.code = analyzeRepository(repoPath);
        }
        auto eval = scorePackage(&p, author, deps, readme, repo, config);

        scored ~= ScoredPackage(p, eval, author, deps, readme, repo.code);
    }

    return scored;
}
