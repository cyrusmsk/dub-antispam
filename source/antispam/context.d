/**
 * Parse a scoring request.
 *
 * Accepted inputs:
 *
 *  1. A raw package object, exactly as returned by the registry API. Author,
 *     repo-age, and dependency-download context are then empty/unknown.
 *  2. A wrapper object:
 *
 *     {
 *       "package": { ...registry package object... },
 *       "author": {
 *         "otherPackageCount": 2,
 *         "otherActivePackageCount": 1,
 *         "otherRecentPackageCount": 0,
 *         "otherZeroDownloadPackages": 1,
 *         "otherTotalDownloads": 5000,
 *         "otherBestDownloads": 3000,
 *         "otherTotalStars": 40,
 *         "firstPackageYear": 2019
 *       },
 *       "repo": {
 *         "createdAt": "2019-01-02T03:04:05Z",
 *         "nowUnix": 1764547200
 *       },
 *       "code": {
 *         "available": true,
 *         "fileCount": 12, "dFileCount": 8, "sourceLines": 1200,
 *         "declarationCount": 30, "importCount": 15, "unittestBlocks": 20,
 *         "testFiles": 3, "firstCommitUnix": 1560000000,
 *         "oldestFileAddedUnix": 1560000000
 *       },
 *       "dependencies": { "vibe-d": 500000, "mir-ion": 20000 },
 *       "config": { "spamThreshold": 70 }
 *     }
 *
 * The wrapper is what browser workers send, because they do not have the full
 * registry dump available.
 */
module antispam.context;

import antispam.rules.author : AuthorContext, isActivePackage;
import antispam.rules.code : CodeStats;
import antispam.rules.dependencies : DepInfo, analyzeDependencies;
import antispam.json_span;
import antispam.rules.package_info : PackageFacts, maxDependencies, parsePackageObject, setRepoFromUrl;
import antispam.rules.readme : ReadmeStats, analyzeReadme;
import antispam.rules.scoring : Evaluation, RepoContext, ScoringConfig, scorePackage;
import antispam.text;
import antispam.time_util : parseIso8601, parseIsoYear;

struct ScoreRequest
{
    PackageFacts packageFacts;
    AuthorContext author;
    RepoContext repo;
    DepInfo[maxDependencies] depInfos;
    size_t depInfoCount;
    ScoringConfig config;
    bool valid;
}

private pure nothrow @nogc @safe
long lookupLong(Str object, Str key)
{
    long value;
    if (!findLong(object, key, value))
        return 0;
    return value;
}

private pure nothrow @nogc @safe
uint uintValue(JsonSpan val)
{
    long v = val.longValue();
    return v < 0 ? 0 : cast(uint) v;
}

/// True only when the span holds a JSON boolean (`true`/`false`):
/// span-level equivalent of the old object `findBool`: non-boolean = absent.
private pure nothrow @nogc @safe
bool boolValue(JsonSpan val, out bool outValue)
{
    Str raw = trim(val.raw);
    if (ieq(raw, "true"))
    {
        outValue = true;
        return true;
    }
    if (ieq(raw, "false"))
    {
        outValue = false;
        return true;
    }
    return false;
}

private pure nothrow @nogc @safe
void parseAuthor(Str object, long now, ref AuthorContext author)
{
    Str registered;
    JsonSpan otherPackages;
    bool haveOtherPackages = false;

    bool seenCount = false, seenActive = false, seenRecent = false, seenZero = false;
    bool seenTotal = false, seenBest = false, seenStars = false, seenYear = false;
    bool seenRegistered = false;
    auto cursor = ObjectCursor(object);
    Str key;
    JsonSpan val;
    while (cursor.next(key, val))
    {
        if (!seenCount && ieq(key, "otherPackageCount"))
        {
            seenCount = true;
            author.otherPackageCount = uintValue(val);
        }
        else if (!seenActive && ieq(key, "otherActivePackageCount"))
        {
            seenActive = true;
            author.otherActivePackageCount = uintValue(val);
        }
        else if (!seenRecent && ieq(key, "otherRecentPackageCount"))
        {
            seenRecent = true;
            author.otherRecentPackageCount = uintValue(val);
        }
        else if (!seenZero && ieq(key, "otherZeroDownloadPackages"))
        {
            seenZero = true;
            author.otherZeroDownloadPackages = uintValue(val);
        }
        else if (!seenTotal && ieq(key, "otherTotalDownloads"))
        {
            seenTotal = true;
            author.otherTotalDownloads = val.longValue();
        }
        else if (!seenBest && ieq(key, "otherBestDownloads"))
        {
            seenBest = true;
            author.otherBestDownloads = val.longValue();
        }
        else if (!seenStars && ieq(key, "otherTotalStars"))
        {
            seenStars = true;
            author.otherTotalStars = val.longValue();
        }
        else if (!seenYear && ieq(key, "firstPackageYear"))
        {
            seenYear = true;
            author.firstPackageYear = uintValue(val);
        }
        else if (!seenRegistered && ieq(key, "registeredAt"))
        {
            seenRegistered = true;
            if (val.isString)
                registered = val.stringValue();
        }
        else if (!haveOtherPackages && ieq(key, "otherPackages"))
        {
            haveOtherPackages = true;
            otherPackages = val;
        }
    }

    uint y = parseIsoYear(registered);
    if (y > 0)
        author.firstPackageYear = y;

    if (haveOtherPackages && otherPackages.isArray)
    {
        uint count, active, zeroDl;
        long totalDl, bestDl;
        auto ac = ArrayCursor(otherPackages.raw);
        JsonSpan item;
        while (ac.next(item))
        {
            if (!item.isObject) continue;
            ++count;
            long dl = lookupLong(item.raw, "downloads");
            if (dl == 0) ++zeroDl;
            totalDl += dl;
            if (dl > bestDl) bestDl = dl;

            // Same definition as the dump path: recency of the last version,
            // never the download count.
            if (isActivePackage(lookupLong(item.raw, "lastVersionUnix"), now))
                ++active;
        }
        if (count > 0 && author.otherPackageCount == 0)
        {
            author.otherPackageCount = count;
            author.otherActivePackageCount = active;
            author.otherZeroDownloadPackages = zeroDl;
            author.otherTotalDownloads = totalDl;
            author.otherBestDownloads = bestDl;
        }
    }
}

private pure nothrow @nogc @safe
void parseRepo(Str object, ref RepoContext repo)
{
    Str createdAt;
    long createdUnix = 0, now = 0;
    bool seenCreated = false, seenCreatedUnix = false, seenNow = false;
    auto cursor = ObjectCursor(object);
    Str key;
    JsonSpan val;
    while (cursor.next(key, val))
    {
        if (!seenCreated && ieq(key, "createdAt"))
        {
            seenCreated = true;
            if (val.isString)
                createdAt = val.stringValue();
        }
        else if (!seenCreatedUnix && ieq(key, "createdAtUnix"))
        {
            seenCreatedUnix = true;
            createdUnix = val.longValue();
        }
        else if (!seenNow && ieq(key, "nowUnix"))
        {
            seenNow = true;
            now = val.longValue();
        }
    }

    long t = parseIso8601(createdAt);
    if (t > 0)
    {
        repo.hasCreatedAt = true;
        repo.createdAtUnix = t;
    }
    if (createdUnix > 0)
    {
        repo.hasCreatedAt = true;
        repo.createdAtUnix = createdUnix;
    }
    if (now > 0)
        repo.nowUnix = now;
}

private pure nothrow @nogc @safe
void parseCode(Str object, ref CodeStats code)
{
    bool hasAvailable = false, hasGit = false;
    bool availableValue = false, gitValue = false;
    uint sourceLines = 0;

    bool seenAvailable = false, seenHasGit = false;
    bool seenFileCount = false, seenDFileCount = false, seenTestFiles = false;
    bool seenBuildFiles = false, seenTotalBytes = false, seenDBytes = false;
    bool seenLineCount = false, seenCodeLines = false, seenSourceLines = false;
    bool seenCommentLines = false, seenBlankLines = false;
    bool seenDeclarationCount = false, seenImportCount = false, seenUnittestBlocks = false;
    bool seenFirstCommit = false, seenLastCommit = false, seenOldestFile = false;
    auto cursor = ObjectCursor(object);
    Str key;
    JsonSpan val;
    while (cursor.next(key, val))
    {
        if (!seenAvailable && ieq(key, "available"))
        {
            seenAvailable = true;
            hasAvailable = boolValue(val, availableValue);
        }
        else if (!seenHasGit && ieq(key, "hasGit"))
        {
            seenHasGit = true;
            hasGit = boolValue(val, gitValue);
        }
        else if (!seenFileCount && ieq(key, "fileCount"))
        {
            seenFileCount = true;
            code.fileCount = uintValue(val);
        }
        else if (!seenDFileCount && ieq(key, "dFileCount"))
        {
            seenDFileCount = true;
            code.dFileCount = uintValue(val);
        }
        else if (!seenTestFiles && ieq(key, "testFiles"))
        {
            seenTestFiles = true;
            code.testFiles = uintValue(val);
        }
        else if (!seenBuildFiles && ieq(key, "buildFiles"))
        {
            seenBuildFiles = true;
            code.buildFiles = uintValue(val);
        }
        else if (!seenTotalBytes && ieq(key, "totalBytes"))
        {
            seenTotalBytes = true;
            code.totalBytes = uintValue(val);
        }
        else if (!seenDBytes && ieq(key, "dBytes"))
        {
            seenDBytes = true;
            code.dBytes = uintValue(val);
        }
        else if (!seenLineCount && ieq(key, "lineCount"))
        {
            seenLineCount = true;
            code.lineCount = uintValue(val);
        }
        else if (!seenCodeLines && ieq(key, "codeLines"))
        {
            seenCodeLines = true;
            code.codeLines = uintValue(val);
        }
        else if (!seenSourceLines && ieq(key, "sourceLines"))
        {
            seenSourceLines = true;
            sourceLines = uintValue(val);
        }
        else if (!seenCommentLines && ieq(key, "commentLines"))
        {
            seenCommentLines = true;
            code.commentLines = uintValue(val);
        }
        else if (!seenBlankLines && ieq(key, "blankLines"))
        {
            seenBlankLines = true;
            code.blankLines = uintValue(val);
        }
        else if (!seenDeclarationCount && ieq(key, "declarationCount"))
        {
            seenDeclarationCount = true;
            code.declarationCount = uintValue(val);
        }
        else if (!seenImportCount && ieq(key, "importCount"))
        {
            seenImportCount = true;
            code.importCount = uintValue(val);
        }
        else if (!seenUnittestBlocks && ieq(key, "unittestBlocks"))
        {
            seenUnittestBlocks = true;
            code.unittestBlocks = uintValue(val);
        }
        else if (!seenFirstCommit && ieq(key, "firstCommitUnix"))
        {
            seenFirstCommit = true;
            code.firstCommitUnix = val.longValue();
        }
        else if (!seenLastCommit && ieq(key, "lastCommitUnix"))
        {
            seenLastCommit = true;
            code.lastCommitUnix = val.longValue();
        }
        else if (!seenOldestFile && ieq(key, "oldestFileAddedUnix"))
        {
            seenOldestFile = true;
            code.oldestFileAddedUnix = val.longValue();
        }
    }

    if (hasGit)
        code.hasGit = gitValue;
    if (code.codeLines == 0)
        code.codeLines = sourceLines;

    if (hasAvailable)
        code.available = availableValue;
    else
        code.available = code.fileCount > 0 || code.dFileCount > 0 ||
            code.lineCount > 0 || code.firstCommitUnix > 0;
}

private pure nothrow @nogc @safe
void addDep(Str name, long downloads, ref ScoreRequest req)
{
    if (name.length == 0 || req.depInfoCount >= maxDependencies)
        return;
    req.depInfos[req.depInfoCount] = DepInfo(name, downloads);
    ++req.depInfoCount;
}

private pure nothrow @nogc @safe
void parseDependencies(JsonSpan deps, ref ScoreRequest req)
{
    if (deps.isObject)
    {
        auto cursor = ObjectCursor(deps.raw);
        Str name;
        JsonSpan value;
        while (cursor.next(name, value))
        {
            long downloads = value.longValue();
            if (value.isObject)
                downloads = lookupLong(value.raw, "downloads");
            addDep(name, downloads, req);
        }
    }
    else if (deps.isArray)
    {
        auto cursor = ArrayCursor(deps.raw);
        JsonSpan value;
        while (cursor.next(value))
        {
            if (!value.isObject)
                continue;
            Str name;
            if (!findString(value.raw, "name", name))
                continue;
            addDep(name, lookupLong(value.raw, "downloads"), req);
        }
    }
}

/// Parse either a wrapper request or a raw registry package object.
pure nothrow @nogc @safe
bool parseScoreRequest(Str json, out ScoreRequest req)
{
    req = ScoreRequest.init;
    req.config.spamThreshold = 60.0f;

    JsonSpan root;
    if (!parseRoot(json, root) || !root.isObject)
        return false;

    // One pass over the wrapper members, collecting spans; the sub-objects
    // are parsed afterwards in dependency order (`parseAuthor` needs
    // `repo.nowUnix`). First occurrence of a duplicate key wins.
    JsonSpan packageSpan, repoSpan, authorSpan, codeSpan, depsSpan, configSpan;
    Str repoUrl;
    bool hasPackage = false, hasRepoUrl = false, hasRepo = false;
    bool hasAuthor = false, hasCode = false, hasDeps = false, hasConfig = false;
    auto cursor = ObjectCursor(root.raw);
    Str key;
    JsonSpan val;
    while (cursor.next(key, val))
    {
        if (!hasPackage && ieq(key, "package"))
        {
            hasPackage = true;
            packageSpan = val;
        }
        else if (!hasRepoUrl && ieq(key, "repoUrl"))
        {
            hasRepoUrl = true;
            if (val.isString)
                repoUrl = val.stringValue();
        }
        else if (!hasRepo && ieq(key, "repo"))
        {
            hasRepo = true;
            repoSpan = val;
        }
        else if (!hasAuthor && ieq(key, "author"))
        {
            hasAuthor = true;
            authorSpan = val;
        }
        else if (!hasCode && ieq(key, "code"))
        {
            hasCode = true;
            codeSpan = val;
        }
        else if (!hasDeps && ieq(key, "dependencies"))
        {
            hasDeps = true;
            depsSpan = val;
        }
        else if (!hasConfig && ieq(key, "config"))
        {
            hasConfig = true;
            configSpan = val;
        }
    }

    Str packageJson = root.raw;
    if (hasPackage)
    {
        if (!packageSpan.isObject)
            return false;
        packageJson = packageSpan.raw;
    }

    if (!parsePackageObject(packageJson, req.packageFacts))
        return false;
    if (req.packageFacts.name.length == 0 &&
        req.packageFacts.owner.length == 0 &&
        req.packageFacts.versionCount == 0)
        return false;

    // Proposal convenience: top-level repo URL.
    if (!req.packageFacts.hasRepository && hasRepoUrl)
        setRepoFromUrl(repoUrl, req.packageFacts);

    if (hasRepo && repoSpan.isObject)
        parseRepo(repoSpan.raw, req.repo);

    if (hasAuthor && authorSpan.isObject)
        parseAuthor(authorSpan.raw, req.repo.nowUnix, req.author);

    if (hasCode && codeSpan.isObject)
        parseCode(codeSpan.raw, req.repo.code);

    if (hasDeps)
        parseDependencies(depsSpan, req);

    if (hasConfig && configSpan.isObject)
    {
        long threshold = lookupLong(configSpan.raw, "spamThreshold");
        if (threshold > 0 && threshold <= 100)
            req.config.spamThreshold = cast(float) threshold;
    }

    req.valid = true;
    return true;
}

/// Run all signals on an already-parsed request. `readme` is also returned:
/// the wasm writer reports readme facts that the aggregate score drops.
pure nothrow @nogc @trusted
Evaluation evaluateRequest(const ref ScoreRequest req, out ReadmeStats readme)
{
    readme = analyzeReadme(req.packageFacts.readme);
    auto deps = analyzeDependencies(&req.packageFacts,
        req.depInfos[0 .. req.depInfoCount]);
    return scorePackage(&req.packageFacts, req.author, deps, readme,
        req.repo, req.config);
}

/// Convenience: parse and score one request in a single call.
pure nothrow @nogc @safe
bool evaluateJson(Str json, out Evaluation evaluation)
{
    evaluation = Evaluation.init;
    ScoreRequest req;
    if (!parseScoreRequest(json, req))
        return false;
    ReadmeStats readme;
    evaluation = evaluateRequest(req, readme);
    return true;
}

unittest
{
    // `otherActivePackageCount` must mean the same thing in both entry points:
    // a package whose last version falls inside the active window. Inferring it
    // from downloads is a different property, and makes the same author score
    // differently depending on which caller sent the context.
    enum json = q{
    {
      "package": {"name":"pkg","owner":"o"},
      "author": {"otherPackages":[
        {"name":"recent","downloads":5000,"lastVersionUnix":1795000000},
        {"name":"abandoned","downloads":5000,"lastVersionUnix":1000000000}
      ]},
      "repo": {"nowUnix":1796000000}
    }};
    ScoreRequest req;
    assert(parseScoreRequest(json, req));
    assert(req.author.otherPackageCount == 2);
    assert(req.author.otherActivePackageCount == 1,
        "only the recently updated package may count as active");
    assert(req.author.otherZeroDownloadPackages == 0);
    assert(req.author.otherTotalDownloads == 10_000);

    // Downloads alone must never imply "active".
    enum downloadsOnly = q{
    {
      "package": {"name":"pkg","owner":"o"},
      "author": {"otherPackages":[{"name":"a","downloads":5000}]},
      "repo": {"nowUnix":1796000000}
    }};
    ScoreRequest req2;
    assert(parseScoreRequest(downloadsOnly, req2));
    assert(req2.author.otherPackageCount == 1);
    assert(req2.author.otherActivePackageCount == 0,
        "downloads must not be used to infer an active package");

    // Without a current timestamp the window cannot be evaluated.
    enum noNow = q{
    {
      "package": {"name":"pkg","owner":"o"},
      "author": {"otherPackages":[
        {"name":"a","downloads":1,"lastVersionUnix":1795000000}]}
    }};
    ScoreRequest req3;
    assert(parseScoreRequest(noNow, req3));
    assert(req3.author.otherActivePackageCount == 0);
}

unittest
{
    enum wrapper = q{
    {
      "package": {
        "name": "pkg", "owner": "o",
        "repository": {"kind": "github", "owner": "me", "project": "pkg"},
        "versions": [{"date": "2020-01-01T00:00:00Z", "version": "0.1.0",
          "info": {"name": "pkg", "license": "MIT", "authors": ["Me"],
                   "description": "Useful package for useful work",
                   "homepage": "https://github.com/me/pkg",
                   "dependencies": {"vibe-d": "~>0.9.0"}}}]
      },
      "author": {"otherPackageCount": 3, "otherTotalDownloads": 5000},
      "repo": {"createdAt": "2019-01-01T00:00:00Z"},
      "code": {
        "fileCount": 4, "dFileCount": 3, "sourceLines": 240,
        "declarationCount": 6, "importCount": 4, "unittestBlocks": 2,
        "testFiles": 1, "firstCommitUnix": 1577836800,
        "oldestFileAddedUnix": 1577836800
      },
      "dependencies": {"vibe-d": 500000},
      "config": {"spamThreshold": 55}
    }};

    ScoreRequest req;
    assert(parseScoreRequest(wrapper, req));
    assert(req.valid);
    assert(req.packageFacts.name == "pkg");
    assert(req.author.otherPackageCount == 3);
    assert(req.author.otherTotalDownloads == 5000);
    assert(req.repo.hasCreatedAt);
    assert(req.depInfoCount == 1);
    assert(req.depInfos[0].downloads == 500000);
    assert(req.config.spamThreshold == 55.0f);
    assert(req.repo.code.available);
    assert(req.repo.code.dFileCount == 3);
    assert(req.repo.code.codeLines == 240);
    assert(req.repo.code.firstCommitUnix == 1577836800);
}
