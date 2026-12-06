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

import antispam.rules.author : AuthorContext;
import antispam.rules.code : CodeStats;
import antispam.rules.dependencies : DepInfo, analyzeDependencies;
import antispam.json_span;
import antispam.rules.package_info : PackageFacts, maxDependencies, parsePackage, setRepoFromUrl;
import antispam.rules.readme : analyzeReadme;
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
uint lookupUint(Str object, Str key)
{
    long value = lookupLong(object, key);
    return value < 0 ? 0 : cast(uint) value;
}

private pure nothrow @nogc @safe
void parseAuthor(Str object, ref AuthorContext author)
{
    author.otherPackageCount = lookupUint(object, "otherPackageCount");
    author.otherActivePackageCount = lookupUint(object, "otherActivePackageCount");
    author.otherRecentPackageCount = lookupUint(object, "otherRecentPackageCount");
    author.otherZeroDownloadPackages = lookupUint(object, "otherZeroDownloadPackages");
    author.otherTotalDownloads = lookupLong(object, "otherTotalDownloads");
    author.otherBestDownloads = lookupLong(object, "otherBestDownloads");
    author.otherTotalStars = lookupLong(object, "otherTotalStars");
    author.firstPackageYear = lookupUint(object, "firstPackageYear");

    Str registered;
    if (findString(object, "registeredAt", registered))
    {
        uint y = parseIsoYear(registered);
        if (y > 0) author.firstPackageYear = y;
    }

    JsonSpan other;
    if (findField(object, "otherPackages", other) && other.isArray)
    {
        uint count, active, zeroDl;
        long totalDl, bestDl;
        auto cursor = ArrayCursor(other.raw);
        JsonSpan item;
        while (cursor.next(item))
        {
            if (!item.isObject) continue;
            ++count;
            long dl = lookupLong(item.raw, "downloads");
            if (dl == 0) ++zeroDl;
            else ++active;
            totalDl += dl;
            if (dl > bestDl) bestDl = dl;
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
    if (findString(object, "createdAt", createdAt))
    {
        long t = parseIso8601(createdAt);
        if (t > 0)
        {
            repo.hasCreatedAt = true;
            repo.createdAtUnix = t;
        }
    }
    long createdUnix = lookupLong(object, "createdAtUnix");
    if (createdUnix > 0)
    {
        repo.hasCreatedAt = true;
        repo.createdAtUnix = createdUnix;
    }
    long now = lookupLong(object, "nowUnix");
    if (now > 0)
        repo.nowUnix = now;
}

private pure nothrow @nogc @safe
void parseCode(Str object, ref CodeStats code)
{
    bool explicitAvailable;
    bool hasAvailable = findBool(object, "available", explicitAvailable);
    bool hasGit;
    if (findBool(object, "hasGit", hasGit))
        code.hasGit = hasGit;

    code.fileCount = lookupUint(object, "fileCount");
    code.dFileCount = lookupUint(object, "dFileCount");
    code.testFiles = lookupUint(object, "testFiles");
    code.buildFiles = lookupUint(object, "buildFiles");
    code.totalBytes = lookupUint(object, "totalBytes");
    code.dBytes = lookupUint(object, "dBytes");
    code.lineCount = lookupUint(object, "lineCount");
    code.codeLines = lookupUint(object, "codeLines");
    if (code.codeLines == 0)
        code.codeLines = lookupUint(object, "sourceLines");
    code.commentLines = lookupUint(object, "commentLines");
    code.blankLines = lookupUint(object, "blankLines");
    code.declarationCount = lookupUint(object, "declarationCount");
    code.importCount = lookupUint(object, "importCount");
    code.unittestBlocks = lookupUint(object, "unittestBlocks");
    code.firstCommitUnix = lookupLong(object, "firstCommitUnix");
    code.lastCommitUnix = lookupLong(object, "lastCommitUnix");
    code.oldestFileAddedUnix = lookupLong(object, "oldestFileAddedUnix");

    if (hasAvailable)
        code.available = explicitAvailable;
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
void parseDependencies(Str object, ref ScoreRequest req)
{
    JsonSpan deps;
    if (!findField(object, "dependencies", deps))
        return;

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

    Str packageJson = root.raw;
    JsonSpan packageSpan;
    if (findField(root.raw, "package", packageSpan))
    {
        if (!packageSpan.isObject)
            return false;
        packageJson = packageSpan.raw;
    }

    if (!parsePackage(packageJson, req.packageFacts))
        return false;
    if (req.packageFacts.name.length == 0 &&
        req.packageFacts.owner.length == 0 &&
        req.packageFacts.versionCount == 0)
        return false;

    // Proposal convenience: top-level git repo link.
    if (!req.packageFacts.hasRepository)
    {
        Str repoUrl;
        if (findString(root.raw, "gitRepo", repoUrl) ||
            findString(root.raw, "git", repoUrl) ||
            findString(root.raw, "repoUrl", repoUrl) ||
            findString(root.raw, "repository", repoUrl))
            setRepoFromUrl(repoUrl, req.packageFacts);
    }

    JsonSpan authorSpan;
    if (findField(root.raw, "author", authorSpan) && authorSpan.isObject)
        parseAuthor(authorSpan.raw, req.author);

    JsonSpan repoSpan;
    if (findField(root.raw, "repo", repoSpan) && repoSpan.isObject)
        parseRepo(repoSpan.raw, req.repo);

    JsonSpan codeSpan;
    if (findField(root.raw, "code", codeSpan) && codeSpan.isObject)
        parseCode(codeSpan.raw, req.repo.code);

    parseDependencies(root.raw, req);

    JsonSpan configSpan;
    if (findField(root.raw, "config", configSpan) && configSpan.isObject)
    {
        long threshold = lookupLong(configSpan.raw, "spamThreshold");
        if (threshold > 0 && threshold <= 100)
            req.config.spamThreshold = cast(float) threshold;
    }

    req.valid = true;
    return true;
}

/// Run all signals on an already-parsed request.
pure nothrow @nogc @trusted
Evaluation evaluateRequest(const ref ScoreRequest req)
{
    auto readme = analyzeReadme(req.packageFacts.readme);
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
    evaluation = evaluateRequest(req);
    return true;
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
