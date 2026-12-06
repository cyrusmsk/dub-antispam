/**
 * Package metadata extraction from a single registry package object.
 *
 * Input is the shape returned by `https://code.dlang.org/api/packages/<name>`
 * (one object) or an element of the full dump array. All strings are slices of
 * the input JSON; nothing is copied.
 */
module antispam.rules.package_info;

import antispam.json_span;
import antispam.text;
import antispam.time_util;

enum maxAuthors = 16;
enum maxDependencies = 128;

struct PackageFacts
{
    Str id;
    Str owner;
    Str name;
    Str description;
    Str homepage;
    Str license;
    Str packageFile;
    Str documentationUrl;
    Str versionTag;

    Str repoKind;
    Str repoOwner;
    Str repoProject;

    Str[maxAuthors] authors;
    uint authorCount;
    uint authorTotal;

    Str[maxDependencies] depNames;
    Str[maxDependencies] depVersions;
    uint depCount;
    uint depTotal;

    Str readme;
    bool readmeMarkdown;

    bool hasRepository;
    bool hasLicense;
    bool hasDescription;
    bool hasHomepage;
    bool hasAuthors;
    bool hasDependencies;

    long firstVersionUnix;
    long lastVersionUnix;
    uint firstVersionYear;
    uint versionCount;

    long downloadsTotal;
    long downloadsMonthly;
    long downloadsWeekly;

    int stars;
    int watchers;
    int forks;
    int issues;

    int errorsCount;
    int categoriesCount;
    int updateCounter;
}

private pure nothrow @nogc @safe
void setString(Str object, Str key, ref Str target)
{
    Str value;
    if (findString(object, key, value))
        target = value;
}

private pure nothrow @nogc @safe
long getLong(Str object, Str key)
{
    long value;
    if (!findLong(object, key, value))
        return 0;
    return value;
}

private pure nothrow @nogc @safe
bool getBool(Str object, Str key)
{
    bool value;
    if (!findBool(object, key, value))
        return false;
    return value;
}

private pure nothrow @nogc @safe
bool matchHost(Str host, string needle)
{
    if (host.length < needle.length) return false;
    size_t off = host.length - needle.length;
    if (!ieq(host[off .. $], needle)) return false;
    return off == 0 || host[off - 1] == '.';
}

pure nothrow @nogc @safe
void setRepoFromUrl(Str url, ref PackageFacts f)
{
    Str s = trim(url);
    if (startsWithI(s, "https://")) s = s[8 .. $];
    else if (startsWithI(s, "http://")) s = s[7 .. $];
    else return;
    size_t i = 0;
    while (i < s.length && s[i] != '/' && s[i] != ':') ++i;
    Str host = s[0 .. i];
    if (i >= s.length || s[i] != '/') return;
    ++i;
    size_t start = i;
    while (i < s.length && s[i] != '/') ++i;
    Str owner = s[start .. i];
    if (i >= s.length) return;
    ++i;
    start = i;
    while (i < s.length && s[i] != '/' && s[i] != '?' && s[i] != '#') ++i;
    Str project = s[start .. i];
    if (project.length > 4 && project[$ - 4 .. $] == ".git")
        project = project[0 .. $ - 4];
    if (owner.length == 0 || project.length == 0) return;
    Str kind;
    if (matchHost(host, "github.com")) kind = "github";
    else if (matchHost(host, "gitlab.com")) kind = "gitlab";
    else if (matchHost(host, "bitbucket.org")) kind = "bitbucket";
    else if (matchHost(host, "codeberg.org")) kind = "codeberg";
    else kind = host;
    f.hasRepository = true;
    f.repoKind = kind;
    f.repoOwner = owner;
    f.repoProject = project;
}

/**
 * Fill `f` from one package object.
 *
 * The latest version (by date) supplies `info` and `readme`. If the object has
 * no parseable dates, the first version encountered is used.
 */
pure nothrow @nogc @safe
bool parsePackage(Str json, out PackageFacts f)
{
    f = PackageFacts.init;

    JsonSpan root;
    if (!parseRoot(json, root) || !root.isObject)
        return false;

    setString(root.raw, "_id", f.id);
    setString(root.raw, "owner", f.owner);
    setString(root.raw, "name", f.name);
    setString(root.raw, "documentationURL", f.documentationUrl);
    f.updateCounter = cast(int) getLong(root.raw, "updateCounter");

    JsonSpan repo;
    if (findField(root.raw, "repository", repo) && repo.isObject)
    {
        f.hasRepository = true;
        setString(repo.raw, "kind", f.repoKind);
        setString(repo.raw, "owner", f.repoOwner);
        setString(repo.raw, "project", f.repoProject);
    }
    else if (findField(root.raw, "repository", repo) && repo.isString)
    {
        setRepoFromUrl(repo.stringValue(), f);
    }

    JsonSpan stats;
    if (findField(root.raw, "stats", stats) && stats.isObject)
    {
        JsonSpan downloads;
        if (findField(stats.raw, "downloads", downloads) && downloads.isObject)
        {
            f.downloadsTotal = getLong(downloads.raw, "total");
            f.downloadsMonthly = getLong(downloads.raw, "monthly");
            f.downloadsWeekly = getLong(downloads.raw, "weekly");
        }

        JsonSpan repoStats;
        if (findField(stats.raw, "repo", repoStats) && repoStats.isObject)
        {
            f.stars = cast(int) getLong(repoStats.raw, "stars");
            f.watchers = cast(int) getLong(repoStats.raw, "watchers");
            f.forks = cast(int) getLong(repoStats.raw, "forks");
            f.issues = cast(int) getLong(repoStats.raw, "issues");
        }
    }

    JsonSpan categories;
    if (findField(root.raw, "categories", categories) && categories.isArray)
        f.categoriesCount = cast(int) arrayLength(categories.raw);

    JsonSpan errors;
    if (findField(root.raw, "errors", errors))
    {
        if (errors.isArray)
            f.errorsCount = cast(int) arrayLength(errors.raw);
        else if (errors.isObject)
            f.errorsCount = arrayLength(errors.raw) > 0 ? 1 : 0;
    }

    JsonSpan latestInfo;
    JsonSpan latestVersion;
    JsonSpan latestReadme;
    bool latestReadmeMarkdown;
    bool haveLatest = false;
    long minTime = long.max;
    long maxTime = long.min;
    Str firstDateRaw;

    JsonSpan versions;
    if (findField(root.raw, "versions", versions) && versions.isArray)
    {
        auto cursor = ArrayCursor(versions.raw);
        JsonSpan versionItem;
        while (cursor.next(versionItem))
        {
            if (!versionItem.isObject)
                continue;
            ++f.versionCount;

            Str dateRaw;
            JsonSpan dateSpan;
            long t = 0;
            if (findField(versionItem.raw, "date", dateSpan) && dateSpan.isString)
            {
                dateRaw = dateSpan.stringValue();
                t = parseIso8601(dateRaw);
            }

            if (t > 0 && t < minTime)
            {
                minTime = t;
                firstDateRaw = dateRaw;
            }

            bool take = false;
            if (t > 0 && t >= maxTime)
            {
                if (t > maxTime)
                    maxTime = t;
                take = true;
            }
            else if (!haveLatest)
            {
                take = true;
            }

            if (take)
            {
                // When timestamps tie, prefer a version that actually carries
                // info/readme over one that doesn't.
                bool sameTime = (t > 0 && t == maxTime && haveLatest);
                JsonSpan infoSpan;
                bool hasInfo = findField(versionItem.raw, "info", infoSpan) &&
                    infoSpan.isObject;
                JsonSpan readmeSpan;
                bool hasReadme = findField(versionItem.raw, "readme", readmeSpan) &&
                    readmeSpan.isString;
                if (sameTime && latestInfo.valid && !hasInfo && !hasReadme)
                {
                    // Keep existing richer latest version.
                }
                else
                {
                    haveLatest = true;
                    latestInfo = hasInfo ? infoSpan : JsonSpan.init;
                    latestReadme = hasReadme ? readmeSpan : JsonSpan.init;
                    latestReadmeMarkdown = false;

                    JsonSpan versionSpan;
                    if (findField(versionItem.raw, "version", versionSpan) &&
                        versionSpan.isString)
                        latestVersion = versionSpan;
                    latestReadmeMarkdown = getBool(versionItem.raw, "readmeMarkdown");
                }
            }
        }
    }

    if (minTime != long.max)
        f.firstVersionUnix = minTime;
    if (maxTime != long.min)
        f.lastVersionUnix = maxTime;
    f.firstVersionYear = parseIsoYear(firstDateRaw);

    if (latestVersion.valid && latestVersion.isString)
        f.versionTag = latestVersion.stringValue();
    if (latestReadme.valid && latestReadme.isString)
        f.readme = latestReadme.stringValue();
    f.readmeMarkdown = latestReadmeMarkdown;

    if (latestInfo.valid && latestInfo.isObject)
    {
        Str info = latestInfo.raw;

        setString(info, "name", f.name);
        setString(info, "description", f.description);
        setString(info, "homepage", f.homepage);
        setString(info, "license", f.license);
        setString(info, "packageDescriptionFile", f.packageFile);

        f.hasDescription = f.description.length > 0;
        f.hasHomepage = f.homepage.length > 0;
        f.hasLicense = f.license.length > 0;

        JsonSpan authors;
        if (findField(info, "authors", authors))
        {
            if (authors.isArray)
            {
                auto ac = ArrayCursor(authors.raw);
                JsonSpan author;
                while (ac.next(author))
                {
                    if (!author.isString)
                        continue;
                    ++f.authorTotal;
                    if (f.authorCount < maxAuthors)
                    {
                        f.authors[f.authorCount] = author.stringValue();
                        ++f.authorCount;
                    }
                }
            }
            else if (authors.isString)
            {
                f.authorTotal = 1;
                f.authors[0] = authors.stringValue();
                f.authorCount = 1;
            }
            f.hasAuthors = f.authorTotal > 0;
        }

        JsonSpan deps;
        if (findField(info, "dependencies", deps) && deps.isObject)
        {
            auto dc = ObjectCursor(deps.raw);
            Str name;
            JsonSpan spec;
            while (dc.next(name, spec))
            {
                ++f.depTotal;
                if (f.depCount < maxDependencies)
                {
                    f.depNames[f.depCount] = name;
                    f.depVersions[f.depCount] = spec.isString
                        ? spec.stringValue() : spec.raw;
                    ++f.depCount;
                }
            }
            f.hasDependencies = f.depTotal > 0;
        }
    }

    // Some registry entries only carry the top-level name.
    if (f.name.length == 0)
        setString(root.raw, "name", f.name);

    return true;
}

unittest
{
    enum sample = q{
    {
      "_id": "abc", "owner": "owner1", "name": "pkg",
      "repository": {"kind": "github", "owner": "me", "project": "pkg"},
      "stats": {
        "downloads": {"total": 1234, "monthly": 56, "weekly": 7},
        "repo": {"stars": 10, "watchers": 2, "forks": 3, "issues": 4}
      },
      "categories": ["library"],
      "versions": [
        {
          "date": "2020-01-01T00:00:00Z", "version": "0.1.0",
          "info": {
            "name": "pkg", "description": "Does useful things",
            "license": "MIT", "homepage": "https://github.com/me/pkg",
            "packageDescriptionFile": "dub.json",
            "authors": ["Me"],
            "dependencies": {"vibe-d": "~>0.9.0"}
          },
          "readme": "```d\nimport std.stdio;\n```",
          "readmeMarkdown": true
        },
        {
          "date": "2021-02-03T04:05:06Z", "version": "0.2.0",
          "info": {
            "name": "pkg", "description": "Does useful things",
            "license": "MIT", "homepage": "https://github.com/me/pkg",
            "packageDescriptionFile": "dub.json",
            "authors": ["Me", "You"],
            "dependencies": {"vibe-d": "~>0.9.0", "mir-ion": "~>2.0"}
          },
          "readme": "New readme with code",
          "readmeMarkdown": true
        }
      ]
    }};

    PackageFacts f;
    assert(parsePackage(sample, f));
    assert(f.name == "pkg");
    assert(f.owner == "owner1");
    assert(f.versionTag == "0.2.0");
    assert(f.versionCount == 2);
    assert(f.firstVersionUnix < f.lastVersionUnix);
    assert(f.firstVersionYear == 2020);
    assert(f.downloadsTotal == 1234);
    assert(f.downloadsMonthly == 56);
    assert(f.stars == 10);
    assert(f.forks == 3);
    assert(f.hasRepository);
    assert(f.hasLicense);
    assert(f.hasDescription);
    assert(f.hasHomepage);
    assert(f.hasAuthors);
    assert(f.authorTotal == 2);
    assert(f.depTotal == 2);
    assert(f.depCount == 2);
    assert(f.readme == "New readme with code");
    assert(f.readmeMarkdown);
}
