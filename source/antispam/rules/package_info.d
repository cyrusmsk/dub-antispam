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
    Str owner;
    Str name;
    Str description;
    Str homepage;
    Str license;

    Str repoKind;
    Str repoOwner;
    Str repoProject;

    Str[maxAuthors] authors;
    uint authorCount;
    /// Number of authors, including those beyond the `authors` array limit.
    uint authorTotal;

    Str[maxDependencies] depNames;
    Str[maxDependencies] depVersions;
    uint depCount;
    /// Number of dependencies, including those beyond the array limit.
    uint depTotal;

    Str readme;

    bool hasRepository;
    bool hasLicense;
    bool hasDescription;
    bool hasHomepage;
    bool hasAuthors;
    bool hasDependencies;

    long firstVersionUnix;
    long lastVersionUnix;
    /// Reporting only: feeds `AuthorContext.firstPackageYear`, which no rule
    /// reads.
    uint firstVersionYear;
    uint versionCount;

    long downloadsTotal;
    long downloadsMonthly;

    int stars;
    int forks;
    /// Reporting only; exported in the CSV review report.
    int issues;

    int errorsCount;
    int categoriesCount;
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
 * The latest version (by date) supplies `info` and `readme`. If the object
 * has no parseable dates, the first version encountered is used.
 */
pure nothrow @nogc @safe
bool parsePackage(Str json, out PackageFacts f)
{
    JsonSpan root;
    if (!parseRoot(json, root) || !root.isObject)
        return false;
    return parsePackageObject(root.raw, f);
}

/// Fill `f` from an already-validated package object span (the caller owns
/// validation, so this does not re-run `parseRoot`). One pass over the
/// object's members; sub-objects get their own passes. First occurrence of a
/// duplicate key wins, matching the old per-key `findField` lookups.
pure nothrow @nogc @safe
bool parsePackageObject(Str object, out PackageFacts f)
{
    f = PackageFacts.init;
    if (!JsonSpan(object, true).isObject)
        return false;

    Str rootName;
    Str rootDescription, rootHomepage, rootLicense;
    JsonSpan latestInfo;
    JsonSpan latestReadme;
    bool haveLatest = false;
    long minTime = long.max;
    long maxTime = long.min;
    Str firstDateRaw;

    bool seenOwner = false, seenName = false, seenRepository = false;
    bool seenStats = false, seenCategories = false, seenErrors = false;
    bool seenVersions = false;
    bool seenDescription = false, seenHomepage = false, seenLicense = false;

    auto cursor = ObjectCursor(object);
    Str key;
    JsonSpan val;
    while (cursor.next(key, val))
    {
        if (!seenOwner && ieq(key, "owner"))
        {
            seenOwner = true;
            if (val.isString)
                f.owner = val.stringValue();
        }
        else if (!seenName && ieq(key, "name"))
        {
            seenName = true;
            if (val.isString)
                rootName = val.stringValue();
        }
        else if (!seenRepository && ieq(key, "repository"))
        {
            seenRepository = true;
            if (val.isObject)
            {
                f.hasRepository = true;
                bool seenKind = false, seenRepoOwner = false, seenRepoProject = false;
                auto rc = ObjectCursor(val.raw);
                Str rk;
                JsonSpan rv;
                while (rc.next(rk, rv))
                {
                    if (!seenKind && ieq(rk, "kind"))
                    {
                        seenKind = true;
                        if (rv.isString)
                            f.repoKind = rv.stringValue();
                    }
                    else if (!seenRepoOwner && ieq(rk, "owner"))
                    {
                        seenRepoOwner = true;
                        if (rv.isString)
                            f.repoOwner = rv.stringValue();
                    }
                    else if (!seenRepoProject && ieq(rk, "project"))
                    {
                        seenRepoProject = true;
                        if (rv.isString)
                            f.repoProject = rv.stringValue();
                    }
                }
            }
            else if (val.isString)
                setRepoFromUrl(val.stringValue(), f);
        }
        else if (!seenStats && ieq(key, "stats"))
        {
            seenStats = true;
            if (val.isObject)
            {
                bool seenDownloads = false, seenRepoStats = false;
                auto sc = ObjectCursor(val.raw);
                Str sk;
                JsonSpan sv;
                while (sc.next(sk, sv))
                {
                    if (!seenDownloads && ieq(sk, "downloads"))
                    {
                        seenDownloads = true;
                        if (sv.isObject)
                        {
                            bool seenTotal = false, seenMonthly = false;
                            auto dc = ObjectCursor(sv.raw);
                            Str dk;
                            JsonSpan dv;
                            while (dc.next(dk, dv))
                            {
                                if (!seenTotal && ieq(dk, "total"))
                                {
                                    seenTotal = true;
                                    f.downloadsTotal = dv.longValue();
                                }
                                else if (!seenMonthly && ieq(dk, "monthly"))
                                {
                                    seenMonthly = true;
                                    f.downloadsMonthly = dv.longValue();
                                }
                            }
                        }
                    }
                    else if (!seenRepoStats && ieq(sk, "repo"))
                    {
                        seenRepoStats = true;
                        if (sv.isObject)
                        {
                            bool seenStars = false, seenForks = false, seenIssues = false;
                            auto rc = ObjectCursor(sv.raw);
                            Str rk;
                            JsonSpan rv;
                            while (rc.next(rk, rv))
                            {
                                if (!seenStars && ieq(rk, "stars"))
                                {
                                    seenStars = true;
                                    f.stars = cast(int) rv.longValue();
                                }
                                else if (!seenForks && ieq(rk, "forks"))
                                {
                                    seenForks = true;
                                    f.forks = cast(int) rv.longValue();
                                }
                                else if (!seenIssues && ieq(rk, "issues"))
                                {
                                    seenIssues = true;
                                    f.issues = cast(int) rv.longValue();
                                }
                            }
                        }
                    }
                }
            }
        }
        else if (!seenCategories && ieq(key, "categories"))
        {
            seenCategories = true;
            if (val.isArray)
                f.categoriesCount = cast(int) arrayLength(val.raw);
        }
        else if (!seenErrors && ieq(key, "errors"))
        {
            seenErrors = true;
            if (val.isArray)
                f.errorsCount = cast(int) arrayLength(val.raw);
            else if (val.isObject)
            {
                // Any member at all counts. (The previous check ran
                // `arrayLength` on the object text, which always read 0.)
                auto ec = ObjectCursor(val.raw);
                Str ek;
                JsonSpan ev;
                f.errorsCount = ec.next(ek, ev) ? 1 : 0;
            }
        }
        else if (!seenVersions && ieq(key, "versions"))
        {
            seenVersions = true;
            if (val.isArray)
            {
                auto vc = ArrayCursor(val.raw);
                JsonSpan versionItem;
                while (vc.next(versionItem))
                {
                    if (!versionItem.isObject)
                        continue;
                    ++f.versionCount;

                    JsonSpan dateSpan, infoSpan, readmeSpan;
                    bool haveDate = false, haveInfo = false, haveReadme = false;
                    auto ic = ObjectCursor(versionItem.raw);
                    Str ik;
                    JsonSpan iv;
                    while (ic.next(ik, iv))
                    {
                        if (!haveDate && ieq(ik, "date"))
                        {
                            haveDate = true;
                            dateSpan = iv;
                        }
                        else if (!haveInfo && ieq(ik, "info"))
                        {
                            haveInfo = true;
                            infoSpan = iv;
                        }
                        else if (!haveReadme && ieq(ik, "readme"))
                        {
                            haveReadme = true;
                            readmeSpan = iv;
                        }
                    }

                    Str dateRaw;
                    long t = 0;
                    if (haveDate && dateSpan.isString)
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
                        take = true;

                    if (take)
                    {
                        bool hasInfo = haveInfo && infoSpan.isObject;
                        bool hasReadme = haveReadme && readmeSpan.isString;
                        // When timestamps tie, prefer a version that actually
                        // carries info/readme over one that doesn't.
                        bool sameTime = (t > 0 && t == maxTime && haveLatest);
                        if (sameTime && latestInfo.valid && !hasInfo && !hasReadme)
                        {
                            // Keep existing richer latest version.
                        }
                        else
                        {
                            haveLatest = true;
                            latestInfo = hasInfo ? infoSpan : JsonSpan.init;
                            latestReadme = hasReadme ? readmeSpan : JsonSpan.init;
                        }
                    }
                }
            }
        }
        else if (!seenDescription && ieq(key, "description"))
        {
            seenDescription = true;
            if (val.isString)
                rootDescription = val.stringValue();
        }
        else if (!seenHomepage && ieq(key, "homepage"))
        {
            seenHomepage = true;
            if (val.isString)
                rootHomepage = val.stringValue();
        }
        else if (!seenLicense && ieq(key, "license"))
        {
            seenLicense = true;
            if (val.isString)
                rootLicense = val.stringValue();
        }
    }

    if (minTime != long.max)
        f.firstVersionUnix = minTime;
    if (maxTime != long.min)
        f.lastVersionUnix = maxTime;
    f.firstVersionYear = parseIsoYear(firstDateRaw);
    f.name = rootName;
    if (latestReadme.valid && latestReadme.isString)
        f.readme = latestReadme.stringValue();

    if (latestInfo.valid && latestInfo.isObject)
    {
        bool seenInfoName = false, seenInfoDescription = false;
        bool seenInfoHomepage = false, seenInfoLicense = false;
        bool seenAuthors = false, seenDeps = false;
        auto ic = ObjectCursor(latestInfo.raw);
        while (ic.next(key, val))
        {
            if (!seenInfoName && ieq(key, "name"))
            {
                seenInfoName = true;
                if (val.isString)
                    f.name = val.stringValue();
            }
            else if (!seenInfoDescription && ieq(key, "description"))
            {
                seenInfoDescription = true;
                if (val.isString)
                    f.description = val.stringValue();
            }
            else if (!seenInfoHomepage && ieq(key, "homepage"))
            {
                seenInfoHomepage = true;
                if (val.isString)
                    f.homepage = val.stringValue();
            }
            else if (!seenInfoLicense && ieq(key, "license"))
            {
                seenInfoLicense = true;
                if (val.isString)
                    f.license = val.stringValue();
            }
            else if (!seenAuthors && ieq(key, "authors"))
            {
                seenAuthors = true;
                if (val.isArray)
                {
                    auto ac = ArrayCursor(val.raw);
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
                else if (val.isString)
                {
                    f.authorTotal = 1;
                    f.authors[0] = val.stringValue();
                    f.authorCount = 1;
                }
                f.hasAuthors = f.authorTotal > 0;
            }
            else if (!seenDeps && ieq(key, "dependencies"))
            {
                seenDeps = true;
                if (val.isObject)
                {
                    auto dc = ObjectCursor(val.raw);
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
        }

        f.hasDescription = f.description.length > 0;
        f.hasHomepage = f.homepage.length > 0;
        f.hasLicense = f.license.length > 0;
    }

    // Fall back to top-level metadata for callers that send a flat package
    // object. `versions[].info` stays authoritative when it is present.
    if (f.name.length == 0)
        f.name = rootName;
    if (!f.hasDescription)
    {
        f.description = rootDescription;
        f.hasDescription = f.description.length > 0;
    }
    if (!f.hasHomepage)
    {
        f.homepage = rootHomepage;
        f.hasHomepage = f.homepage.length > 0;
    }
    if (!f.hasLicense)
    {
        f.license = rootLicense;
        f.hasLicense = f.license.length > 0;
    }

    return true;
}

unittest
{
    // Metadata supplied at the top level of the package object must not be
    // silently dropped. A caller that sends a flat package object would
    // otherwise be scored as if it declared no license, description or
    // homepage at all.
    enum flat = q{
    {
      "owner":"o","name":"pkg","license":"MIT",
      "description":"A useful library for doing useful things",
      "homepage":"https://github.com/me/pkg",
      "versions":[{"date":"2020-01-01T00:00:00Z","version":"1.0.0"}]
    }};
    PackageFacts f;
    assert(parsePackage(flat, f));
    assert(f.hasLicense && f.license == "MIT");
    assert(f.hasDescription &&
        f.description == "A useful library for doing useful things");
    assert(f.hasHomepage && f.homepage == "https://github.com/me/pkg");
}

unittest
{
    // When both are present, the registry shape wins: `versions[].info` is the
    // authoritative metadata.
    enum both = q{
    {
      "owner":"o","name":"pkg","license":"Apache-2.0",
      "description":"top level description",
      "homepage":"https://example.com/top",
      "versions":[{"date":"2020-01-01T00:00:00Z","version":"1.0.0",
        "info":{"name":"pkg","license":"MIT","description":"info description",
                "homepage":"https://github.com/me/pkg"}}]
    }};
    PackageFacts f;
    assert(parsePackage(both, f));
    assert(f.license == "MIT");
    assert(f.description == "info description");
    assert(f.homepage == "https://github.com/me/pkg");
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
}

unittest
{
    // An errors object with members counts as errors present. (The previous
    // implementation ran `arrayLength` on the object text, which always
    // read 0, so this case silently scored as error-free.)
    PackageFacts f;
    assert(parsePackage(`{"name":"x","errors":{"a":1},"versions":[]}`, f));
    assert(f.errorsCount == 1);
    assert(parsePackage(`{"name":"x","errors":{},"versions":[]}`, f));
    assert(f.errorsCount == 0);
}
