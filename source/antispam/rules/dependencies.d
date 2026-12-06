/**
 * Dependency-quality signal.
 *
 * A package that depends on well-maintained registry packages is more likely
 * legitimate. Unknown dependencies, git/path dependencies, and very large or
 * empty dependency sets are mildly suspicious.
 */
module antispam.rules.dependencies;

import antispam.rules.package_info : PackageFacts;
import antispam.text;

/// Download count of a dependency, supplied by the host (or wasm caller).
struct DepInfo
{
    Str name;
    long downloads;
}

struct DepStats
{
    uint count;
    uint knownCount;
    uint popularCount;
    uint unknownCount;
    uint pathOrGitCount;
    uint exactCount;
    uint broadCount;
    float risk;
}

enum popularDependencyDownloads = 1000;

pure nothrow @nogc @safe
private float clamp01(float v)
{
    if (v < 0.0f)
        return 0.0f;
    if (v > 1.0f)
        return 1.0f;
    return v;
}

private pure nothrow @nogc @safe
size_t findDepIndex(const DepInfo[] known, Str name)
{
    foreach (i, ref dep; known)
        if (ieq(dep.name, name))
            return i;
    return size_t.max;
}

private pure nothrow @nogc @safe
bool isPathOrGit(Str spec)
{
    return startsWithI(spec, "path") ||
        startsWithI(spec, "git+") ||
        startsWithI(spec, "http://") ||
        startsWithI(spec, "https://") ||
        containsI(spec, ".git");
}

private pure nothrow @nogc @safe
bool isExact(Str spec)
{
    return startsWith(spec, "==");
}

private pure nothrow @nogc @safe
bool isBroad(Str spec)
{
    Str s = trim(spec);
    return s.length == 0 || contains(s, "*") || ieq(s, "~master") ||
        ieq(s, ">=0.0.0");
}

/// Score the dependencies of one package.
pure nothrow @nogc @safe
DepStats analyzeDependencies(const PackageFacts* facts, const DepInfo[] known)
{
    DepStats st;
    st.count = facts.depCount;

    if (st.count == 0)
    {
        st.risk = 0.55f;
        return st;
    }

    foreach (i; 0 .. facts.depCount)
    {
        Str name = facts.depNames[i];
        Str spec = facts.depVersions[i];

        if (isPathOrGit(spec))
            ++st.pathOrGitCount;
        if (isExact(spec))
            ++st.exactCount;
        if (isBroad(spec))
            ++st.broadCount;

        size_t knownIndex = findDepIndex(known, name);
        if (knownIndex == size_t.max || known[knownIndex].downloads <= 0)
        {
            ++st.unknownCount;
        }
        else
        {
            ++st.knownCount;
            if (known[knownIndex].downloads >= popularDependencyDownloads)
                ++st.popularCount;
        }
    }

    float base;
    if (st.count <= 10)
        base = 0.45f;
    else if (st.count <= 25)
        base = 0.40f;
    else
        base = 0.50f;

    float countF = cast(float) st.count;
    base -= 0.25f * (cast(float) st.popularCount / countF);
    base += 0.30f * (cast(float) st.unknownCount / countF);
    if (st.pathOrGitCount > 0)
        base += 0.25f;

    st.risk = clamp01(base);
    return st;
}

unittest
{
    PackageFacts f;
    f.depCount = 2;
    f.depTotal = 2;
    f.depNames[0] = "vibe-d";
    f.depVersions[0] = "~>0.9.0";
    f.depNames[1] = "mir-ion";
    f.depVersions[1] = "~>2.0.0";

    DepInfo[2] known;
    known[0] = DepInfo("vibe-d", 500_000);
    known[1] = DepInfo("mir-ion", 20_000);

    auto good = analyzeDependencies(&f, known[]);
    assert(good.unknownCount == 0);
    assert(good.popularCount == 2);
    assert(good.risk < 0.30f);

    DepInfo[2] unknownDeps;
    unknownDeps[0] = DepInfo("vibe-d", 500_000);
    auto mixed = analyzeDependencies(&f, unknownDeps[0 .. 1]);
    assert(mixed.unknownCount == 1);
    assert(mixed.risk > good.risk);
}
