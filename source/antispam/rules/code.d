/**
 * Allocation-free code-signal types shared by the scorer and host tooling.
 *
 * The actual repository scan lives in `antispam.repo` because it needs the GC
 * and the filesystem. This module only defines the plain data that is passed
 * into `scorePackage`, so the core remains `-betterC`/wasm compatible.
 */
module antispam.rules.code;

import antispam.text : clamp01;

struct CodeStats
{
    bool available;
    bool hasGit;

    uint fileCount;
    uint dFileCount;
    uint testFiles;
    /// dub.json / dub.sdl files found. Used by `codeRisk`.
    uint buildFiles;
    /// Collected for reporting only; not used by `codeRisk`.
    uint totalBytes;
    /// Collected for reporting only; not used by `codeRisk`.
    uint dBytes;

    /// Collected for reporting only; not used by `codeRisk`.
    uint lineCount;
    uint codeLines;
    uint commentLines;
    /// Collected for reporting only; not used by `codeRisk`.
    uint blankLines;

    uint declarationCount;
    uint importCount;
    uint unittestBlocks;

    long firstCommitUnix;
    /// Collected for reporting only; not used by `codeRisk`. An abandoned
    /// package is not spam, so recency of the last commit carries no risk.
    long lastCommitUnix;
    long oldestFileAddedUnix;
}

/**
 * Convert repository code statistics into a risk in [0, 1].
 *
 * A repository with no D sources is the strongest signal. Small, test-free
 * snippets are moderately suspicious; a larger codebase with declarations and
 * unittests is treated as evidence of a real package.
 */
pure nothrow @nogc @safe
float codeRisk(const CodeStats s)
{
    if (!s.available)
        return 0.50f;
    if (s.dFileCount == 0)
        return 0.95f;

    float r = 0.45f;

    if (s.codeLines >= 1000)
        r -= 0.20f;
    else if (s.codeLines >= 300)
        r -= 0.12f;
    else if (s.codeLines >= 80)
        r -= 0.05f;

    if (s.declarationCount >= 30)
        r -= 0.15f;
    else if (s.declarationCount >= 8)
        r -= 0.08f;
    else if (s.declarationCount >= 3)
        r -= 0.03f;
    else if (s.declarationCount == 0)
        r += 0.10f;

    if (s.importCount >= 5)
        r -= 0.08f;
    else if (s.importCount >= 1)
        r -= 0.02f;
    else
        r += 0.05f;

    if (s.unittestBlocks >= 3)
        r -= 0.07f;
    else if (s.unittestBlocks >= 1)
        r -= 0.03f;

    if (s.commentLines >= 20)
        r -= 0.05f;

    if (s.codeLines < 20)
        r += 0.12f;
    else if (s.codeLines < 50)
        r += 0.08f;

    if (s.dFileCount == 1 && s.codeLines < 50)
        r += 0.08f;

    if (s.testFiles == 0 && s.codeLines >= 300)
        r += 0.03f;

    // A dub package ships a dub.json or dub.sdl. Only its presence counts:
    // a wrapper request may simply not have reported it.
    if (s.buildFiles > 0)
        r -= 0.05f;

    return clamp01(r);
}

unittest
{
    CodeStats empty;
    assert(codeRisk(empty) == 0.50f);

    CodeStats noSource;
    noSource.available = true;
    assert(codeRisk(noSource) == 0.95f);

    CodeStats tiny;
    tiny.available = true;
    tiny.dFileCount = 1;
    tiny.codeLines = 8;
    assert(codeRisk(tiny) > 0.75f);

    CodeStats substantial;
    substantial.available = true;
    substantial.dFileCount = 12;
    substantial.codeLines = 2400;
    substantial.declarationCount = 48;
    substantial.importCount = 21;
    substantial.unittestBlocks = 9;
    substantial.commentLines = 160;
    substantial.testFiles = 4;
    assert(codeRisk(substantial) < 0.20f);
}

unittest
{
    // A dub package ships a dub.json or dub.sdl, so its presence is positive
    // evidence. Its absence must not be penalised: the wrapper-request path
    // may not have scanned the repository at all, and treating "not reported"
    // as "missing" is the conflation that made absent code scans look risky.
    CodeStats withBuild;
    withBuild.available = true;
    withBuild.dFileCount = 4;
    withBuild.codeLines = 400;
    withBuild.declarationCount = 12;
    withBuild.importCount = 5;
    withBuild.buildFiles = 1;

    CodeStats withoutBuild = withBuild;
    withoutBuild.buildFiles = 0;

    assert(codeRisk(withBuild) < codeRisk(withoutBuild),
        "a build file must lower the code risk");
}
