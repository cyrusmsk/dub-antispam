/**
 * Allocation-free code-signal types shared by the scorer and host tooling.
 *
 * The actual repository scan lives in `antispam.repo` because it needs the GC
 * and the filesystem. This module only defines the plain data that is passed
 * into `scorePackage`, so the core remains `-betterC`/wasm compatible.
 */
module antispam.rules.code;

struct CodeStats
{
    bool available;
    bool hasGit;

    uint fileCount;
    uint dFileCount;
    uint testFiles;
    uint buildFiles;
    uint totalBytes;
    uint dBytes;

    uint lineCount;
    uint codeLines;
    uint commentLines;
    uint blankLines;

    uint declarationCount;
    uint importCount;
    uint unittestBlocks;

    long firstCommitUnix;
    long lastCommitUnix;
    long oldestFileAddedUnix;
}

pure nothrow @nogc @safe
private float clamp01(float v)
{
    if (v < 0.0f)
        return 0.0f;
    if (v > 1.0f)
        return 1.0f;
    return v;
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
