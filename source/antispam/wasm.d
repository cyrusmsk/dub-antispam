/**
 * WebAssembly ABI for dub-antispam.
 *
 * Build with:
 *   scripts/build-wasm.sh
 *
 * The module has no imports and no heap: callers write JSON into the exported
 * input buffer, call `antispam_evaluate`, then read JSON from the exported
 * output buffer. This makes it safe to run inside a Web Worker.
 */
module antispam.wasm;

import antispam.context : ScoreRequest, parseScoreRequest;
import antispam.rules.dependencies : analyzeDependencies;
import antispam.rules.package_info : PackageFacts;
import antispam.rules.readme : ReadmeStats, analyzeReadme;
import antispam.rules.scoring : Evaluation, scorePackage;
import antispam.text : Str;

private enum inputCapacity = 8 * 1024 * 1024;
private enum outputCapacity = 128 * 1024;
private enum abiVersion = 2;

// `= void` keeps these large static buffers out of the wasm data section.
// WebAssembly linear memory starts zeroed, so no initialization is needed.
private __gshared char[inputCapacity] inputBuffer = void;
private __gshared char[outputCapacity] outputBuffer = void;

private struct JsonWriter
{
    char[] buf;
    size_t len;
    bool overflow;

    pure nothrow @nogc @safe
    void putChar(char c)
    {
        if (len < buf.length)
            buf[len++] = c;
        else
            overflow = true;
    }

    pure nothrow @nogc @safe
    void putRaw(Str s)
    {
        foreach (c; s)
            putChar(c);
    }

    pure nothrow @nogc @safe
    void putLong(long value)
    {
        ulong mag;
        if (value < 0)
        {
            putChar('-');
            mag = cast(ulong) (-(value + 1)) + 1;
        }
        else
            mag = cast(ulong) value;

        char[24] digits;
        size_t n = 0;
        do
        {
            digits[n++] = cast(char) ('0' + mag % 10);
            mag /= 10;
        }
        while (mag != 0);

        while (n > 0)
            putChar(digits[--n]);
    }

    pure nothrow @nogc @safe
    void putUint(ulong value)
    {
        char[24] digits;
        size_t n = 0;
        do
        {
            digits[n++] = cast(char) ('0' + value % 10);
            value /= 10;
        }
        while (value != 0);

        while (n > 0)
            putChar(digits[--n]);
    }

    pure nothrow @nogc @safe
    void putFixed1(float value)
    {
        int scaled = cast(int) (value * 10.0f + (value >= 0 ? 0.5f : -0.5f));
        if (scaled < 0)
        {
            putChar('-');
            scaled = -scaled;
        }
        putUint(cast(ulong) (scaled / 10));
        putChar('.');
        putChar(cast(char) ('0' + scaled % 10));
    }

    pure nothrow @nogc @safe
    void putFixed3(float value)
    {
        int scaled = cast(int) (value * 1000.0f + (value >= 0 ? 0.5f : -0.5f));
        if (scaled < 0)
        {
            putChar('-');
            scaled = -scaled;
        }
        putUint(cast(ulong) (scaled / 1000));
        putChar('.');
        uint frac = cast(uint) (scaled % 1000);
        putChar(cast(char) ('0' + (frac / 100) % 10));
        putChar(cast(char) ('0' + (frac / 10) % 10));
        putChar(cast(char) ('0' + frac % 10));
    }

    private pure nothrow @nogc @safe
    void putStringContents(Str s)
    {
        foreach (c; s)
        {
            if (c == '"' || c == '\\')
            {
                putChar('\\');
                putChar(c);
            }
            else if (c == '\n')
            {
                putChar('\\');
                putChar('n');
            }
            else if (c == '\r')
            {
                putChar('\\');
                putChar('r');
            }
            else if (c == '\t')
            {
                putChar('\\');
                putChar('t');
            }
            else if (cast(ubyte) c < 0x20)
            {
                putRaw("\\u00");
                char hi = cast(char) (cast(ubyte) c >> 4);
                char lo = cast(char) (cast(ubyte) c & 0x0f);
                putChar(hi < 10 ? cast(char) ('0' + hi)
                    : cast(char) ('a' + hi - 10));
                putChar(lo < 10 ? cast(char) ('0' + lo)
                    : cast(char) ('a' + lo - 10));
            }
            else
                putChar(c);
        }
    }

    pure nothrow @nogc @safe
    void putString(Str s)
    {
        putChar('"');
        putStringContents(s);
        putChar('"');
    }

    pure nothrow @nogc @safe
    int finish()
    {
        return overflow ? -2 : cast(int) len;
    }
}

private pure nothrow @nogc @safe
void writeError(ref JsonWriter w, Str message)
{
    w.putRaw("{\"ok\":false,\"error\":");
    w.putString(message);
    w.putRaw("}");
}

private pure nothrow @nogc @safe
void writeSignal(ref JsonWriter w, Str name, float value)
{
    w.putString(name);
    w.putChar(':');
    w.putFixed3(value);
}

private pure nothrow @nogc @safe
void writeEvaluation(ref JsonWriter w, const ref ScoreRequest req,
    const ref Evaluation e, const ReadmeStats readme)
{
    const f = &req.packageFacts;

    w.putRaw("{\"ok\":true,\"risk\":");
    w.putFixed1(e.risk);
    w.putRaw(",\"spam\":");
    w.putRaw(e.spam ? "true" : "false");
    w.putRaw(",\"threshold\":");
    w.putFixed1(req.config.spamThreshold);

    w.putRaw(",\"signals\":{");
    writeSignal(w, "author", e.signals.author);
    w.putChar(',');
    writeSignal(w, "metadata", e.signals.metadata);
    w.putChar(',');
    writeSignal(w, "readme", e.signals.readme);
    w.putChar(',');
    writeSignal(w, "dependencies", e.signals.dependencies);
    w.putChar(',');
    writeSignal(w, "project", e.signals.project);
    w.putChar(',');
    writeSignal(w, "timing", e.signals.timing);
    w.putChar(',');
    writeSignal(w, "code", e.signals.code);
    w.putRaw("},\"timingAvailable\":");
    w.putRaw(e.signals.timingAvailable ? "true" : "false");
    w.putRaw(",\"codeAvailable\":");
    w.putRaw(e.signals.codeAvailable ? "true" : "false");

    w.putRaw(",\"reasons\":[");
    foreach (i; 0 .. e.reasonCount)
    {
        if (i > 0)
            w.putChar(',');
        w.putString(e.reasons[i]);
    }
    w.putRaw("]");

    w.putRaw(",\"facts\":{\"name\":");
    w.putString(f.name);
    w.putRaw(",\"owner\":");
    w.putString(f.owner);
    w.putRaw(",\"versions\":");
    w.putUint(f.versionCount);
    w.putRaw(",\"firstVersionUnix\":");
    w.putLong(f.firstVersionUnix);
    w.putRaw(",\"lastVersionUnix\":");
    w.putLong(f.lastVersionUnix);
    w.putRaw(",\"downloadsTotal\":");
    w.putLong(f.downloadsTotal);
    w.putRaw(",\"downloadsMonthly\":");
    w.putLong(f.downloadsMonthly);
    w.putRaw(",\"stars\":");
    w.putLong(f.stars);
    w.putRaw(",\"forks\":");
    w.putLong(f.forks);
    w.putRaw(",\"license\":");
    w.putString(f.license);
    w.putRaw(",\"homepage\":");
    w.putString(f.homepage);
    w.putRaw(",\"repo\":");
    if (f.hasRepository)
    {
        w.putChar('"');
        w.putStringContents(f.repoKind);
        w.putChar('/');
        w.putStringContents(f.repoOwner);
        w.putChar('/');
        w.putStringContents(f.repoProject);
        w.putChar('"');
    }
    else
        w.putString("");

    w.putRaw(",\"depCount\":");
    w.putUint(req.packageFacts.depCount);
    w.putRaw(",\"readmeLinks\":");
    w.putUint(readme.linkCount);
    w.putRaw(",\"readmeExternal\":");
    w.putUint(readme.externalLinks);
    w.putRaw(",\"readmeSuspicious\":");
    w.putUint(readme.suspiciousLinks);
    w.putRaw(",\"readmeDomains\":");
    w.putUint(readme.uniqueDomains);
    w.putRaw(",\"readmeCodeHints\":");
    w.putUint(readme.codeHints);
    w.putRaw(",\"readmeWords\":");
    w.putUint(readme.wordCount);

    w.putRaw(",\"code\":{\"available\":");
    w.putRaw(req.repo.code.available ? "true" : "false");
    w.putRaw(",\"files\":");
    w.putUint(req.repo.code.fileCount);
    w.putRaw(",\"dFiles\":");
    w.putUint(req.repo.code.dFileCount);
    w.putRaw(",\"lines\":");
    w.putUint(req.repo.code.codeLines);
    w.putRaw(",\"declarations\":");
    w.putUint(req.repo.code.declarationCount);
    w.putRaw(",\"imports\":");
    w.putUint(req.repo.code.importCount);
    w.putRaw(",\"unittests\":");
    w.putUint(req.repo.code.unittestBlocks);
    w.putRaw(",\"testFiles\":");
    w.putUint(req.repo.code.testFiles);
    w.putRaw(",\"firstCommitUnix\":");
    w.putLong(req.repo.code.firstCommitUnix);
    w.putRaw(",\"oldestFileUnix\":");
    w.putLong(req.repo.code.oldestFileAddedUnix);
    w.putRaw("}}}");
}

private pure nothrow @nogc @safe
int evaluateJson(Str input, char[] output)
{
    auto w = JsonWriter(output, 0, false);

    ScoreRequest req;
    if (!parseScoreRequest(input, req))
    {
        writeError(w, "invalid or empty score request");
        return w.finish;
    }

    auto readme = analyzeReadme(req.packageFacts.readme);
    auto deps = analyzeDependencies(&req.packageFacts,
        req.depInfos[0 .. req.depInfoCount]);
    auto eval = scorePackage(&req.packageFacts, req.author, deps, readme,
        req.repo, req.config);
    writeEvaluation(w, req, eval, readme);
    return w.finish;
}

// ---------------------------------------------------------------------------
// C ABI exported to JavaScript / workers
// ---------------------------------------------------------------------------

extern(C) export uint antispam_abi_version() nothrow @nogc
{
    return abiVersion;
}

extern(C) export char* antispam_input_ptr() nothrow @nogc
{
    return inputBuffer.ptr;
}

extern(C) export uint antispam_input_capacity() nothrow @nogc
{
    return cast(uint) inputBuffer.length;
}

extern(C) export char* antispam_output_ptr() nothrow @nogc
{
    return outputBuffer.ptr;
}

extern(C) export uint antispam_output_capacity() nothrow @nogc
{
    return cast(uint) outputBuffer.length;
}

/**
 * Score the JSON in the input buffer.
 *
 * Returns the number of bytes written to the output buffer, -1 for an invalid
 * length, or -2 when the output buffer is too small.
 */
extern(C) export int antispam_evaluate(uint inputLen) nothrow @nogc
{
    if (inputLen > inputBuffer.length)
        return -1;
    return evaluateJson(inputBuffer[0 .. inputLen], outputBuffer[]);
}
