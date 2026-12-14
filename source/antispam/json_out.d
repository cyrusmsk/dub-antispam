/**
 * JSON response writing for a score request: parse, evaluate, serialize.
 *
 * Shared by the wasm reactor ABI (`antispam.wasm`, fixed buffers) and the
 * stdin/stdout command (`antispam.main`, growable buffer) so both front-ends
 * emit byte-identical responses. The writer is allocation-free when the
 * output slice is: overflow is reported as `-2`, never silently truncated.
 */
module antispam.json_out;

import antispam.context : ScoreRequest, evaluateRequest, parseScoreRequest;
import antispam.rules.readme : ReadmeStats;
import antispam.rules.scoring : Evaluation;
import antispam.text : Str, contains;

struct JsonWriter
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

    /// Emit a slice that is already the body of a JSON string, with its escapes
    /// intact. Values echoed from the request are still encoded, so re-escaping
    /// them would double-encode the value.
    pure nothrow @nogc @safe
    void putStringBody(Str s)
    {
        putChar('"');
        putRaw(s);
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
    w.putStringBody(f.name);
    w.putRaw(",\"owner\":");
    w.putStringBody(f.owner);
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
    w.putStringBody(f.license);
    w.putRaw(",\"homepage\":");
    w.putStringBody(f.homepage);
    w.putRaw(",\"repo\":");
    if (f.hasRepository)
    {
        w.putChar('"');
        w.putRaw(f.repoKind);
        w.putChar('/');
        w.putRaw(f.repoOwner);
        w.putChar('/');
        w.putRaw(f.repoProject);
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

/// Parse and score `input`, writing the JSON response to `output`.
/// Returns bytes written, or `-2` when `output` is too small (the caller may
/// retry with a larger buffer; scoring is pure and idempotent).
pure nothrow @nogc @safe
int evaluateJson(Str input, char[] output)
{
    auto w = JsonWriter(output, 0, false);

    ScoreRequest req;
    if (!parseScoreRequest(input, req))
    {
        writeError(w, "invalid or empty score request");
        return w.finish;
    }

    ReadmeStats readme;
    auto eval = evaluateRequest(req, readme);
    writeEvaluation(w, req, eval, readme);
    return w.finish;
}

unittest
{
    // A valid request must produce exactly one self-contained JSON object.
    char[8192] buffer = void;
    enum request = `{"package":{"name":"pkg","owner":"o"},` ~
        `"author":{"otherPackages":[]}}`;

    int written = evaluateJson(request, buffer[]);
    assert(written > 0, "a valid request must produce output");

    Str json = buffer[0 .. cast(size_t) written];
    assert(json[0] == '{' && json[$-1] == '}',
        "output must be one JSON object");
    assert(contains(json, `"ok":true`));
    assert(contains(json, `"risk":`));
    assert(contains(json, `"spam":`));
    assert(contains(json, `"signals":{`));
    assert(contains(json, `"reasons":[`));
    assert(contains(json, `"name":"pkg"`));
}

unittest
{
    // Invalid input must produce a structured error rather than a truncated
    // success object.
    char[8192] buffer = void;
    int written = evaluateJson(`not json at all`, buffer[]);

    assert(written > 0, "an invalid request must still produce output");

    Str json = buffer[0 .. cast(size_t) written];
    assert(contains(json, `"ok":false`));
    assert(contains(json, `"error":`));
}

unittest
{
    // A buffer too small for the result must be reported, not silently
    // truncated into something that still looks like valid JSON.
    char[8] tiny = void;
    int written = evaluateJson(
        `{"package":{"name":"pkg","owner":"o"}}`, tiny[]);
    assert(written == -2, "output overflow must be reported as -2");
}

unittest
{
    // Fixed-point output must round rather than truncate, handle negatives, and
    // survive the extremes of `long`.
    char[64] buf = void;

    auto one = JsonWriter(buf[], 0, false);
    one.putFixed1(42.5f);
    assert(buf[0 .. one.len] == "42.5");

    auto three = JsonWriter(buf[], 0, false);
    three.putFixed3(0.25f);
    assert(buf[0 .. three.len] == "0.250");

    auto negative = JsonWriter(buf[], 0, false);
    negative.putFixed1(-3.5f);
    assert(buf[0 .. negative.len] == "-3.5");

    auto int64 = JsonWriter(buf[], 0, false);
    int64.putLong(-42);
    assert(buf[0 .. int64.len] == "-42");

    auto minLong = JsonWriter(buf[], 0, false);
    minLong.putLong(long.min);
    assert(buf[0 .. minLong.len] == "-9223372036854775808",
        "long.min must not overflow");
}

unittest
{
    // String output must escape the characters that would break the JSON.
    char[64] buf = void;
    auto w = JsonWriter(buf[], 0, false);
    w.putString("a\"b\\c\nd");
    assert(buf[0 .. w.len] == `"a\"b\\c\nd"`);
}

unittest
{
    // Values echoed from the request are already JSON string bodies: their
    // escapes are still encoded. Re-escaping them turns `a\"b\\c` into
    // `a\\\"b\\\\c`, so a JavaScript caller decodes literal backslashes instead
    // of the original characters.
    char[4096] buffer = void;
    enum request = `{"package":{"name":"a\"b\\c","owner":"o"}}`;
    int written = evaluateJson(request, buffer[]);
    assert(written > 0);

    Str json = buffer[0 .. cast(size_t) written];
    assert(contains(json, `"name":"a\"b\\c"`),
        "input escapes must not be double-escaped in the output");
    assert(contains(json, `"owner":"o"`));
}
