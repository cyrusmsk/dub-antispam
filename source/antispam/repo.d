/**
 * Host-side repository analysis and optional cloning.
 *
 * This module is intentionally not part of the wasm build: it needs the
 * filesystem, the GC, and the `git` executable. It produces a plain `CodeStats`
 * value that the allocation-free scorer can consume (including from a wrapper
 * request in the browser).
 */
module antispam.repo;

import std.algorithm : endsWith;
import std.array : split;
import std.conv : to;
import std.file : SpanMode, dirEntries, exists, isDir, mkdirRecurse, read;
import std.path : baseName, dirName, extension, pathSplitter;
import std.process : execute;
import std.string : indexOf, splitLines, startsWith, strip, toLower;

import antispam.rules.code : CodeStats;
import antispam.text : Str, isWordChar;

private static immutable string[] ignoredDirs = [
    ".git",
    ".dub",
    ".cache",
    "node_modules",
    "build",
    "docs",
];

private static immutable string[] controlKeywords = [
    "if",
    "for",
    "foreach",
    "foreach_reverse",
    "while",
    "switch",
    "catch",
    "version",
    "static if",
    "else",
    "do",
    "try",
    "return",
    "assert",
    "with",
    "scope",
    "pragma",
    "case",
    "default",
    "goto",
];

private static immutable string[] declarationKeywords = [
    "struct",
    "class",
    "interface",
    "union",
    "enum",
    "template",
    "mixin template",
    "alias",
];

private bool startsWithWord(string line, string word) pure nothrow @safe
{
    if (!line.startsWith(word))
        return false;
    return line.length == word.length || !isWordChar(line[word.length]);
}

private bool isControlLine(string line) pure nothrow @safe
{
    foreach (keyword; controlKeywords)
        if (startsWithWord(line, keyword))
            return true;
    return false;
}

private bool isIgnoredPath(string path)
{
    foreach (part; path.pathSplitter)
        foreach (ignored; ignoredDirs)
            if (part == ignored)
                return true;
    return false;
}

private bool isTestPath(string path)
{
    auto lower = path.toLower;
    if (lower.indexOf("/tests/") >= 0 || lower.indexOf("/test/") >= 0)
        return true;
    auto name = baseName(lower);
    return name.startsWith("test") || name.endsWith("_test.d");
}

private void analyzeDFile(string path, ref CodeStats stats)
{
    // Read raw bytes rather than `readText`: `readText` validates UTF-8 and
    // throws, and skipping the file on a single stray byte would zero its code
    // statistics and can push a legitimate package over the "almost no D
    // source code" hard floor. Nothing here needs decoded text.
    string text;
    try
        text = cast(string) read(path);
    catch (Exception)
        return;

    stats.dBytes += cast(ulong) text.length;

    auto lines = text.splitLines();
    stats.lineCount += cast(uint) lines.length;

    foreach (line; lines)
    {
        auto trimmed = line.strip();
        if (trimmed.length == 0)
        {
            ++stats.blankLines;
            continue;
        }
        if (trimmed.startsWith("//") || trimmed.startsWith("/*") ||
            trimmed.startsWith("*"))
        {
            ++stats.commentLines;
            continue;
        }

        ++stats.codeLines;

        bool isKeywordDeclaration = false;

        if (trimmed.startsWith("import ") ||
            trimmed.startsWith("public import ") ||
            trimmed.startsWith("private import ") ||
            trimmed.startsWith("static import "))
            ++stats.importCount;

        if (startsWithWord(trimmed, "unittest"))
            ++stats.unittestBlocks;

        foreach (keyword; declarationKeywords)
        {
            if (startsWithWord(trimmed, keyword))
            {
                ++stats.declarationCount;
                isKeywordDeclaration = true;
                break;
            }
        }

        // A cheap top-level function proxy: no indentation, a parameter list,
        // and either a body or a declaration terminator. Calls inside function
        // bodies are normally indented, and control statements are excluded.
        // Skipped when the line already matched a declaration keyword, so a
        // templated `struct Foo(T) {` is not counted twice.
        if (!isKeywordDeclaration &&
            line.length == trimmed.length &&
            trimmed.indexOf('(') >= 0 &&
            (trimmed.endsWith("{") || trimmed.endsWith(";")) &&
            trimmed.indexOf('=') < 0 &&
            !isControlLine(trimmed))
            ++stats.declarationCount;
    }
}

private string runGit(string path, string[] args, out bool ok)
{
    ok = false;
    try
    {
        auto result = execute(["git", "-C", path] ~ args);
        if (result.status == 0)
        {
            ok = true;
            return result.output;
        }
    }
    catch (Exception)
    {
    }
    return null;
}

private void analyzeGit(string path, ref CodeStats stats)
{
    bool ok;
    auto inside = runGit(path, ["rev-parse", "--is-inside-work-tree"], ok);
    if (!ok || inside.strip() != "true")
        return;

    stats.hasGit = true;

    auto roots = runGit(path, ["rev-list", "--max-parents=0", "--timestamp", "HEAD"], ok);
    if (ok)
    {
        foreach (line; roots.splitLines())
        {
            auto parts = line.strip().split(" ");
            if (parts.length == 0 || parts[0].length == 0)
                continue;
            try
            {
                long timestamp = parts[0].to!long;
                if (timestamp > 0 &&
                    (stats.firstCommitUnix == 0 || timestamp < stats.firstCommitUnix))
                    stats.firstCommitUnix = timestamp;
            }
            catch (Exception)
            {
            }
        }
    }

    auto last = runGit(path, ["log", "-1", "--format=%ct"], ok);
    if (ok)
    {
        try
        {
            auto value = last.strip();
            if (value.length > 0)
                stats.lastCommitUnix = value.to!long;
        }
        catch (Exception)
        {
        }
    }

    // `--reverse` gives commits oldest first. The first commit that adds any
    // file is a good proxy for the age of the oldest file in the repository.
    auto additions = runGit(path,
        ["log", "--reverse", "--diff-filter=A", "--format=commit:%ct",
         "--name-only"], ok);
    if (!ok)
        return;

    long current;
    foreach (line; additions.splitLines())
    {
        auto value = line.strip();
        if (value.length == 0)
            continue;
        if (value.startsWith("commit:"))
        {
            try
                current = value[7 .. $].to!long;
            catch (Exception)
                current = 0;
            continue;
        }
        if (current > 0 &&
            (stats.oldestFileAddedUnix == 0 ||
             current < stats.oldestFileAddedUnix))
            stats.oldestFileAddedUnix = current;
    }
}

/// Walk a checkout and collect code + git-history facts.
CodeStats analyzeRepository(string path)
{
    CodeStats stats;
    if (!exists(path) || !isDir(path))
        return stats;

    stats.available = true;

    try
    {
        // `followSymlink=false`: a checkout is untrusted input, and a symlink
        // inside it must not let the scan walk outside the repository (or
        // recurse through a symlink loop).
        foreach (entry; dirEntries(path, SpanMode.depth, false))
        {
            if (!entry.isFile)
                continue;
            if (isIgnoredPath(entry.name))
                continue;

            ++stats.fileCount;
            try
                stats.totalBytes += cast(ulong) entry.size;
            catch (Exception)
            {
            }

            auto lower = entry.name.toLower;
            if (lower.endsWith("dub.json") || lower.endsWith("dub.sdl"))
                ++stats.buildFiles;

            auto ext = extension(lower);
            if (ext == ".d" || ext == ".di")
            {
                ++stats.dFileCount;
                if (isTestPath(lower))
                    ++stats.testFiles;
                analyzeDFile(entry.name, stats);
            }
        }
    }
    catch (Exception)
    {
    }

    analyzeGit(path, stats);
    return stats;
}

/// Build a clone URL from registry repository fields.
string repositoryUrl(Str kind, Str owner, Str project)
{
    if (owner.length == 0 || project.length == 0)
        return null;

    auto k = cast(string) kind;
    if (k.length == 0)
        k = "github";

    string baseUrl;
    switch (k)
    {
        case "github":
            baseUrl = "https://github.com/";
            break;
        case "gitlab":
            baseUrl = "https://gitlab.com/";
            break;
        case "bitbucket":
            baseUrl = "https://bitbucket.org/";
            break;
        case "codeberg":
            baseUrl = "https://codeberg.org/";
            break;
        default:
            return null;
    }

    return baseUrl ~ cast(string) owner ~ "/" ~ cast(string) project;
}

/**
 * True when `url` uses a transport we are willing to hand to `git clone`.
 *
 * The URL comes from registry data, so anything that is not an explicit remote
 * URL is refused rather than passed through: without this check a value such as
 * `--upload-pack=<command>` would be parsed by git as an option and executed.
 */
private bool isCloneUrl(string url) pure nothrow @safe
{
    foreach (scheme; ["https://", "http://", "git://", "ssh://"])
        if (url.startsWith(scheme))
            return true;
    return false;
}

private void removeQuietly(string path) nothrow
{
    import std.file : remove;
    try
        remove(path);
    catch (Exception)
    {
    }
}

/**
 * Run `git` with a deadline, capturing its output into `logPath`.
 *
 * `std.process.execute` has no timeout, so a remote that accepts the connection
 * and then stalls would block the caller forever. Redirecting to a file instead
 * of a pipe also means a large amount of output cannot deadlock the child.
 *
 * Not `nothrow`: `std.stdio.File`'s destructor is not `nothrow`. Callers must
 * invoke this inside a `try`/`catch`.
 */
private bool runGitBounded(string[] args, string logPath, uint timeoutSeconds,
    out string output)
{
    import core.thread : Thread;
    import core.time : MonoTime, msecs, seconds;
    import std.file : remove;
    import std.process : Config, Pid, kill, spawnProcess, tryWait, wait;
    import std.stdio : File, stdin;

    output = null;

    File log = File(logPath, "w");
    scope(exit) removeQuietly(logPath);

    Pid pid = spawnProcess(args, stdin, log, log, null, Config.none);

    immutable deadline = MonoTime.currTime + seconds(timeoutSeconds);
    bool ok = false;
    bool timedOut = false;

    while (true)
    {
        auto result = tryWait(pid);
        if (result.terminated)
        {
            ok = result.status == 0;
            break;
        }
        if (MonoTime.currTime >= deadline)
        {
            timedOut = true;
            break;
        }
        Thread.sleep(25.msecs);
    }

    if (timedOut)
    {
        kill(pid);
        wait(pid);
    }

    log.close();

    try
        output = cast(string) read(logPath);
    catch (Exception)
    {
    }

    if (timedOut)
        output = "git timed out after " ~ timeoutSeconds.to!string ~ "s";

    return ok;
}

/**
 * Clone `url` into `target`.
 *
 * `fullHistory` must stay true when the caller wants `git log` dates. A shallow
 * clone is enough for code statistics only. The clone is abandoned after
 * `timeoutSeconds`, and nothing is left behind at `target` on failure.
 */
bool cloneRepository(string url, string target, out string error,
    bool fullHistory = true, uint timeoutSeconds = 300) nothrow
{
    try
    {
        if (!isCloneUrl(url))
        {
            error = "refusing to clone a URL without a known scheme: " ~ url;
            return false;
        }

        if (exists(target))
        {
            error = "target already exists: " ~ target;
            return false;
        }

        // Create only the parent: git creates `target` itself and removes it
        // again when the clone fails, whereas pre-creating it would leave an
        // empty directory behind on every failure.
        auto parent = dirName(target);
        if (parent.length > 0 && !exists(parent))
            mkdirRecurse(parent);

        string[] args = ["git", "clone", "--quiet"];
        if (!fullHistory)
            args ~= "--depth=1";
        // `--` keeps a hostile URL from being read as an option.
        args ~= "--";
        args ~= url;
        args ~= target;

        string output;
        if (!runGitBounded(args, target ~ ".antispam-git.log", timeoutSeconds,
            output))
        {
            error = output.length > 0 ? output : "git clone failed";
            return false;
        }
        return true;
    }
    catch (Exception e)
    {
        error = e.msg;
        return false;
    }
}

unittest
{
    // A registry-supplied URL must never reach git as an option: `git clone`
    // without a `--` separator parses a leading `-` as a flag, and
    // `--upload-pack` runs an arbitrary command.
    import std.file : rmdirRecurse, tempDir;
    import std.path : buildPath;

    auto dir = buildPath(tempDir(), "dub-antispam-clone-reject");
    if (exists(dir))
        rmdirRecurse(dir);

    string err;
    assert(!cloneRepository("--upload-pack=touch /tmp/pwned", dir, err),
        "an option-like URL must be rejected");
    assert(err.length > 0, "a rejected URL must report an error");
    assert(!exists(dir), "no directory may be created for a rejected URL");

    assert(!cloneRepository("not a url", dir, err),
        "a URL without a known scheme must be rejected");
    assert(!exists(dir), "no directory may be created for a rejected URL");

    // An existing target is still refused.
    mkdirRecurse(dir);
    assert(!cloneRepository("https://example.com/x.git", dir, err),
        "an existing target must be refused");
    rmdirRecurse(dir);
}

unittest
{
    // A checkout is untrusted input. A symlink inside it must not let the scan
    // walk outside the repository (or recurse through a symlink loop): the
    // scanner only needs the files the repository actually contains.
    import std.file : mkdirRecurse, rmdirRecurse, symlink, tempDir, write;
    import std.path : buildPath;

    auto root = buildPath(tempDir(), "dub-antispam-symlink-test");
    if (exists(root))
        rmdirRecurse(root);
    mkdirRecurse(root);
    scope(exit) rmdirRecurse(root);

    auto repo = buildPath(root, "repo");
    auto outside = buildPath(root, "outside");
    mkdirRecurse(repo);
    mkdirRecurse(outside);

    write(buildPath(repo, "inside.d"), "module inside;\nvoid main() {}\n");
    write(buildPath(outside, "outside.d"),
        "module outside;\nvoid main() {}\n");

    try
        symlink(outside, buildPath(repo, "link"));
    catch (Exception)
        return; // platform does not allow creating symlinks here

    auto stats = analyzeRepository(repo);
    assert(stats.dFileCount == 1,
        "the scanner followed a symlink out of the checkout");
    assert(stats.codeLines == 2,
        "the scanner read code through a symlink out of the checkout");
}

unittest
{
    // A clone that never responds must not block forever: a hostile or merely
    // unreachable remote would otherwise hang the host tool indefinitely.
    import std.file : rmdirRecurse, tempDir;
    import std.path : buildPath;
    import std.socket : AddressFamily, InternetAddress, ProtocolType, Socket,
        SocketType;

    auto listener = new Socket(AddressFamily.INET, SocketType.STREAM,
        ProtocolType.TCP);
    listener.bind(new InternetAddress("127.0.0.1", 0));
    listener.listen(1);
    auto port = (cast(InternetAddress) listener.localAddress).port;

    auto dir = buildPath(tempDir(), "dub-antispam-clone-timeout");
    if (exists(dir))
        rmdirRecurse(dir);

    string err;
    // The listener accepts the connection but never replies, so git waits.
    bool ok = cloneRepository(
        "http://127.0.0.1:" ~ port.to!string ~ "/x.git", dir, err, true, 1);

    listener.close();

    assert(!ok, "a clone that never responds must not succeed");
    assert(err.length > 0, "a timed-out clone must report an error");
    assert(!exists(dir), "no directory may be left behind after a timeout");
}

unittest
{
    // A declaration must be counted once. Templated declarations match both the
    // declaration-keyword list and the top-level function proxy, and counting
    // them twice inflates `declarationCount`, which gates `strongCode`.
    import std.file : rmdirRecurse, tempDir, write;
    import std.path : buildPath;

    auto dir = buildPath(tempDir(), "dub-antispam-decls-test");
    if (exists(dir))
        rmdirRecurse(dir);
    mkdirRecurse(dir);
    scope(exit) rmdirRecurse(dir);

    write(buildPath(dir, "a.d"),
        "module a;\n" ~
        "struct Foo(T) {\n    T x;\n}\n" ~
        "class Bar(int N) {\n}\n" ~
        "void main() {\n}\n");

    auto stats = analyzeRepository(dir);
    assert(stats.dFileCount == 1);
    assert(stats.declarationCount == 3,
        "expected 3 declarations (struct, class, main), got " ~
        stats.declarationCount.to!string);
}

unittest
{
    // A source file that is not valid UTF-8 must still be counted. `readText`
    // validates UTF-8 and throws; swallowing that leaves the file contributing
    // zero lines, which can push a legitimate package over the "almost no D
    // source code" hard floor.
    import std.file : rmdirRecurse, tempDir, write;
    import std.path : buildPath;

    auto dir = buildPath(tempDir(), "dub-antispam-encoding-test");
    if (exists(dir))
        rmdirRecurse(dir);
    mkdirRecurse(dir);
    scope(exit) rmdirRecurse(dir);

    // 0xE9 is "e-acute" in Latin-1 and an invalid UTF-8 lead byte on its own.
    ubyte[] latin1 = cast(ubyte[])
        "module a;\n// caf\xE9 au lait\nvoid main() {\n    int x = 1;\n}\n";
    write(buildPath(dir, "a.d"), latin1);

    auto stats = analyzeRepository(dir);
    assert(stats.dFileCount == 1);
    assert(stats.lineCount == 5,
        "non-UTF-8 file was dropped: lineCount=" ~ stats.lineCount.to!string);
    assert(stats.commentLines == 1,
        "non-UTF-8 file was dropped: commentLines=" ~
        stats.commentLines.to!string);
    assert(stats.codeLines == 4,
        "non-UTF-8 file was dropped: codeLines=" ~ stats.codeLines.to!string);
    assert(stats.declarationCount == 1,
        "non-UTF-8 file was dropped: declarationCount=" ~
        stats.declarationCount.to!string);
}
