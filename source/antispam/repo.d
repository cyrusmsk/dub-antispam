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
import std.file : SpanMode, dirEntries, exists, isDir, mkdirRecurse, readText;
import std.path : baseName, extension, pathSplitter;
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
    string text;
    try
        text = readText(path);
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
                break;
            }
        }

        // A cheap top-level function proxy: no indentation, a parameter list,
        // and either a body or a declaration terminator. Calls inside function
        // bodies are normally indented, and control statements are excluded.
        if (line.length == trimmed.length &&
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
        foreach (entry; dirEntries(path, SpanMode.depth))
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
 * Clone `url` into `target`.
 *
 * `fullHistory` must stay true when the caller wants `git log` dates. A shallow
 * clone is enough for code statistics only.
 */
bool cloneRepository(string url, string target, out string error,
    bool fullHistory = true) nothrow
{
    try
    {
        if (exists(target))
        {
            error = "target already exists: " ~ target;
            return false;
        }

        mkdirRecurse(target);

        string[] args = ["git", "clone", "--quiet"];
        if (!fullHistory)
            args ~= "--depth=1";
        args ~= url;
        args ~= target;

        auto result = execute(args);
        if (result.status != 0)
        {
            error = result.output;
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
    assert(repositoryUrl("github", "owner", "project") ==
        "https://github.com/owner/project");
    assert(repositoryUrl("gitlab", "owner", "project") ==
        "https://gitlab.com/owner/project");
    assert(repositoryUrl("unknown", "owner", "project") is null);
}
