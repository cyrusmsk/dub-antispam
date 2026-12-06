/**
 * Small allocation-free string helpers shared by the scoring core.
 *
 * Everything here works on slices and is usable from `-betterC` builds so the
 * same code can be compiled to WebAssembly.
 */
module antispam.text;

alias Str = const(char)[];

pure nothrow @nogc @safe
bool isJsonWs(char c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

pure nothrow @nogc @safe
bool isAsciiDigit(char c)
{
    return c >= '0' && c <= '9';
}

pure nothrow @nogc @safe
bool isAsciiAlpha(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

pure nothrow @nogc @safe
bool isWordChar(char c)
{
    return isAsciiAlpha(c) || isAsciiDigit(c) || c == '_';
}

pure nothrow @nogc @safe
char toLowerAscii(char c)
{
    return (c >= 'A' && c <= 'Z') ? cast(char) (c + ('a' - 'A')) : c;
}

pure nothrow @nogc @safe
Str trim(Str s)
{
    size_t a = 0;
    size_t b = s.length;
    while (a < b && isJsonWs(s[a])) ++a;
    while (b > a && isJsonWs(s[b - 1])) --b;
    return s[a .. b];
}

pure nothrow @nogc @safe
bool ieq(Str a, Str b)
{
    if (a.length != b.length)
        return false;
    foreach (i; 0 .. a.length)
        if (toLowerAscii(a[i]) != toLowerAscii(b[i]))
            return false;
    return true;
}

pure nothrow @nogc @safe
bool startsWith(Str s, Str prefix)
{
    if (s.length < prefix.length)
        return false;
    foreach (i; 0 .. prefix.length)
        if (s[i] != prefix[i])
            return false;
    return true;
}

pure nothrow @nogc @safe
bool startsWithI(Str s, Str prefix)
{
    if (s.length < prefix.length)
        return false;
    foreach (i; 0 .. prefix.length)
        if (toLowerAscii(s[i]) != toLowerAscii(prefix[i]))
            return false;
    return true;
}

pure nothrow @nogc @safe
bool endsWithI(Str s, Str suffix)
{
    if (s.length < suffix.length)
        return false;
    size_t off = s.length - suffix.length;
    foreach (i; 0 .. suffix.length)
        if (toLowerAscii(s[off + i]) != toLowerAscii(suffix[i]))
            return false;
    return true;
}

pure nothrow @nogc @safe
bool contains(Str haystack, Str needle)
{
    if (needle.length == 0)
        return true;
    if (haystack.length < needle.length)
        return false;
    foreach (i; 0 .. haystack.length - needle.length + 1)
    {
        bool ok = true;
        foreach (j; 0 .. needle.length)
        {
            if (haystack[i + j] != needle[j])
            {
                ok = false;
                break;
            }
        }
        if (ok)
            return true;
    }
    return false;
}

pure nothrow @nogc @safe
bool containsI(Str haystack, Str needle)
{
    if (needle.length == 0)
        return true;
    if (haystack.length < needle.length)
        return false;
    foreach (i; 0 .. haystack.length - needle.length + 1)
    {
        bool ok = true;
        foreach (j; 0 .. needle.length)
        {
            if (toLowerAscii(haystack[i + j]) != toLowerAscii(needle[j]))
            {
                ok = false;
                break;
            }
        }
        if (ok)
            return true;
    }
    return false;
}

pure nothrow @nogc @safe
size_t countOccurrences(Str haystack, Str needle)
{
    if (needle.length == 0 || haystack.length < needle.length)
        return 0;
    size_t n = 0;
    size_t i = 0;
    while (i + needle.length <= haystack.length)
    {
        bool ok = true;
        foreach (j; 0 .. needle.length)
        {
            if (haystack[i + j] != needle[j])
            {
                ok = false;
                break;
            }
        }
        if (ok)
        {
            ++n;
            i += needle.length;
        }
        else
            ++i;
    }
    return n;
}

pure nothrow @nogc @safe
size_t countOccurrencesI(Str haystack, Str needle)
{
    if (needle.length == 0 || haystack.length < needle.length)
        return 0;
    size_t n = 0;
    size_t i = 0;
    while (i + needle.length <= haystack.length)
    {
        bool ok = true;
        foreach (j; 0 .. needle.length)
        {
            if (toLowerAscii(haystack[i + j]) != toLowerAscii(needle[j]))
            {
                ok = false;
                break;
            }
        }
        if (ok)
        {
            ++n;
            i += needle.length;
        }
        else
            ++i;
    }
    return n;
}

pure nothrow @nogc @safe
size_t countWords(Str s)
{
    size_t n = 0;
    bool inWord = false;
    foreach (c; s)
    {
        if (isWordChar(c))
        {
            if (!inWord)
            {
                ++n;
                inWord = true;
            }
        }
        else
            inWord = false;
    }
    return n;
}

pure nothrow @nogc @safe
long parseLong(Str s)
{
    s = trim(s);
    if (s.length == 0)
        return 0;
    size_t i = 0;
    bool neg = false;
    if (s[i] == '-')
    {
        neg = true;
        ++i;
    }
    long v = 0;
    while (i < s.length && isAsciiDigit(s[i]))
    {
        v = v * 10 + (s[i] - '0');
        ++i;
    }
    return neg ? -v : v;
}

pure nothrow @nogc @safe
int parseInt(Str s)
{
    return cast(int) parseLong(s);
}

/// Spam terms seen in registry junk packages. Kept intentionally small and
/// conservative; it feeds a signal, not the whole decision.
static immutable string[] spamTerms = [
    "casino",
    "betting",
    "gambling",
    "online casino",
    "essay writing",
    "dissertation",
    "assignment help",
    "seo service",
    "backlink",
    "marketing agency",
    "escort",
    "porn",
    "viagra",
    "pharmacy",
    "forex",
    "binary option",
    "click here",
    "buy now",
    "telegram channel",
    "whatsapp group",
    "cheap price",
    "hire us",
];

pure nothrow @nogc @safe
size_t countSpamTerms(Str s)
{
    size_t n = 0;
    foreach (term; spamTerms)
        if (containsI(s, term))
            ++n;
    return n;
}

pure nothrow @nogc @safe
bool isHttpUrl(Str s)
{
    if (startsWithI(s, "http://") || startsWithI(s, "https://"))
        return true;
    // JSON-escaped form from dump readmes: https:\/\/...
    if (s.length < 8)
        return false;
    bool hasH = (s[0] == 'h' || s[0] == 'H');
    bool hasT1 = (s[1] == 't' || s[1] == 'T');
    bool hasT2 = (s[2] == 't' || s[2] == 'T');
    bool hasP = (s[3] == 'p' || s[3] == 'P');
    if (!(hasH && hasT1 && hasT2 && hasP))
        return false;
    size_t i = 4;
    if (i < s.length && (s[i] == 's' || s[i] == 'S'))
        ++i;
    if (i >= s.length || s[i] != ':')
        return false;
    ++i;
    if (i < s.length && s[i] == '\\')
        ++i;
    if (i >= s.length || s[i] != '/')
        return false;
    ++i;
    if (i < s.length && s[i] == '\\')
        ++i;
    return i < s.length && s[i] == '/';
}

pure nothrow @nogc @safe
Str urlDomain(Str url)
{
    size_t i = 0;
    // Skip scheme (http/https), tolerating JSON-escaped slashes.
    if (startsWithI(url, "https://") || startsWithI(url, "http://"))
    {
        while (i < url.length && url[i] != ':')
            ++i;
        if (i < url.length)
            ++i; // ':'
        while (i < url.length && (url[i] == '/' || url[i] == '\\'))
            ++i;
    }
    else
        return null;

    size_t start = i;
    while (i < url.length)
    {
        char c = url[i];
        if (c == '/' || c == '\\' || c == '?' || c == '#' || c == ':' || isJsonWs(c))
            break;
        ++i;
    }
    Str domain = url[start .. i];
    if (startsWithI(domain, "www."))
        domain = domain[4 .. $];
    return domain;
}

pure nothrow @nogc @safe
bool isLinkTerminator(char c)
{
    // Backslash is a terminator because readmes coming from the registry dump
    // still contain JSON escapes (`\n`), not real whitespace.
    return isJsonWs(c) || c == '\\' || c == ')' || c == ']' || c == '>' ||
        c == '"' || c == '\'' || c == '`' || c == '<' || c == ',' || c == ';';
}

pure nothrow @nogc @safe
Str trimUrlEnd(Str url)
{
    size_t b = url.length;
    while (b > 0)
    {
        char c = url[b - 1];
        if (c == '.' || c == ',' || c == ';' || c == ':' || c == '!' ||
            c == '?' || c == ')' || c == ']' || c == '}' || c == '*')
            --b;
        else
            break;
    }
    return url[0 .. b];
}
