/**
 * Small allocation-free string helpers shared by the scoring core.
 *
 * Everything here works on slices and is usable from `-betterC` builds so the
 * same code can be compiled to WebAssembly.
 */
module antispam.text;

alias Str = const(char)[];

/**
 * Clamp to [0, 1].
 *
 * NaN maps to 0.5 ("unknown"). D's `float.init` is NaN, so an uninitialized
 * float field would otherwise propagate into `risk`; `NaN >= threshold` is
 * false, which would silently score a package as "not spam". Relies on IEEE
 * comparison semantics, which the build does not relax (`-fast-math` is off).
 */
pure nothrow @nogc @safe
float clamp01(float v)
{
    if (v != v)
        return 0.5f;
    if (v < 0.0f)
        return 0.0f;
    if (v > 1.0f)
        return 1.0f;
    return v;
}

/// Clamp to [0, 100]. NaN maps to 50.0 for the same reason as `clamp01`.
pure nothrow @nogc @safe
float clamp100(float v)
{
    if (v != v)
        return 50.0f;
    if (v < 0.0f)
        return 0.0f;
    if (v > 100.0f)
        return 100.0f;
    return v;
}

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
    immutable last = haystack.length - needle.length;
    size_t i = 0;
    while (i <= last)
    {
        if (haystack[i] == needle[0])
        {
            bool ok = true;
            foreach (j; 1 .. needle.length)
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
        ++i;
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
    immutable last = haystack.length - needle.length;
    immutable first = toLowerAscii(needle[0]);
    size_t i = 0;
    while (i <= last)
    {
        if (toLowerAscii(haystack[i]) == first)
        {
            bool ok = true;
            foreach (j; 1 .. needle.length)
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
        ++i;
    }
    return false;
}

pure nothrow @nogc @safe
size_t countOccurrences(Str haystack, Str needle)
{
    if (needle.length == 0 || haystack.length < needle.length)
        return 0;
    immutable last = haystack.length - needle.length;
    size_t n = 0;
    size_t i = 0;
    while (i <= last)
    {
        bool ok = haystack[i] == needle[0];
        if (ok)
        {
            foreach (j; 1 .. needle.length)
            {
                if (haystack[i + j] != needle[j])
                {
                    ok = false;
                    break;
                }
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
    immutable last = haystack.length - needle.length;
    immutable first = toLowerAscii(needle[0]);
    size_t n = 0;
    size_t i = 0;
    while (i <= last)
    {
        bool ok = toLowerAscii(haystack[i]) == first;
        if (ok)
        {
            foreach (j; 1 .. needle.length)
            {
                if (toLowerAscii(haystack[i + j]) != toLowerAscii(needle[j]))
                {
                    ok = false;
                    break;
                }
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

private pure nothrow @nogc @safe
bool spamTermAt(Str s, size_t i, Str term)
{
    if (!startsWithI(s[i .. $], term))
        return false;
    immutable end = i + term.length;
    return end >= s.length || !isWordChar(s[end]);
}

/// Bitmask of spam terms (`spamTerms` indices) matching at `s[i]`.
/// The caller guarantees a word boundary before `i`; the trailing boundary
/// is checked here. Dispatch is by first letter so a scan costs one switch
/// per word start instead of one full pass per term.
pure nothrow @nogc @safe
uint spamTermMaskAt(Str s, size_t i)
{
    uint mask = 0;
    switch (toLowerAscii(s[i]))
    {
    case 'a':
        if (spamTermAt(s, i, spamTerms[6])) mask |= 1u << 6;
        break;
    case 'b':
        if (spamTermAt(s, i, spamTerms[1])) mask |= 1u << 1;
        if (spamTermAt(s, i, spamTerms[8])) mask |= 1u << 8;
        if (spamTermAt(s, i, spamTerms[15])) mask |= 1u << 15;
        if (spamTermAt(s, i, spamTerms[17])) mask |= 1u << 17;
        break;
    case 'c':
        if (spamTermAt(s, i, spamTerms[0])) mask |= 1u << 0;
        if (spamTermAt(s, i, spamTerms[16])) mask |= 1u << 16;
        if (spamTermAt(s, i, spamTerms[20])) mask |= 1u << 20;
        break;
    case 'd':
        if (spamTermAt(s, i, spamTerms[5])) mask |= 1u << 5;
        break;
    case 'e':
        if (spamTermAt(s, i, spamTerms[4])) mask |= 1u << 4;
        if (spamTermAt(s, i, spamTerms[10])) mask |= 1u << 10;
        break;
    case 'f':
        if (spamTermAt(s, i, spamTerms[14])) mask |= 1u << 14;
        break;
    case 'g':
        if (spamTermAt(s, i, spamTerms[2])) mask |= 1u << 2;
        break;
    case 'h':
        if (spamTermAt(s, i, spamTerms[21])) mask |= 1u << 21;
        break;
    case 'm':
        if (spamTermAt(s, i, spamTerms[9])) mask |= 1u << 9;
        break;
    case 'o':
        if (spamTermAt(s, i, spamTerms[3])) mask |= 1u << 3;
        break;
    case 'p':
        if (spamTermAt(s, i, spamTerms[11])) mask |= 1u << 11;
        if (spamTermAt(s, i, spamTerms[13])) mask |= 1u << 13;
        break;
    case 's':
        if (spamTermAt(s, i, spamTerms[7])) mask |= 1u << 7;
        break;
    case 't':
        if (spamTermAt(s, i, spamTerms[18])) mask |= 1u << 18;
        break;
    case 'v':
        if (spamTermAt(s, i, spamTerms[12])) mask |= 1u << 12;
        break;
    case 'w':
        if (spamTermAt(s, i, spamTerms[19])) mask |= 1u << 19;
        break;
    default:
        break;
    }
    return mask;
}

/// Number of distinct spam terms in a match mask. A term that is a whole
/// word inside a longer matched term does not count separately: "online
/// casino" contains "casino", and one phrase must not read as two keywords.
pure nothrow @nogc @safe
size_t spamHitCount(uint mask)
{
    uint kept = mask;
    foreach (idx; 0 .. spamTerms.length)
    {
        if (!(mask & (1u << idx)))
            continue;
        foreach (other; 0 .. spamTerms.length)
        {
            if (idx == other || !(mask & (1u << other)))
                continue;
            Str big = spamTerms[other];
            Str small = spamTerms[idx];
            if (big.length <= small.length)
                continue;
            foreach (p; 0 .. big.length - small.length + 1)
            {
                if (p > 0 && isWordChar(big[p - 1]))
                    continue;
                if (big[p .. p + small.length] != small)
                    continue;
                immutable end = p + small.length;
                if (end < big.length && isWordChar(big[end]))
                    continue;
                kept &= ~(1u << idx);
                break;
            }
        }
    }
    size_t n = 0;
    while (kept != 0)
    {
        n += kept & 1u;
        kept >>= 1;
    }
    return n;
}

pure nothrow @nogc @safe
size_t countSpamTerms(Str s)
{
    uint mask = 0;
    foreach (i; 0 .. s.length)
    {
        if (i > 0 && isWordChar(s[i - 1]))
            continue;
        mask |= spamTermMaskAt(s, i);
    }
    return spamHitCount(mask);
}

unittest
{
    // Spam terms must match whole words. Substring matching flags ordinary
    // descriptions: "backlinks parser" contains "backlink" and "assignment
    // helpers" contains "assignment help".
    assert(countSpamTerms("backlinks parser for link graphs") == 0);
    assert(countSpamTerms("assignment helpers for students") == 0);
    assert(countSpamTerms("no spam here at all") == 0);
    assert(countSpamTerms("") == 0);

    // Whole words still match, case-insensitively.
    assert(countSpamTerms("casino") == 1);
    assert(countSpamTerms("CASINO") == 1);
    assert(countSpamTerms("an escort mission system") == 1);
    assert(countSpamTerms("buy now") == 1);
    assert(countSpamTerms("buy now, cheap price") == 2);

    // A term at the very start or end of the string is still a whole word.
    assert(countSpamTerms("casino royale") == 1);
    assert(countSpamTerms("a casino") == 1);
    // A sub-term inside a matched longer term counts once, not twice.
    assert(countSpamTerms("online casino") == 1);
    assert(countSpamTerms("casino online") == 1);
    assert(countSpamTerms("online casino and a casino") == 1);
    assert(countSpamTerms("casino and online casino") == 1);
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
    // Skip the scheme (http/https), tolerating JSON-escaped slashes. Dump
    // readmes keep their JSON escapes, so the URL may read `https:\/\/...`;
    // requiring the literal `//` here would blank every domain in the dump.
    if (!startsWithI(url, "http:") && !startsWithI(url, "https:"))
        return null;
    while (i < url.length && url[i] != ':')
        ++i;
    if (i >= url.length)
        return null;
    ++i; // ':'
    while (i < url.length && (url[i] == '/' || url[i] == '\\'))
        ++i;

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

unittest
{
    // `float.init` is NaN in D, so an uninitialized float field anywhere in the
    // scoring core would reach `risk`, and `NaN >= threshold` is false — a
    // silent "not spam". The clamps must therefore never return NaN.
    assert(clamp01(float.nan) == 0.5f);
    assert(clamp100(float.nan) == 50.0f);
    assert(clamp01(-1.0f) == 0.0f);
    assert(clamp01(2.0f) == 1.0f);
    assert(clamp01(0.25f) == 0.25f);
    assert(clamp100(-5.0f) == 0.0f);
    assert(clamp100(150.0f) == 100.0f);
    assert(clamp100(42.5f) == 42.5f);
}
