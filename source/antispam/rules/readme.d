/**
 * Readme heuristics.
 *
 * Spam packages in the dub registry tend to have short readmes that are mostly
 * external/shortener/social links, with little or no D code. Legitimate
 * readmes often have badges, but those are classified separately so they do
 * not inflate the external-link count.
 */
module antispam.rules.readme;

import antispam.text;

enum maxTrackedDomains = 32;

struct ReadmeStats
{
    uint linkCount;
    uint uniqueDomains;
    uint externalLinks;
    uint suspiciousLinks;
    uint shortenerLinks;
    uint codeFences;
    uint codeHints;
    uint wordCount;
    uint spamKeywordHits;
    bool hasInstall;
    bool hasUsage;
    /// Links per 1000 characters. Explicitly zero-initialized: `float.init` is
    /// NaN, and every `> threshold` comparison against NaN is false, which
    /// would silently disable the link-density penalty.
    float linkDensity = 0.0f;
}

private static immutable string[] badgeDomains = [
    "shields.io",
    "badgen.net",
    "travis-ci.org",
    "travis-ci.com",
    "codecov.io",
    "coveralls.io",
    "appveyor.com",
    "circleci.com",
    "saucelabs.com",
    "david-dm.org",
    "deps.rs",
    "snyk.io",
    "deepsource.io",
];

private static immutable string[] docDomains = [
    "github.com",
    "gitlab.com",
    "bitbucket.org",
    "codeberg.org",
    "gitee.com",
    "sourceforge.net",
    "dlang.org",
    "code.dlang.org",
    "dub.pm",
    "readthedocs.io",
    "github.io",
    "gitlab.io",
    "bitbucket.io",
    "codeberg.page",
    "pages.dev",
];

// Contact-only links are much more common in spam readmes than in library
// documentation. General social links (Discord, YouTube, Twitter) are counted
// as external but not as suspicious.
private static immutable string[] contactDomains = [
    "t.me",
    "telegram.me",
    "telegram.org",
    "wa.me",
    "whatsapp.com",
];

private static immutable string[] shortenerDomains = [
    "bit.ly",
    "tinyurl.com",
    "goo.gl",
    "is.gd",
    "cutt.ly",
    "t.co",
    "rb.gy",
    "shorturl.at",
    "rebrand.ly",
    "ow.ly",
];

private static immutable string[] codeMarkers = [
    "```",
    "```d",
    "import ",
    "dub add",
    "dub run",
    "void main",
    "module ",
    "struct ",
    "class ",
    "enum ",
    "alias ",
    "auto ",
    "assert(",
    "foreach",
    "return ",
    "static if",
    "@safe",
    "@nogc",
    "unittest",
    "dub.json",
    "dub.sdl",
    "dependency",
    "mixin ",
    "template ",
    "interface ",
];

/// Domain equality with subdomain support: `img.shields.io` matches
/// `shields.io`, and `andrey-z.github.io` matches `github.io`.
private pure nothrow @nogc @safe
bool domainIn(Str domain, const(Str)[] list)
{
    foreach (candidate; list)
    {
        if (ieq(domain, candidate))
            return true;
        if (domain.length > candidate.length &&
            domain[$ - candidate.length - 1] == '.' &&
            ieq(domain[$ - candidate.length .. $], candidate))
            return true;
    }
    return false;
}

private pure nothrow @nogc @safe
void markIfPresent(ref uint mask, size_t idx, Str s, size_t i)
{
    if (!(mask & (1u << idx)) && startsWith(s[i .. $], codeMarkers[idx]))
        mask |= (1u << idx);
}

private pure nothrow @nogc @safe
void trackDomain(Str domain, ref Str[maxTrackedDomains] domains,
    ref uint count)
{
    if (domain.length == 0)
        return;
    foreach (i; 0 .. count)
        if (ieq(domains[i], domain))
            return;
    if (count < maxTrackedDomains)
    {
        domains[count] = domain;
        ++count;
    }
}

/// Analyse the raw readme string from the registry dump.
///
/// One pass computes word count, code fences/hints, spam terms, install and
/// usage flags, and link stats, preserving the semantics of the separate
/// scans this replaced: non-overlapping fence/tag occurrence counting,
/// case-sensitive code markers, whole-word case-insensitive spam terms, and
/// JSON escapes as word boundaries (`\n` in dump readmes is not a word).
pure nothrow @nogc @safe
ReadmeStats analyzeReadme(Str readme)
{
    ReadmeStats st;
    if (readme.length == 0)
        return st;

    uint markerMask = 0;
    uint spamMask = 0;
    size_t fenceNext = 0;
    size_t preNext = 0;
    size_t codeNext = 0;
    size_t linkNext = 0;
    size_t words = 0;
    bool inWord = false;
    bool escaped = false;

    Str[maxTrackedDomains] domains;
    uint domainCount = 0;

    size_t i = 0;
    while (i < readme.length)
    {
        char c = readme[i];
        char lc = toLowerAscii(c);

        // Word count: the char after a backslash is skipped (a boundary).
        if (escaped)
        {
            escaped = false;
            inWord = false;
        }
        else if (c == '\\' && i + 1 < readme.length)
        {
            escaped = true;
            inWord = false;
        }
        else if (isWordChar(c))
        {
            if (!inWord)
            {
                ++words;
                inWord = true;
            }
        }
        else
            inWord = false;

        // Code fences and HTML code blocks, counted non-overlappingly:
        // after a match the next match may not start inside it.
        if (c == '`' && i >= fenceNext && startsWith(readme[i .. $], "```"))
        {
            ++st.codeFences;
            fenceNext = i + 3;
        }
        if (c == '<')
        {
            if (i >= preNext && startsWithI(readme[i .. $], "<pre"))
            {
                ++st.codeFences;
                preNext = i + 4;
            }
            if (i >= codeNext && startsWithI(readme[i .. $], "<code"))
            {
                ++st.codeFences;
                codeNext = i + 5;
            }
        }

        // Code markers (case-sensitive) dispatched by first letter;
        // indices refer to `codeMarkers`. Install/usage are case-insensitive.
        switch (lc)
        {
        case '`':
            markIfPresent(markerMask, 0, readme, i);
            markIfPresent(markerMask, 1, readme, i);
            break;
        case 'd':
            markIfPresent(markerMask, 3, readme, i);
            markIfPresent(markerMask, 4, readme, i);
            markIfPresent(markerMask, 19, readme, i);
            markIfPresent(markerMask, 20, readme, i);
            markIfPresent(markerMask, 21, readme, i);
            break;
        case 'v':
            markIfPresent(markerMask, 5, readme, i);
            break;
        case 'm':
            markIfPresent(markerMask, 6, readme, i);
            markIfPresent(markerMask, 22, readme, i);
            break;
        case 's':
            markIfPresent(markerMask, 7, readme, i);
            markIfPresent(markerMask, 15, readme, i);
            break;
        case 'c':
            markIfPresent(markerMask, 8, readme, i);
            break;
        case 'e':
            markIfPresent(markerMask, 9, readme, i);
            if (!st.hasUsage && startsWithI(readme[i .. $], "example"))
                st.hasUsage = true;
            break;
        case 'a':
            markIfPresent(markerMask, 10, readme, i);
            markIfPresent(markerMask, 11, readme, i);
            markIfPresent(markerMask, 12, readme, i);
            break;
        case 'f':
            markIfPresent(markerMask, 13, readme, i);
            break;
        case 'r':
            markIfPresent(markerMask, 14, readme, i);
            break;
        case '@':
            markIfPresent(markerMask, 16, readme, i);
            markIfPresent(markerMask, 17, readme, i);
            break;
        case 'u':
            markIfPresent(markerMask, 18, readme, i);
            if (!st.hasUsage && startsWithI(readme[i .. $], "usage"))
                st.hasUsage = true;
            break;
        case 't':
            markIfPresent(markerMask, 23, readme, i);
            break;
        case 'i':
            markIfPresent(markerMask, 2, readme, i);
            markIfPresent(markerMask, 24, readme, i);
            if (!st.hasInstall && startsWithI(readme[i .. $], "install"))
                st.hasInstall = true;
            break;
        default:
            break;
        }

        // Spam terms match only at word starts.
        if (i == 0 || !isWordChar(readme[i - 1]))
            spamMask |= spamTermMaskAt(readme, i);

        // Links. A consumed URL token is not rescanned for a nested scheme,
        // but its characters still feed every detector above.
        if ((c == 'h' || c == 'H') && i >= linkNext &&
            isHttpUrl(readme[i .. $]))
        {
            size_t j = i;
            while (j < readme.length)
            {
                char uc = readme[j];
                // Keep JSON-escaped slashes (https:\/\/...) inside the URL;
                // other escapes like \n or \" are real terminators.
                if (uc == '\\' && j + 1 < readme.length && readme[j + 1] == '/')
                {
                    j += 2;
                    continue;
                }
                if (isLinkTerminator(uc))
                    break;
                ++j;
            }
            linkNext = j;
            Str url = trimUrlEnd(readme[i .. j]);
            if (url.length >= 10)
            {
                ++st.linkCount;
                Str domain = urlDomain(url);
                trackDomain(domain, domains, domainCount);

                // Badge and documentation links are not external links.
                if (!domainIn(domain, badgeDomains) &&
                    !domainIn(domain, docDomains))
                {
                    ++st.externalLinks;
                    bool shortener = domainIn(domain, shortenerDomains);
                    if (shortener)
                        ++st.shortenerLinks;
                    bool spamUrl = countSpamTerms(url) > 0;

                    // A URL counts once towards `suspiciousLinks` no matter
                    // how many categories it matches (see unittest below).
                    if (domainIn(domain, contactDomains) || shortener || spamUrl)
                        ++st.suspiciousLinks;
                }
            }
        }
        ++i;
    }

    foreach (bit; 0 .. 25)
        if (markerMask & (1u << bit))
            ++st.codeHints;
    st.wordCount = cast(uint) words;
    st.spamKeywordHits = cast(uint) spamHitCount(spamMask);
    st.uniqueDomains = domainCount;
    st.linkDensity = cast(float) st.linkCount * 1000.0f /
        cast(float) (readme.length < 1 ? 1 : readme.length);
    return st;
}

unittest
{
    auto clean = analyzeReadme(
        "My package\n\n```d\nimport std.stdio;\nvoid main() {}\n```\n" ~
        "See [docs](https://dlang.org) and https://github.com/me/pkg.");
    assert(clean.codeHints >= 3);
    assert(clean.linkCount == 2);
    assert(clean.externalLinks == 0);

    auto spam = analyzeReadme(
        "Best crypto casino essay writing service!!!\n" ~
        "https://bit.ly/abc https://t.me/spam https://casino.example.com\n" ~
        "https://wa.me/123 https://tinyurl.com/xyz https://spam.example.net");
    assert(spam.linkCount == 6);
    assert(spam.suspiciousLinks >= 4);
    assert(spam.shortenerLinks == 2);
    assert(spam.spamKeywordHits >= 2);
    assert(spam.externalLinks == 6);
}

unittest
{
    // The single-pass scan keeps the old separate-scan semantics:
    // non-overlapping ``` counting still finds the nested ```d marker.
    auto fenced = analyzeReadme("````d\nimport x;\n````");
    assert(fenced.codeFences == 2);
    assert(fenced.codeHints >= 3,
        "```, ```d and import must all be found");

    auto tags = analyzeReadme("<pre <pre <code <code");
    assert(tags.codeFences == 4);

    // JSON escapes are word boundaries, not word characters.
    auto escaped = analyzeReadme(r"alpha\nbeta gamma");
    assert(escaped.wordCount == 3);

    // One phrase, one hit: "online casino" must not count as two keywords.
    assert(analyzeReadme("online casino").spamKeywordHits == 1);
    assert(analyzeReadme("casino").spamKeywordHits == 1);
}

unittest
{
    // `float.init` is NaN, so an untouched ReadmeStats must not carry a NaN
    // link density: every `> threshold` comparison against NaN is false and the
    // link-density penalty would silently disappear.
    assert(ReadmeStats.init.linkDensity == 0.0f);
    assert(analyzeReadme("").linkDensity == 0.0f);
    assert(analyzeReadme("plain text, no links").linkDensity == 0.0f);
}

unittest
{
    // An HTML readme has no markdown fences, so its code blocks must be
    // recognised from <pre>/<code> tags. Otherwise an HTML readme loses its
    // code evidence and can trip the "many links but no code fences" rule.
    auto html = analyzeReadme(
        "<h1>my-lib</h1><pre><code>import mylib;\nvoid main() {}</code></pre>");
    assert(html.codeFences >= 1,
        "HTML code blocks must count as code fences");

    // Markdown fences still count, and a readme with neither stays at zero.
    assert(analyzeReadme("```d\nimport mylib;\n```").codeFences >= 1);
    assert(analyzeReadme("just prose, no code at all").codeFences == 0);
}

unittest
{
    // Readmes in the registry dump keep their JSON escapes, so the scheme
    // appears as `https:\/\/...`. Domain classification must still work: if
    // `urlDomain` returns null for escaped URLs, shortener/contact detection
    // and `uniqueDomains` silently switch off for every dump readme.
    auto escaped = analyzeReadme(
        r"https:\/\/bit.ly\/abc https:\/\/t.me\/chan https:\/\/example.com");
    assert(escaped.linkCount == 3);
    assert(escaped.uniqueDomains == 3,
        "escaped URLs must still contribute their domains");
    assert(escaped.shortenerLinks == 1,
        "an escaped shortener URL must still be recognised");
    assert(escaped.suspiciousLinks == 2,
        "escaped contact/shortener URLs must still be suspicious");
}

unittest
{
    // One URL must count at most once towards `suspiciousLinks`, even when it
    // matches several categories at once. `suspiciousLinks >= 2` is a hard risk
    // floor and part of `clearSpam`, so double counting lets a single link
    // override the trust cap for any package, however popular.
    auto contact = analyzeReadme("https://t.me/casino");
    assert(contact.linkCount == 1);
    assert(contact.suspiciousLinks == 1,
        "one URL counted as suspicious more than once");

    auto shortener = analyzeReadme("https://bit.ly/buy-now-casino");
    assert(shortener.linkCount == 1);
    assert(shortener.suspiciousLinks == 1,
        "one URL counted as suspicious more than once");

    // Distinct suspicious URLs still accumulate.
    auto pair = analyzeReadme("https://t.me/a https://bit.ly/b");
    assert(pair.linkCount == 2);
    assert(pair.suspiciousLinks == 2);
}
