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
    uint badgeLinks;
    uint docLinks;
    uint externalLinks;
    uint suspiciousLinks;
    uint shortenerLinks;
    uint socialLinks;
    uint spamUrlLinks;
    uint codeFences;
    uint codeHints;
    uint wordCount;
    uint spamKeywordHits;
    bool hasInstall;
    bool hasUsage;
    float linkDensity; // links per 1000 characters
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

private static immutable string[] socialDomains = [
    "t.me",
    "telegram.me",
    "telegram.org",
    "wa.me",
    "whatsapp.com",
    "discord.gg",
    "discord.com",
    "facebook.com",
    "instagram.com",
    "twitter.com",
    "x.com",
    "youtube.com",
    "youtu.be",
    "linkedin.com",
    "reddit.com",
    "medium.com",
    "tiktok.com",
    "vk.com",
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
size_t countReadmeWords(Str s)
{
    size_t n = 0;
    bool inWord = false;
    size_t i = 0;
    while (i < s.length)
    {
        char c = s[i];
        if (c == '\\' && i + 1 < s.length)
        {
            // JSON escape such as \n: boundary, not a word.
            inWord = false;
            i += 2;
            continue;
        }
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
        ++i;
    }
    return n;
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
pure nothrow @nogc @safe
ReadmeStats analyzeReadme(Str readme)
{
    ReadmeStats st;
    if (readme.length == 0)
        return st;

    st.codeFences = cast(uint) countOccurrences(readme, "```");
    foreach (marker; codeMarkers)
        if (contains(readme, marker))
            ++st.codeHints;
    st.wordCount = cast(uint) countReadmeWords(readme);
    st.spamKeywordHits = cast(uint) countSpamTerms(readme);
    st.hasInstall = containsI(readme, "install");
    st.hasUsage = containsI(readme, "usage") || containsI(readme, "example");

    Str[maxTrackedDomains] domains;
    uint domainCount = 0;

    size_t i = 0;
    while (i < readme.length)
    {
        if (!isHttpUrl(readme[i .. $]))
        {
            ++i;
            continue;
        }

        size_t start = i;
        while (i < readme.length)
        {
            char c = readme[i];
            // Keep JSON-escaped slashes (https:\/\/...) inside the URL; other
            // escapes like \n or \" are real terminators.
            if (c == '\\' && i + 1 < readme.length && readme[i + 1] == '/')
            {
                i += 2;
                continue;
            }
            if (isLinkTerminator(c))
                break;
            ++i;
        }
        Str url = trimUrlEnd(readme[start .. i]);
        if (url.length < 10)
            continue;

        ++st.linkCount;
        Str domain = urlDomain(url);
        trackDomain(domain, domains, domainCount);

        if (domainIn(domain, badgeDomains))
        {
            ++st.badgeLinks;
        }
        else if (domainIn(domain, docDomains))
        {
            ++st.docLinks;
        }
        else
        {
            ++st.externalLinks;
            if (domainIn(domain, socialDomains))
                ++st.socialLinks;
            if (domainIn(domain, contactDomains))
                ++st.suspiciousLinks;
            if (domainIn(domain, shortenerDomains))
            {
                ++st.shortenerLinks;
                ++st.suspiciousLinks;
            }
            if (countSpamTerms(url) > 0)
            {
                ++st.spamUrlLinks;
                ++st.suspiciousLinks;
            }
        }
    }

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
