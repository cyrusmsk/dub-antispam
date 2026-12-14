/**
 * Aggregate anti-spam scoring.
 *
 * Each signal produces a risk in [0, 1]. The final risk is a weighted average
 * (0..100) plus a few explicit rule boosts/caps. "Spam" is simply
 * `risk >= config.spamThreshold`; keeping the per-signal values and reasons in
 * the output makes the initial threshold easy to review and tune later.
 */
module antispam.rules.scoring;

import antispam.rules.author : AuthorContext, isNewAuthor, scoreAuthor;
import antispam.rules.code : CodeStats, codeRisk;
import antispam.rules.dependencies : DepStats;
import antispam.rules.package_info : PackageFacts;
import antispam.rules.readme : ReadmeStats;
import antispam.text;

enum maxReasons = 10;

struct RepoContext
{
    bool hasCreatedAt;
    long createdAtUnix;
    /// Optional current time; enables "new package" heuristics. 0 = unknown.
    long nowUnix;
    /// Optional repository code scan. `code.available == false` excludes it.
    CodeStats code;
}

struct ScoringConfig
{
    float spamThreshold = 60.0f;
    // author, metadata, readme, dependencies, project, timing, code
    float[7] knownAuthorWeights = [0.20f, 0.12f, 0.18f, 0.08f, 0.10f, 0.07f, 0.25f];
    float[7] newAuthorWeights   = [0.05f, 0.12f, 0.20f, 0.08f, 0.08f, 0.12f, 0.35f];
}

struct SignalScores
{
    float author;
    float metadata;
    float readme;
    float dependencies;
    float project;
    float timing;
    float code;
    bool timingAvailable;
    bool codeAvailable;
}

struct Evaluation
{
    float risk; // 0..100, higher = more likely spam
    bool spam;
    SignalScores signals;
    Str[maxReasons] reasons;
    uint reasonCount;
}

pure nothrow @nogc @safe
private float maxf(float a, float b)
{
    return a > b ? a : b;
}

pure nothrow @nogc @safe
private float minf(float a, float b)
{
    return a < b ? a : b;
}

pure nothrow @nogc @safe
private void addReason(ref Evaluation e, Str reason)
{
    if (e.reasonCount >= maxReasons)
        return;
    foreach (i; 0 .. e.reasonCount)
        if (ieq(e.reasons[i], reason))
            return;
    e.reasons[e.reasonCount] = reason;
    ++e.reasonCount;
}

pure nothrow @nogc @safe
private float metadataRisk(const PackageFacts* f, size_t descSpamHits)
{
    float r = 0.50f;

    if (f.hasLicense)
        r -= 0.15f;
    else
        r += 0.10f;

    if (f.hasAuthors)
        r -= 0.10f;
    else
        r += 0.05f;

    if (f.hasDescription)
    {
        if (f.description.length >= 30)
            r -= 0.10f;
        else
            r += 0.05f;
    }
    else
    {
        r += 0.15f;
    }

    if (f.hasHomepage)
        r -= 0.05f;

    if (f.hasRepository)
        r -= 0.10f;
    else
        r += 0.15f;

    if (f.hasHomepage && f.hasRepository && f.repoProject.length > 0)
    {
        bool pointsAtRepo = containsI(f.homepage, f.repoProject) ||
            (f.repoOwner.length > 0 && containsI(f.homepage, f.repoOwner));
        if (!pointsAtRepo)
            r += 0.10f;
    }

    if (f.hasDescription)
    {
        if (descSpamHits > 0)
            r += 0.30f;
        if (isHttpUrl(trim(f.description)))
            r += 0.20f;
    }

    if (f.errorsCount > 0)
        r += 0.10f;
    if (f.categoriesCount == 0)
        r += 0.03f;

    return clamp01(r);
}

pure nothrow @nogc @safe
private float readmeRisk(const PackageFacts* f, const ReadmeStats readme)
{
    float r = 0.50f;

    if (f.readme.length == 0)
    {
        // Old registry packages often have no readme at all. This is a weak
        // signal, not enough to treat the package as spam on its own.
        return 0.55f;
    }

    if (readme.codeHints >= 3)
        r -= 0.20f;
    if (readme.codeHints >= 8)
        r -= 0.15f;
    if (readme.codeFences >= 1)
        r -= 0.10f;
    if (readme.wordCount >= 100)
        r -= 0.10f;
    if (readme.hasInstall || readme.hasUsage)
        r -= 0.05f;

    if (readme.linkDensity > 20.0f)
        r += 0.25f;
    else if (readme.linkDensity > 10.0f)
        r += 0.15f;
    else if (readme.linkDensity > 5.0f)
        r += 0.05f;

    if (readme.externalLinks > 15)
        r += 0.25f;
    else if (readme.externalLinks > 5)
        r += 0.15f;
    else if (readme.externalLinks > 2)
        r += 0.05f;

    if (readme.suspiciousLinks > 0)
        r += 0.20f + minf(0.30f, cast(float) readme.suspiciousLinks * 0.10f);
    if (readme.spamKeywordHits > 0)
        r += 0.15f + minf(0.35f, cast(float) readme.spamKeywordHits * 0.10f);
    if (readme.shortenerLinks > 0)
        r += 0.20f;
    if (readme.uniqueDomains > 10)
        r += 0.10f;

    if (readme.linkCount >= 20 && readme.externalLinks >= 8 &&
        readme.codeFences == 0)
        r += 0.10f;

    return clamp01(r);
}

pure nothrow @nogc @safe
private float projectRisk(const PackageFacts* f, const ReadmeStats readme)
{
    float r = 0.50f;

    if (f.versionCount <= 1)
        r += 0.10f;
    if (f.stars >= 20)
        r -= 0.20f;
    else if (f.stars >= 5)
        r -= 0.10f;
    if (f.forks >= 3)
        r -= 0.10f;
    if (f.downloadsMonthly >= 100)
        r -= 0.15f;

    if (readme.codeHints == 0)
        r += 0.15f;
    if (f.depTotal == 0 && readme.codeHints < 2)
        r += 0.15f;
    if (f.readme.length < 200)
        r += 0.10f;

    return clamp01(r);
}

pure nothrow @nogc @safe
private float timingRisk(const PackageFacts* f, const RepoContext repo,
    out bool available)
{
    // Prefer an explicit repository creation date. When only a checkout is
    // available, use the git root commit, then the oldest added file as a
    // fallback proxy for repository age.
    long created = repo.hasCreatedAt ? repo.createdAtUnix : 0;
    if (created <= 0)
        created = repo.code.firstCommitUnix;
    if (created <= 0)
        created = repo.code.oldestFileAddedUnix;

    available = created > 0 && f.firstVersionUnix > 0;
    if (!available)
        return 0.50f;

    long days = (f.firstVersionUnix - created) / 86400;
    if (days < 0)
        days = 0;

    if (days <= 1)
        return 0.80f;
    if (days <= 7)
        return 0.65f;
    if (days <= 30)
        return 0.50f;
    if (days <= 180)
        return 0.35f;
    if (days <= 365)
        return 0.25f;
    return 0.15f;
}

/// Score a package. All inputs are already parsed/aggregated by the caller.
pure nothrow @nogc @safe
Evaluation scorePackage(const PackageFacts* f, const AuthorContext author,
    const DepStats deps, const ReadmeStats readme, const RepoContext repo,
    const ScoringConfig config)
{
    Evaluation e;

    bool newAuthor = isNewAuthor(author);
    float authorRisk = scoreAuthor(author).risk;

    // Description spam hits feed the metadata signal and two hard rules
    // below; count once (0 when there is no description).
    size_t descSpamHits = f.hasDescription ? countSpamTerms(f.description) : 0;
    float meta = metadataRisk(f, descSpamHits);
    float readmeScore = readmeRisk(f, readme);
    float depsScore = deps.risk;
    float proj = projectRisk(f, readme);
    bool timingAvailable;
    float timing = timingRisk(f, repo, timingAvailable);

    bool codeAvailable = repo.code.available;
    float codeScore = codeAvailable ? codeRisk(repo.code) : 0.80f;

    e.signals = SignalScores(authorRisk, meta, readmeScore, depsScore, proj,
        timing, codeScore, timingAvailable, codeAvailable);

    float[7] w = newAuthor ? config.newAuthorWeights : config.knownAuthorWeights;
    float weighted = authorRisk * w[0] + meta * w[1] +
        readmeScore * w[2] + depsScore * w[3] + proj * w[4];
    float weightSum = w[0] + w[1] + w[2] + w[3] + w[4];
    if (timingAvailable)
    {
        weighted += timing * w[5];
        weightSum += w[5];
    }
    // Code is treated like timing: an absent scan is missing data, not evidence
    // of badness, so it is left out and the remaining weights renormalize.
    // `signals.code` still reports the "not analyzed" value for the review pass.
    if (codeAvailable)
    {
        weighted += codeScore * w[6];
        weightSum += w[6];
    }
    else
        addReason(e, "repository code was not analyzed");

    float risk = weightSum > 0 ? (weighted / weightSum) * 100.0f : 50.0f;

    // Strong trust signals cap the risk unless a later rule boosts it.
    if (author.otherTotalDownloads >= 10000 &&
        author.otherActivePackageCount > 0)
    {
        risk = minf(risk, 35.0f);
        addReason(e, "author maintains a large, active package portfolio");
    }
    else if (f.downloadsMonthly >= 1000)
    {
        risk = minf(risk, 40.0f);
        addReason(e, "package has a high monthly download count");
    }
    else if (f.stars >= 100 && author.otherPackageCount > 0)
    {
        risk = minf(risk, 45.0f);
        addReason(e, "repository has substantial community traction");
    }

    // Explicit spam rules. These are intentionally few and reviewable.
    // `hardRuleFired` records that one of them decided, so the final trust
    // cap below cannot undo it: the cap is exactly the "real spam can fake
    // downloads" case the readme evidence is meant to survive.
    bool hardRuleFired = false;
    if (newAuthor && readmeScore >= 0.70f &&
        (readme.suspiciousLinks > 0 || readme.spamKeywordHits > 0 ||
         readme.externalLinks > 0))
    {
        risk = maxf(risk, 80.0f);
        addReason(e, "new author combined with a link-heavy readme");
        hardRuleFired = true;
    }
    if (readme.suspiciousLinks >= 2 && readme.codeHints == 0)
    {
        risk = maxf(risk, 75.0f);
        addReason(e, "multiple suspicious links and no D code signals");
        hardRuleFired = true;
    }
    if (readme.spamKeywordHits >= 2)
    {
        risk = maxf(risk, 70.0f);
        addReason(e, "readme contains multiple spam keywords");
        hardRuleFired = true;
    }
    if (readme.shortenerLinks > 0 && readme.codeHints == 0)
    {
        risk = maxf(risk, 70.0f);
        addReason(e, "readme contains URL shortener links");
        hardRuleFired = true;
    }
    if (readme.externalLinks >= 20 && readme.codeHints <= 1 &&
        f.depTotal == 0)
    {
        risk = maxf(risk, 72.0f);
        addReason(e, "link-heavy readme with no dependencies or D code");
        hardRuleFired = true;
    }
    if (descSpamHits >= 2)
    {
        risk = maxf(risk, 70.0f);
        addReason(e, "package description contains several spam keywords");
        hardRuleFired = true;
    }
    // The registry's metadata link and the readme often point at the same
    // marketing/landing page in low-effort spam packages. Requiring no
    // dependencies, no code, and almost no downloads avoids flagging normal
    // libraries that simply mention their own homepage.
    // Both homepage rules below scan the readme for the homepage URL. The
    // scan is O(readme), so run it once, and only when the cheap guards of
    // either rule pass.
    bool homepageInReadme = f.hasHomepage && f.depTotal == 0 &&
        ((f.downloadsTotal <= 10 && readme.codeHints == 0 &&
          readme.externalLinks >= 3) ||
         (author.otherPackageCount == 0 && author.otherTotalDownloads == 0 &&
          f.downloadsTotal <= 20 && f.versionCount <= 5 && f.hasRepository &&
          f.repoProject.length > 0)) &&
        countOccurrencesI(f.readme, trim(f.homepage)) > 0;
    if (f.hasHomepage && f.depTotal == 0 && f.downloadsTotal <= 10 &&
        readme.codeHints == 0 && readme.externalLinks >= 3 &&
        homepageInReadme)
    {
        risk = maxf(risk, 70.0f);
        addReason(e, "metadata homepage is repeated in a link-only readme");
        hardRuleFired = true;
    }

    // Unknown-author, no-traction package promoting an external product/homepage
    // that is not the source repository. Common SEO/spam pattern.
    if (author.otherPackageCount == 0 && author.otherTotalDownloads == 0 &&
        f.downloadsTotal <= 20 && f.versionCount <= 5 && f.depTotal == 0 &&
        f.hasHomepage && f.hasRepository && f.repoProject.length > 0)
    {
        bool pointsAtRepo = containsI(f.homepage, f.repoProject);
        if (!pointsAtRepo && homepageInReadme)
        {
            risk = maxf(risk, 70.0f);
            addReason(e,
                "unknown author promotes an external homepage instead of the repository");
            hardRuleFired = true;
        }
    }
    if (readme.linkCount >= 20 && readme.externalLinks >= 8 &&
        readme.codeHints == 0 && readme.wordCount < 400)
    {
        risk = maxf(risk, 65.0f);
        addReason(e, "many external links but no code examples in the readme");
        hardRuleFired = true;
    }
    if (codeAvailable && repo.code.dFileCount == 0)
    {
        risk = maxf(risk, 80.0f);
        addReason(e, "repository contains no D source files");
        hardRuleFired = true;
    }
    else if (codeAvailable && repo.code.codeLines < 20 &&
        f.downloadsTotal <= 10)
    {
        risk = maxf(risk, 70.0f);
        addReason(e, "repository has almost no D source code");
        hardRuleFired = true;
    }
    else if (codeAvailable && author.otherPackageCount == 0 &&
        author.otherTotalDownloads == 0 &&
        f.downloadsTotal <= 20 && f.downloadsMonthly <= 10 &&
        timingAvailable && timing >= 0.65f &&
        repo.code.dFileCount <= 2 && repo.code.codeLines < 200)
    {
        // Fresh throwaway package: unknown author, published right after repo
        // creation, almost no code, no traction. Common spam/SEO pattern.
        risk = maxf(risk, 72.0f);
        addReason(e, "fresh unknown-author package with very little D code");
        hardRuleFired = true;
    }

    // Recency rules. These are skipped when the caller does not supply a
    // current timestamp. They target fresh, zero-traction packages with no
    // documentation, which are common in spam waves.
    if (repo.nowUnix > 0 && f.firstVersionUnix > 0)
    {
        long ageDays = (repo.nowUnix - f.firstVersionUnix) / 86400;
        if (ageDays < 0)
            ageDays = 0;

        if (ageDays <= 90 && f.downloadsTotal <= 10 &&
            readme.codeHints == 0 && readme.linkCount == 0 &&
            f.versionCount <= 2)
        {
            risk = maxf(risk, 72.0f);
            addReason(e, "new, undocumented package with no downloads");
            hardRuleFired = true;
        }
        if (ageDays <= 180 && f.downloadsTotal <= 10 &&
            readme.codeHints == 0 && readme.externalLinks >= 5)
        {
            risk = maxf(risk, 70.0f);
            addReason(e, "new package whose readme is mostly external links");
            hardRuleFired = true;
        }
    }

    // A final trust floor. Real spam can fake downloads, so clear readme
    // evidence is allowed to keep the higher risk.
    bool clearSpam = readme.spamKeywordHits >= 2 ||
        readme.shortenerLinks > 0 || readme.suspiciousLinks >= 2 ||
        descSpamHits >= 2;
    // A large codebase only counts as trust when the readme corroborates it. A
    // repository full of D next to a readme that shows no D at all is the
    // signature of padded code in a link-farm package, and must not be able to
    // override the hard spam rules above.
    bool strongCode = codeAvailable && repo.code.codeLines >= 500 &&
        repo.code.declarationCount >= 15 && readme.codeHints > 0;
    bool strongTrust = f.downloadsMonthly >= 1000 ||
        (author.otherTotalDownloads >= 10000 &&
         author.otherActivePackageCount > 0) ||
        (f.stars >= 100 && author.otherPackageCount > 0) ||
        strongCode;
    if (strongTrust && !clearSpam && !hardRuleFired)
    {
        risk = minf(risk, 45.0f);
        addReason(e, "strong uptake or author trust lowers the final risk");
    }

    // Explanations for the review pass.
    if (newAuthor)
        addReason(e, "new author (no previous packages)");
    else if (author.otherPackageCount >= 5 &&
        author.otherZeroDownloadPackages * 2 >= author.otherPackageCount)
        addReason(e, "author has many packages with zero downloads");

    if (!f.hasLicense && !f.hasAuthors && !f.hasRepository)
        addReason(e, "metadata lacks license, authors, and repository");
    else
    {
        if (!f.hasLicense)
            addReason(e, "no license declared");
        if (!f.hasRepository)
            addReason(e, "no source repository declared");
    }

    if (readme.codeHints == 0)
        addReason(e, "readme has no recognizable D code");
    if (readme.externalLinks > 5)
        addReason(e, "readme links heavily to external sites");
    if (deps.unknownCount > 0)
        addReason(e, "some dependencies are unknown to the registry");
    if (timingAvailable && timing >= 0.65f)
        addReason(e, "package was published very soon after repository creation");
    if (codeAvailable)
    {
        if (strongCode)
            addReason(e, "repository contains substantial D code");
        else if (repo.code.dFileCount > 0 && repo.code.codeLines < 50)
            addReason(e, "repository contains very little D code");
        if (repo.code.unittestBlocks > 0 && !strongCode)
            addReason(e, "repository includes unittests");
    }

    e.risk = clamp100(risk);
    e.spam = e.risk >= config.spamThreshold;
    return e;
}

unittest
{
    PackageFacts legit;
    legit.name = "legit";
    legit.license = "MIT";
    legit.description = "A useful library for doing useful things.";
    legit.homepage = "https://github.com/me/legit";
    legit.repoProject = "legit";
    legit.repoOwner = "me";
    legit.hasLicense = true;
    legit.hasDescription = true;
    legit.hasHomepage = true;
    legit.hasAuthors = true;
    legit.hasRepository = true;
    legit.categoriesCount = 2;
    legit.versionCount = 10;
    legit.stars = 60;
    legit.forks = 8;
    legit.downloadsMonthly = 500;
    legit.depTotal = 1;
    legit.depCount = 1;
    legit.depNames[0] = "vibe-d";
    legit.readme = "```d\nimport std.stdio;\nvoid main() {}\n```\nUsage: dub add legit";

    AuthorContext established;
    established.otherPackageCount = 4;
    established.otherActivePackageCount = 2;
    established.otherTotalDownloads = 50_000;
    established.otherBestDownloads = 30_000;
    established.otherTotalStars = 120;

    DepStats deps;
    deps.risk = 0.20f;
    deps.count = 1;
    deps.knownCount = 1;
    deps.popularCount = 1;

    ReadmeStats readme;
    readme.codeHints = 6;
    readme.codeFences = 1;
    readme.wordCount = 40;

    ScoringConfig cfg;
    auto good = scorePackage(&legit, established, deps, readme,
        RepoContext.init, cfg);
    assert(!good.spam);
    assert(good.risk < 40.0f);

    PackageFacts spam;
    spam.name = "cheap-essays";
    spam.description = "Best essay writing service, buy now";
    spam.versionCount = 1;
    spam.hasDescription = true;
    spam.readme = "https://bit.ly/a https://t.me/b https://casino.example.com " ~
        "https://wa.me/1 cheap price buy now";

    AuthorContext newAuthor;
    DepStats noDeps;
    noDeps.risk = 0.55f;

    ReadmeStats spamReadme;
    spamReadme.linkCount = 4;
    spamReadme.externalLinks = 4;
    spamReadme.suspiciousLinks = 3;
    spamReadme.shortenerLinks = 1;
    spamReadme.spamKeywordHits = 3;
    spamReadme.codeHints = 0;

    auto bad = scorePackage(&spam, newAuthor, noDeps, spamReadme,
        RepoContext.init, cfg);
    assert(bad.spam);
    assert(bad.risk >= 70.0f);

    // A real repository scan should lower the code signal, while a repository
    // with no D sources should raise it and produce an explanation.
    RepoContext codeRepo;
    codeRepo.code.available = true;
    codeRepo.code.dFileCount = 12;
    codeRepo.code.codeLines = 1800;
    codeRepo.code.declarationCount = 40;
    codeRepo.code.importCount = 18;
    codeRepo.code.unittestBlocks = 12;
    codeRepo.code.commentLines = 200;
    auto codeGood = scorePackage(&legit, established, deps, readme,
        codeRepo, cfg);
    assert(codeGood.signals.codeAvailable);
    assert(codeGood.signals.code < 0.2f);

    RepoContext noCodeRepo;
    noCodeRepo.code.available = true;
    auto noCode = scorePackage(&legit, established, deps, readme,
        noCodeRepo, cfg);
    assert(noCode.signals.codeAvailable);
    assert(noCode.signals.code > 0.9f);
    assert(noCode.reasonCount > 0);

    // Git dates are a repository-age proxy when repo.createdAt is absent.
    legit.firstVersionUnix = 1_600_000_000;
    RepoContext freshRepo;
    freshRepo.code.available = true;
    freshRepo.code.dFileCount = 4;
    freshRepo.code.codeLines = 400;
    freshRepo.code.firstCommitUnix = legit.firstVersionUnix - 3 * 86400;
    auto fresh = scorePackage(&legit, established, deps, readme,
        freshRepo, cfg);
    assert(fresh.signals.timingAvailable);
    assert(fresh.signals.timing >= 0.65f);

    RepoContext oldRepo;
    oldRepo.code.available = true;
    oldRepo.code.dFileCount = 4;
    oldRepo.code.codeLines = 400;
    oldRepo.code.oldestFileAddedUnix = legit.firstVersionUnix - 400 * 86400;
    auto old = scorePackage(&legit, established, deps, readme,
        oldRepo, cfg);
    assert(old.signals.timingAvailable);
    assert(old.signals.timing <= 0.25f);
}

unittest
{
    // One broad spam term in a description must not floor the risk or disable
    // the trust cap: "casino game engine" and "pharmacy inventory system" are
    // ordinary packages. The readme rule already requires two hits, so the
    // description rule must not be stricter.
    PackageFacts f;
    f.name = "casino-engine";
    f.description = "A casino game engine for D";
    f.hasDescription = true;
    f.license = "MIT";
    f.hasLicense = true;
    f.hasAuthors = true;
    f.hasHomepage = true;
    f.homepage = "https://github.com/me/casino-engine";
    f.hasRepository = true;
    f.repoOwner = "me";
    f.repoProject = "casino-engine";
    f.versionCount = 5;
    f.downloadsTotal = 20_000;
    f.downloadsMonthly = 5_000;
    f.depCount = 1;
    f.depTotal = 1;
    f.readme = "```d\nimport std.stdio;\nvoid main() {}\n```";

    AuthorContext known;
    known.otherPackageCount = 2;
    known.otherActivePackageCount = 1;
    known.otherTotalDownloads = 20_000;

    DepStats deps;
    deps.risk = 0.20f;
    deps.count = 1;
    deps.knownCount = 1;
    deps.popularCount = 1;

    ReadmeStats readme;
    readme.codeHints = 5;
    readme.codeFences = 1;
    readme.wordCount = 40;

    RepoContext repo;
    repo.code.available = true;
    repo.code.dFileCount = 8;
    repo.code.codeLines = 1200;
    repo.code.declarationCount = 30;
    repo.code.importCount = 10;
    repo.code.unittestBlocks = 5;

    ScoringConfig cfg;
    auto one = scorePackage(&f, known, deps, readme, repo, cfg);
    assert(!one.spam,
        "a single spam term in a description must not flag a package");
    assert(one.risk < 60.0f);

    // Two distinct terms in the description still floor the risk.
    PackageFacts two = f;
    two.description = "Best casino and cheap price, buy now";
    auto floored = scorePackage(&two, known, deps, readme, repo, cfg);
    assert(floored.risk >= 70.0f,
        "two spam terms in a description must floor the risk");
}

unittest
{
    // Code padding must not defeat the hard spam rules. A link-farm package
    // whose repository carries just enough D to trip `strongCode` used to be
    // capped at 45 and reported as not spam, while its own reasons listed three
    // hard spam rules that had fired.
    PackageFacts f;
    f.name = "seo-booster";
    f.description = "Boost your ranking";
    f.hasDescription = true;
    f.license = "MIT";
    f.hasLicense = true;
    f.hasAuthors = true;
    f.homepage = "https://seo.example.com";
    f.hasHomepage = true;
    f.hasRepository = true;
    f.repoOwner = "x";
    f.repoProject = "seo-booster";
    f.versionCount = 1;
    f.readme = "https://seo.example.com https://a.example.com " ~
        "https://b.example.com https://c.example.com https://d.example.com";

    AuthorContext newAuthor;
    DepStats deps;
    deps.risk = 0.55f;

    ReadmeStats readme;
    readme.linkCount = 5;
    readme.externalLinks = 5;
    readme.codeHints = 0;
    readme.wordCount = 5;
    readme.linkDensity = 45.0f;

    RepoContext repo;
    repo.code.available = true;
    repo.code.dFileCount = 3;
    repo.code.codeLines = 600;
    repo.code.declarationCount = 20;
    repo.code.importCount = 5;
    repo.code.unittestBlocks = 0;
    repo.code.testFiles = 0;

    ScoringConfig cfg;
    auto padded = scorePackage(&f, newAuthor, deps, readme, repo, cfg);
    assert(padded.spam,
        "padded code must not override the hard spam rules");
    assert(padded.risk >= 70.0f,
        "padded code must not cap the risk below the hard spam floor");

    // A genuine library whose readme actually shows D code keeps its cap.
    PackageFacts genuine = f;
    genuine.name = "real-lib";
    genuine.description = "A useful library for doing useful things.";
    genuine.homepage = "https://github.com/me/real-lib";
    genuine.repoOwner = "me";
    genuine.repoProject = "real-lib";
    genuine.versionCount = 10;
    genuine.downloadsMonthly = 2_000;
    genuine.readme = "```d\nimport reallib;\nvoid main() {}\n```";

    ReadmeStats realReadme;
    realReadme.codeHints = 6;
    realReadme.codeFences = 1;
    realReadme.wordCount = 60;

    AuthorContext known;
    known.otherPackageCount = 3;
    known.otherActivePackageCount = 2;
    known.otherTotalDownloads = 50_000;

    auto good = scorePackage(&genuine, known, deps, realReadme, repo, cfg);
    assert(!good.spam, "a real library must not be flagged");
    assert(good.risk <= 45.0f,
        "a real library with substantial code keeps its trust cap");
}

unittest
{
    // A hard spam rule that has fired must not be undone by the final trust
    // cap. The cap is exactly what "real spam can fake downloads" warns about,
    // and it used to override the hard rules for any package with enough
    // downloads or stars — leaving a reason list that said both "this is spam"
    // and "trust lowers the risk".
    PackageFacts f;
    f.name = "empty-repo";
    f.hasDescription = true;
    f.description = "A useful library for doing useful things.";
    f.hasLicense = true;
    f.license = "MIT";
    f.hasAuthors = true;
    f.hasRepository = true;
    f.repoOwner = "me";
    f.repoProject = "empty-repo";
    f.versionCount = 5;
    f.downloadsTotal = 50_000;
    f.downloadsMonthly = 5_000;
    f.readme = "A useful library.\n\nUsage: import emptyrepo;\n";

    AuthorContext known;
    known.otherPackageCount = 2;
    known.otherActivePackageCount = 1;
    known.otherTotalDownloads = 50_000;

    DepStats deps;
    deps.risk = 0.20f;
    deps.count = 1;
    deps.knownCount = 1;

    ReadmeStats readme;
    readme.codeHints = 3;
    readme.wordCount = 30;

    RepoContext repo;
    repo.code.available = true;
    repo.code.dFileCount = 0; // no D sources at all

    ScoringConfig cfg;
    auto e = scorePackage(&f, known, deps, readme, repo, cfg);
    assert(e.risk >= 80.0f,
        "a hard rule that fired must not be undone by the trust cap");
}

unittest
{
    // Code that was never analyzed is missing data, not evidence of badness.
    // It must be left out of the weighted average exactly like the timing
    // signal, instead of contributing a 0.80 risk at a large weight. That
    // conflation swung a clean proposal's score by ~28 points depending on
    // whether the caller happened to supply a scan.
    PackageFacts f;
    f.name = "my-lib";
    f.license = "MIT";
    f.hasLicense = true;
    f.hasAuthors = true;
    f.hasDescription = true;
    f.description = "A small D library for parsing things";
    f.hasHomepage = true;
    f.homepage = "https://github.com/me/my-lib";
    f.hasRepository = true;
    f.repoOwner = "me";
    f.repoProject = "my-lib";
    f.versionCount = 1;
    f.depCount = 1;
    f.depTotal = 1;
    f.readme = "# my-lib\n\nUsage:\n```d\nimport mylib;\nvoid main(){}\n```\n";

    AuthorContext newAuthor;
    DepStats deps;
    deps.risk = 0.20f;
    deps.count = 1;
    deps.knownCount = 1;
    deps.popularCount = 1;

    ReadmeStats readme;
    readme.codeHints = 6;
    readme.codeFences = 1;
    readme.wordCount = 20;

    RepoContext withCode;
    withCode.code.available = true;
    withCode.code.dFileCount = 4;
    withCode.code.codeLines = 350;
    withCode.code.declarationCount = 12;
    withCode.code.importCount = 6;
    withCode.code.unittestBlocks = 4;
    withCode.code.testFiles = 1;

    ScoringConfig cfg;
    auto analyzed = scorePackage(&f, newAuthor, deps, readme, withCode, cfg);
    auto notAnalyzed = scorePackage(&f, newAuthor, deps, readme,
        RepoContext.init, cfg);

    assert(!notAnalyzed.signals.codeAvailable);
    // The reported signal still says "not analyzed" for the review pass.
    assert(notAnalyzed.signals.code >= 0.75f);
    assert(notAnalyzed.risk - analyzed.risk < 15.0f,
        "missing code analysis must not swing the risk by tens of points");
}

unittest
{
    // The author signal reported by scorePackage must be scoreAuthor's own
    // result. It used to be overridden for new authors, so the two disagreed
    // about how risky a brand-new author is.
    PackageFacts f;
    f.name = "pkg";
    f.hasLicense = true;
    f.hasDescription = true;
    f.description = "A useful library for doing useful things.";
    f.hasAuthors = true;
    f.hasRepository = true;
    f.versionCount = 2;
    f.readme = "```d\nimport std;\n``` usage example";

    AuthorContext newAuthor;
    DepStats deps;
    deps.risk = 0.2f;
    ReadmeStats readme;
    readme.codeHints = 3;
    readme.codeFences = 1;

    ScoringConfig cfg;
    auto e = scorePackage(&f, newAuthor, deps, readme, RepoContext.init, cfg);
    assert(e.signals.author == scoreAuthor(newAuthor).risk);
    assert(e.signals.author == 0.35f);
}

unittest
{
    // Missing code analysis must increase risk significantly.
    PackageFacts f;
    f.name = "pkg";
    f.license = "MIT";
    f.description = "A useful library for doing useful things.";
    f.homepage = "https://github.com/me/pkg";
    f.repoProject = "pkg";
    f.repoOwner = "me";
    f.hasLicense = true;
    f.hasDescription = true;
    f.hasHomepage = true;
    f.hasAuthors = true;
    f.hasRepository = true;
    f.versionCount = 3;
    f.depCount = 1;
    f.depTotal = 1;
    f.readme = "```d\nimport std;\n``` usage example";

    AuthorContext known;
    known.otherPackageCount = 2;
    known.otherActivePackageCount = 1;
    known.otherTotalDownloads = 5000;

    DepStats deps; deps.risk = 0.2f; deps.count = 1; deps.knownCount = 1;
    ReadmeStats readme; readme.codeHints = 3; readme.codeFences = 1; readme.wordCount = 20;
    ScoringConfig cfg;

    auto noCode = scorePackage(&f, known, deps, readme, RepoContext.init, cfg);
    assert(!noCode.signals.codeAvailable);
    assert(noCode.signals.code >= 0.75f);

    RepoContext withCode;
    withCode.code.available = true;
    withCode.code.dFileCount = 10;
    withCode.code.codeLines = 1200;
    withCode.code.declarationCount = 30;
    withCode.code.importCount = 10;
    withCode.code.unittestBlocks = 5;
    auto hasCode = scorePackage(&f, known, deps, readme, withCode, cfg);
    assert(hasCode.signals.codeAvailable);
    // A real code scan still lowers the risk, but only modestly: an absent scan
    // is missing data and no longer contributes a 0.80 risk to the average.
    assert(hasCode.risk < noCode.risk);
}
