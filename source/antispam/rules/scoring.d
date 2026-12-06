/**
 * Aggregate anti-spam scoring.
 *
 * Each signal produces a risk in [0, 1]. The final risk is a weighted average
 * (0..100) plus a few explicit rule boosts/caps. "Spam" is simply
 * `risk >= config.spamThreshold`; keeping the per-signal values and reasons in
 * the output makes the initial threshold easy to review and tune later.
 */
module antispam.rules.scoring;

import antispam.rules.author : AuthorContext, scoreAuthor;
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
private float clamp01(float v)
{
    if (v < 0.0f)
        return 0.0f;
    if (v > 1.0f)
        return 1.0f;
    return v;
}

pure nothrow @nogc @safe
private float clamp100(float v)
{
    if (v < 0.0f)
        return 0.0f;
    if (v > 100.0f)
        return 100.0f;
    return v;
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
private float metadataRisk(const PackageFacts* f)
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
        if (countSpamTerms(f.description) > 0)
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

    bool isNewAuthor = author.otherPackageCount == 0 &&
        author.otherTotalDownloads == 0;
    float authorRisk = scoreAuthor(author).risk;
    if (isNewAuthor)
        authorRisk = 0.35f; // being new is not suspicious by itself

    float meta = metadataRisk(f);
    float readmeScore = readmeRisk(f, readme);
    float depsScore = deps.risk;
    float proj = projectRisk(f, readme);
    bool timingAvailable;
    float timing = timingRisk(f, repo, timingAvailable);

    bool codeAvailable = repo.code.available;
    float codeScore = codeAvailable ? codeRisk(repo.code) : 0.80f;

    e.signals = SignalScores(authorRisk, meta, readmeScore, depsScore, proj,
        timing, codeScore, timingAvailable, codeAvailable);

    float[7] w = isNewAuthor ? config.newAuthorWeights : config.knownAuthorWeights;
    float weighted = authorRisk * w[0] + meta * w[1] +
        readmeScore * w[2] + depsScore * w[3] + proj * w[4];
    float weightSum = w[0] + w[1] + w[2] + w[3] + w[4];
    if (timingAvailable)
    {
        weighted += timing * w[5];
        weightSum += w[5];
    }
    // Always include code. Missing analysis is risky.
    weighted += codeScore * w[6];
    weightSum += w[6];
    if (!codeAvailable)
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
    if (isNewAuthor && readmeScore >= 0.70f &&
        (readme.suspiciousLinks > 0 || readme.spamKeywordHits > 0 ||
         readme.externalLinks > 0))
    {
        risk = maxf(risk, 80.0f);
        addReason(e, "new author combined with a link-heavy readme");
    }
    if (readme.suspiciousLinks >= 2 && readme.codeHints == 0)
    {
        risk = maxf(risk, 75.0f);
        addReason(e, "multiple suspicious links and no D code signals");
    }
    if (readme.spamKeywordHits >= 2)
    {
        risk = maxf(risk, 70.0f);
        addReason(e, "readme contains multiple spam keywords");
    }
    if (readme.shortenerLinks > 0 && readme.codeHints == 0)
    {
        risk = maxf(risk, 70.0f);
        addReason(e, "readme contains URL shortener links");
    }
    if (readme.externalLinks >= 20 && readme.codeHints <= 1 &&
        f.depTotal == 0)
    {
        risk = maxf(risk, 72.0f);
        addReason(e, "link-heavy readme with no dependencies or D code");
    }
    if (f.hasDescription && countSpamTerms(f.description) > 0)
    {
        risk = maxf(risk, 70.0f);
        addReason(e, "package description contains spam keywords");
    }
    // The registry's metadata link and the readme often point at the same
    // marketing/landing page in low-effort spam packages. Requiring no
    // dependencies, no code, and almost no downloads avoids flagging normal
    // libraries that simply mention their own homepage.
    if (f.hasHomepage && f.depTotal == 0 && f.downloadsTotal <= 10 &&
        readme.codeHints == 0 && readme.externalLinks >= 3 &&
        countOccurrencesI(f.readme, trim(f.homepage)) > 0)
    {
        risk = maxf(risk, 70.0f);
        addReason(e, "metadata homepage is repeated in a link-only readme");
    }

    // Unknown-author, no-traction package promoting an external product/homepage
    // that is not the source repository. Common SEO/spam pattern.
    if (author.otherPackageCount == 0 && author.otherTotalDownloads == 0 &&
        f.downloadsTotal <= 20 && f.versionCount <= 5 && f.depTotal == 0 &&
        f.hasHomepage && f.hasRepository && f.repoProject.length > 0)
    {
        bool pointsAtRepo = containsI(f.homepage, f.repoProject);
        bool homepageMentioned = countOccurrencesI(f.readme, trim(f.homepage)) > 0;
        if (!pointsAtRepo && homepageMentioned)
        {
            risk = maxf(risk, 70.0f);
            addReason(e, "unknown author promotes an external homepage instead of the repository");
        }
    }
    if (readme.linkCount >= 20 && readme.externalLinks >= 8 &&
        readme.codeHints == 0 && readme.wordCount < 400)
    {
        risk = maxf(risk, 65.0f);
        addReason(e, "many external links but no code examples in the readme");
    }
    if (codeAvailable && repo.code.dFileCount == 0)
    {
        risk = maxf(risk, 80.0f);
        addReason(e, "repository contains no D source files");
    }
    else if (codeAvailable && repo.code.codeLines < 20 &&
        f.downloadsTotal <= 10)
    {
        risk = maxf(risk, 70.0f);
        addReason(e, "repository has almost no D source code");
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
        }
        if (ageDays <= 180 && f.downloadsTotal <= 10 &&
            readme.codeHints == 0 && readme.externalLinks >= 5)
        {
            risk = maxf(risk, 70.0f);
            addReason(e, "new package whose readme is mostly external links");
        }
    }

    // A final trust floor. Real spam can fake downloads, so clear readme
    // evidence is allowed to keep the higher risk.
    bool clearSpam = readme.spamKeywordHits >= 2 ||
        readme.shortenerLinks > 0 || readme.suspiciousLinks >= 2 ||
        (f.hasDescription && countSpamTerms(f.description) > 0);
    bool strongCode = codeAvailable && repo.code.codeLines >= 500 &&
        repo.code.declarationCount >= 15;
    bool strongTrust = f.downloadsMonthly >= 1000 ||
        (author.otherTotalDownloads >= 10000 &&
         author.otherActivePackageCount > 0) ||
        (f.stars >= 100 && author.otherPackageCount > 0) ||
        strongCode;
    if (strongTrust && !clearSpam)
    {
        risk = minf(risk, 45.0f);
        addReason(e, "strong uptake or author trust lowers the final risk");
    }

    // Explanations for the review pass.
    if (isNewAuthor)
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
    assert(hasCode.risk + 15.0f < noCode.risk);
}
