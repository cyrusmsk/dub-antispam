/**
 * Author reputation signal.
 *
 * The registry dump does not expose account creation dates, so reputation is
 * derived from the author's other packages: downloads, maintenance activity,
 * repository stars, and whether a burst of zero-download packages exists.
 */
module antispam.rules.author;

struct AuthorContext
{
    /// Stats for the author's other packages (current package excluded).
    uint otherPackageCount;
    uint otherActivePackageCount;
    uint otherRecentPackageCount;
    uint otherZeroDownloadPackages;
    long otherTotalDownloads;
    long otherBestDownloads;
    long otherTotalStars;
    uint firstPackageYear;
}

struct AuthorResult
{
    float risk;  // 0 = trustworthy, 1 = suspicious
    float trust; // 1 - risk, kept for readability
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

/// Score an author context. A missing/zero context is treated as a new author.
pure nothrow @nogc @safe
AuthorResult scoreAuthor(const AuthorContext ctx)
{
    float risk;

    if (ctx.otherPackageCount == 0)
    {
        // Most registry authors only publish one package. Being new is a mild
        // signal; it only becomes strong when combined with other evidence.
        risk = 0.65f;
        if (ctx.otherTotalDownloads >= 1000 || ctx.otherTotalStars >= 50)
            risk = 0.35f;
        if (ctx.otherTotalDownloads == 0 && ctx.otherTotalStars == 0)
            risk = 0.75f;
    }
    else
    {
        bool popular = ctx.otherTotalDownloads >= 5000 ||
            ctx.otherBestDownloads >= 1000;
        bool active = ctx.otherActivePackageCount > 0;

        if (popular && active)
            risk = 0.10f;
        else if (popular)
            risk = 0.25f;
        else if (active)
            risk = 0.45f;
        else if (ctx.otherTotalDownloads == 0)
            risk = 0.80f;
        else
            risk = 0.60f;

        if (ctx.otherTotalStars >= 100)
            risk -= 0.10f;
        else if (ctx.otherTotalStars >= 20)
            risk -= 0.05f;

        if (ctx.otherPackageCount >= 5 &&
            ctx.otherZeroDownloadPackages * 2 >= ctx.otherPackageCount)
            risk += 0.15f;

        if (ctx.otherRecentPackageCount >= 3 &&
            ctx.otherTotalDownloads == 0)
            risk += 0.15f;
    }

    risk = clamp01(risk);
    return AuthorResult(risk, 1.0f - risk);
}

unittest
{
    AuthorContext newAuthor;
    assert(scoreAuthor(newAuthor).risk >= 0.70f);

    AuthorContext established;
    established.otherPackageCount = 3;
    established.otherActivePackageCount = 2;
    established.otherTotalDownloads = 50_000;
    established.otherBestDownloads = 40_000;
    established.otherTotalStars = 200;
    assert(scoreAuthor(established).risk <= 0.15f);

    AuthorContext farm;
    farm.otherPackageCount = 8;
    farm.otherActivePackageCount = 0;
    farm.otherTotalDownloads = 0;
    farm.otherZeroDownloadPackages = 8;
    assert(scoreAuthor(farm).risk >= 0.80f);
}
