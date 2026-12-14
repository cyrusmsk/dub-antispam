/**
 * Author reputation signal.
 *
 * The registry dump does not expose account creation dates, so reputation is
 * derived from the author's other packages: downloads, maintenance activity,
 * repository stars, and whether a burst of zero-download packages exists.
 */
module antispam.rules.author;

import antispam.text : clamp01;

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
    /// Collected for reporting only. Not used by `scoreAuthor`: an author's
    /// tenure is already covered by `otherPackageCount`, and a burst of
    /// packages by `otherRecentPackageCount`.
    uint firstPackageYear;
}

struct AuthorResult
{
    float risk;  // 0 = trustworthy, 1 = suspicious
}

enum secondsPerDay = 86400L;

/// A package counts as active when its last version is within this window.
enum activeWindowDays = 730L;

/**
 * Whether a package counts as actively maintained.
 *
 * Shared by the dump path and the wrapper-request path so that
 * `otherActivePackageCount` means one thing everywhere. It deliberately does
 * not consider downloads: a popular but abandoned package is not active, and a
 * brand-new package with no downloads yet may well be.
 */
pure nothrow @nogc @safe
bool isActivePackage(long lastVersionUnix, long now)
{
    return lastVersionUnix > 0 && now > 0 &&
        lastVersionUnix >= now - activeWindowDays * secondsPerDay;
}

/**
 * A new author is one with no other packages in the registry.
 *
 * Single definition, used both to score the author signal and to pick the
 * weight vector in `scorePackage`.
 */
pure nothrow @nogc @safe
bool isNewAuthor(const AuthorContext ctx)
{
    return ctx.otherPackageCount == 0;
}

/// Score an author context. A missing/zero context is treated as a new author.
pure nothrow @nogc @safe
AuthorResult scoreAuthor(const AuthorContext ctx)
{
    float risk;

    if (isNewAuthor(ctx))
    {
        // Most registry authors only publish one package. Being new is a mild
        // signal; it only becomes strong when combined with other evidence, and
        // `scorePackage` already lowers the author weight for new authors.
        risk = 0.35f;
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
    return AuthorResult(risk);
}

unittest
{
    // A new author is a mild signal, not a suspicious one. `scorePackage` used
    // to override `scoreAuthor` for new authors, which left this function's
    // result unreachable in the aggregate path and contradicted its contract.
    AuthorContext newAuthor;
    assert(isNewAuthor(newAuthor));
    assert(scoreAuthor(newAuthor).risk == 0.35f);

    // Still a new author when the context reports no other packages, whatever
    // else the caller filled in.
    AuthorContext inconsistent;
    inconsistent.otherTotalStars = 500;
    inconsistent.otherTotalDownloads = 50_000;
    assert(isNewAuthor(inconsistent));
    assert(scoreAuthor(inconsistent).risk == 0.35f);

    AuthorContext established;
    established.otherPackageCount = 3;
    established.otherActivePackageCount = 2;
    established.otherTotalDownloads = 50_000;
    established.otherBestDownloads = 40_000;
    established.otherTotalStars = 200;
    assert(!isNewAuthor(established));
    assert(scoreAuthor(established).risk <= 0.15f);

    AuthorContext farm;
    farm.otherPackageCount = 8;
    farm.otherActivePackageCount = 0;
    farm.otherTotalDownloads = 0;
    farm.otherZeroDownloadPackages = 8;
    assert(scoreAuthor(farm).risk >= 0.80f);
}
