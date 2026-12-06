/**
 * CSV export for manual review of scored packages.
 *
 * The CSV keeps the raw signal values and reasons, so thresholds can be tuned
 * without re-running the scorer.
 */
module antispam.report;

import std.format : format;
import std.stdio : File;

import antispam.dump : ScoredPackage;
import antispam.rules.scoring : Evaluation;
import antispam.text : Str;

private immutable string[] header = [
    "name",
    "owner",
    "versions",
    "first_version_unix",
    "last_version_unix",
    "downloads_total",
    "downloads_monthly",
    "stars",
    "forks",
    "issues",
    "license",
    "homepage",
    "repo",
    "author_other_packages",
    "author_active_packages",
    "author_other_downloads",
    "author_other_stars",
    "dep_count",
    "dep_popular",
    "dep_unknown",
    "readme_links",
    "readme_external",
    "readme_suspicious",
    "readme_domains",
    "readme_code_hints",
    "readme_words",
    "code_available",
    "code_files",
    "code_d_files",
    "code_lines",
    "code_declarations",
    "code_imports",
    "code_unittests",
    "code_test_files",
    "code_first_commit_unix",
    "code_oldest_file_unix",
    "risk",
    "spam",
    "signals",
    "reasons",
];

private void csvField(File f, Str s)
{
    bool quote = false;
    foreach (c; s)
    {
        if (c == ',' || c == '"' || c == '\n' || c == '\r')
        {
            quote = true;
            break;
        }
    }

    if (quote)
        f.write('"');
    foreach (c; s)
    {
        if (c == '"')
            f.write('"');
        f.write(c);
    }
    if (quote)
        f.write('"');
}

private void comma(File f)
{
    f.write(',');
}

private string signalsText(const ref Evaluation e)
{
    return format(
        "author=%.3f;metadata=%.3f;readme=%.3f;deps=%.3f;project=%.3f;" ~
        "timing=%s%.3f;code=%s%.3f",
        e.signals.author,
        e.signals.metadata,
        e.signals.readme,
        e.signals.dependencies,
        e.signals.project,
        e.signals.timingAvailable ? "" : "n/a:",
        e.signals.timing,
        e.signals.codeAvailable ? "" : "n/a:",
        e.signals.code);
}

private string reasonsText(const ref Evaluation e)
{
    string result;
    foreach (i; 0 .. e.reasonCount)
    {
        if (i > 0)
            result ~= " | ";
        result ~= e.reasons[i];
    }
    return result;
}

private string repoText(const ref ScoredPackage sp)
{
    const f = &sp.facts;
    if (!f.hasRepository)
        return "";
    return format("%s/%s/%s", f.repoKind, f.repoOwner, f.repoProject);
}

/// Write the scored packages to `path`, replacing any existing file.
void writeScoresCsv(string path, const ScoredPackage[] scored)
{
    auto f = File(path, "w");

    foreach (i, name; header)
    {
        if (i > 0)
            comma(f);
        csvField(f, name);
    }
    f.write('\n');

    foreach (ref sp; scored)
    {
        const facts = &sp.facts;
        const eval = &sp.evaluation;

        csvField(f, facts.name);
        comma(f);
        csvField(f, facts.owner);
        comma(f);
        f.write(facts.versionCount);
        comma(f);
        f.write(facts.firstVersionUnix);
        comma(f);
        f.write(facts.lastVersionUnix);
        comma(f);
        f.write(facts.downloadsTotal);
        comma(f);
        f.write(facts.downloadsMonthly);
        comma(f);
        f.write(facts.stars);
        comma(f);
        f.write(facts.forks);
        comma(f);
        f.write(facts.issues);
        comma(f);
        csvField(f, facts.license);
        comma(f);
        csvField(f, facts.homepage);
        comma(f);
        csvField(f, repoText(sp));
        comma(f);
        f.write(sp.author.otherPackageCount);
        comma(f);
        f.write(sp.author.otherActivePackageCount);
        comma(f);
        f.write(sp.author.otherTotalDownloads);
        comma(f);
        f.write(sp.author.otherTotalStars);
        comma(f);
        f.write(sp.deps.count);
        comma(f);
        f.write(sp.deps.popularCount);
        comma(f);
        f.write(sp.deps.unknownCount);
        comma(f);
        f.write(sp.readme.linkCount);
        comma(f);
        f.write(sp.readme.externalLinks);
        comma(f);
        f.write(sp.readme.suspiciousLinks);
        comma(f);
        f.write(sp.readme.uniqueDomains);
        comma(f);
        f.write(sp.readme.codeHints);
        comma(f);
        f.write(sp.readme.wordCount);
        comma(f);
        f.write(sp.code.available ? "1" : "0");
        comma(f);
        f.write(sp.code.fileCount);
        comma(f);
        f.write(sp.code.dFileCount);
        comma(f);
        f.write(sp.code.codeLines);
        comma(f);
        f.write(sp.code.declarationCount);
        comma(f);
        f.write(sp.code.importCount);
        comma(f);
        f.write(sp.code.unittestBlocks);
        comma(f);
        f.write(sp.code.testFiles);
        comma(f);
        f.write(sp.code.firstCommitUnix);
        comma(f);
        f.write(sp.code.oldestFileAddedUnix);
        comma(f);
        f.writef("%.2f", eval.risk);
        comma(f);
        f.write(eval.spam ? "1" : "0");
        comma(f);
        csvField(f, signalsText(*eval));
        comma(f);
        csvField(f, reasonsText(*eval));
        f.write('\n');
    }

    f.close();
}
