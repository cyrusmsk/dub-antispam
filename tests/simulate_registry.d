/**
 * Simulates dub-registry -> dub-antispam requests using data from a saved dump.
 *
 * This is the test-side stand-in for real service integration:
 * dub-registry collects author/repo/package data, then sends a proposal JSON.
 */
module tests.simulate_registry;

import std.file : readText;
import std.json : JSONType, JSONValue, parseJSON, toJSON;
import std.path : buildPath, dirName;

import antispam.context : ScoreRequest, evaluateRequest, parseScoreRequest;
import antispam.rules.readme : ReadmeStats;

private string samplePath()
{
    return buildPath(dirName(__FILE__), "dump_sample.json");
}

// Build "other packages" list like dub-registry would from DB.
private JSONValue otherPackages(const ref JSONValue dump, string owner, string currentName)
{
    JSONValue[] items;
    foreach (p; dump.array)
    {
        if (p["name"].str == currentName) continue;
        if (p["owner"].str != owner) continue;
        JSONValue it = JSONValue.emptyObject;
        it["name"] = p["name"].str;
        long dl = 0;
        if (auto stats = "stats" in p)
            if (auto downloads = "downloads" in *stats)
                if (auto total = "total" in *downloads)
                    dl = (*total).integer;
        it["downloads"] = dl;
        items ~= it;
    }
    return JSONValue(items);
}

// Simulate one dub-registry proposal request.
private JSONValue makeProposal(const ref JSONValue pkg, const ref JSONValue dump)
{
    JSONValue author = JSONValue.emptyObject;
    author["name"] = pkg["owner"].str;
    author["registeredAt"] = "2020-01-01T00:00:00Z"; // unknown in dump; example value
    author["otherPackages"] = otherPackages(dump, pkg["owner"].str, pkg["name"].str);

    JSONValue proposal = JSONValue.emptyObject;
    proposal["package"] = pkg; // registry package payload
    proposal["author"] = author;
    if (auto repo = "repository" in pkg)
    {
        if (repo.type == JSONType.object)
        {
            auto kind = (*repo)["kind"].str;
            auto owner = (*repo)["owner"].str;
            auto project = (*repo)["project"].str;
            string base;
            if (kind == "github") base = "https://github.com/";
            else if (kind == "gitlab") base = "https://gitlab.com/";
            else if (kind == "bitbucket") base = "https://bitbucket.org/";
            else if (kind == "codeberg") base = "https://codeberg.org/";
            if (base.length)
                proposal["repoUrl"] = base ~ owner ~ "/" ~ project;
        }
    }
    return proposal;
}

unittest
{
    auto dump = parseJSON(readText(samplePath()));
    assert(dump.type == JSONType.array);
    assert(dump.array.length > 0);

    size_t scored;
    foreach (pkg; dump.array)
    {
        auto proposal = makeProposal(pkg, dump);
        ScoreRequest req;
        assert(parseScoreRequest(toJSON(proposal), req), "parse failed: " ~ pkg["name"].str);
        ReadmeStats stats;
        auto r = evaluateRequest(req, stats);
        assert(r.risk >= 0 && r.risk <= 100);
        assert(r.reasonCount > 0);
        ++scored;
    }
    assert(scored == dump.array.length);
}

unittest
{
    // The 4 known real-world spam cases must be flagged.
    auto dump = parseJSON(readText(samplePath()));
    string[string] expectedSpam;
    expectedSpam["aisaascompass-clinical-ai-bench"] = "1";
    expectedSpam["browser-alpha-matting"] = "1";
    expectedSpam["crypto-checkout-amount"] = "1";
    expectedSpam["uk-mobile-format"] = "1";

    size_t found;
    foreach (pkg; dump.array)
    {
        auto name = pkg["name"].str;
        if (!(name in expectedSpam)) continue;
        auto proposal = makeProposal(pkg, dump);
        ScoreRequest req;
        assert(parseScoreRequest(toJSON(proposal), req));
        ReadmeStats stats;
        auto r = evaluateRequest(req, stats);
        assert(r.spam, name ~ " should be spam");
        ++found;
    }
    assert(found == 4);
}
