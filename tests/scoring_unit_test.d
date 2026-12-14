module tests.scoring_unit_test;

import antispam.context : ScoreRequest, evaluateRequest, parseScoreRequest;
import antispam.rules.readme : ReadmeStats;

unittest
{
    // A real code scan lowers the risk. An absent scan is missing data and is
    // left out of the weighted average, so the swing stays modest instead of
    // the ~28 points it used to be.
    enum reqJson = `{
      "package": {"name":"x","repository":"https://github.com/o/x",
        "description":"small lib","license":"MIT",
        "versions":[{"version":"1.0.0","date":"2025-01-01T00:00:00Z","readme":"hello world"}]
      },
      "author": {"otherPackages":[{"name":"a","downloads":1000}]}
    }`;
    ScoreRequest req;
    assert(parseScoreRequest(reqJson, req));
    ReadmeStats stats;
    auto noCode = evaluateRequest(req, stats);
    assert(!noCode.signals.codeAvailable);
    assert(noCode.signals.code >= 0.75f);

    req.repo.code.available = true;
    req.repo.code.dFileCount = 10;
    req.repo.code.codeLines = 1200;
    req.repo.code.declarationCount = 30;
    req.repo.code.importCount = 10;
    req.repo.code.unittestBlocks = 5;
    auto withCode = evaluateRequest(req, stats);
    assert(withCode.signals.codeAvailable);
    assert(withCode.risk < noCode.risk);
}

unittest
{
    // Clean new author with real code should not be flagged.
    enum cleanNew = `{
      "package":{"name":"ok","repository":"https://github.com/o/ok","license":"MIT",
        "description":"A useful D library","versions":[{"version":"1.0.0","date":"2025-01-01T00:00:00Z",
        "readme":"Usage example with import and tests."}]},
      "author":{"otherPackages":[]},
      "code":{"available":true,"dFileCount":5,"codeLines":400,"declarationCount":10,"importCount":3,"unittestBlocks":2}
    }`;
    ScoreRequest req;
    assert(parseScoreRequest(cleanNew, req));
    ReadmeStats stats;
    auto r = evaluateRequest(req, stats);
    assert(!r.spam);
}

unittest
{
    // Spammy proposal from new author with no real code should be flagged.
    enum spam = `{
      "package":{"name":"buy-essays","repository":"https://github.com/x/buy-essays",
        "homepage":"https://spam.example.com/buy","description":"buy cheap essays now",
        "versions":[{"version":"1.0.0","date":"2026-11-01T00:00:00Z",
        "readme":"https://spam.example.com/buy https://t.me/spam buy now cheap price"}]},
      "author":{"otherPackages":[]},
      "code":{"available":true,"dFileCount":1,"codeLines":7,"declarationCount":0,"importCount":0,"unittestBlocks":0,"firstCommitUnix":1793577600,"oldestFileAddedUnix":1793577600}
    }`;
    ScoreRequest req;
    assert(parseScoreRequest(spam, req));
    ReadmeStats stats;
    auto r = evaluateRequest(req, stats);
    assert(r.spam);
    assert(r.risk >= 60);
}

unittest
{
    // repoUrl convenience field is accepted.
    enum reqJson = `{"package":{"name":"p"},"repoUrl":"https://github.com/owner/proj"}`;
    ScoreRequest req;
    assert(parseScoreRequest(reqJson, req));
    assert(req.packageFacts.repoOwner == "owner");
    assert(req.packageFacts.repoProject == "proj");
}
