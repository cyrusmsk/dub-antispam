# dub-antispam

Heuristic anti-spam scoring for [dub](https://code.dlang.org/) registry
packages. The scoring core is allocation-free and compiles both as a normal D
library and as a standalone WebAssembly module that can run inside a Web Worker.

The score is deliberately explainable: every package gets a risk in `0..100`,
per-signal values, and a short list of human-readable reasons. The initial
threshold is a review starting point, not a final moderation decision.

## Layout

```
source/antispam/
  package.d        public API
  context.d        request parsing + evaluation entry point (I/O/transport)
  json_span.d      JSON parser (technical)
  text.d           string helpers (technical)
  time_util.d      date helpers (technical)
  wasm.d           WASM ABI (technical)
  repo.d           host-only git clone/scan (technical)
  dump.d           test tool: score a registry dump
  report.d         test tool: CSV export
  rules/
    package.d      scoring rules public exports
    scoring.d      final score, thresholds, rule boosts
    author.d       author-history signal
    readme.d       readme/link/spam signal
    code.d         code/git signal
    dependencies.d dependency signal
    package_info.d package facts parsing
examples/            CLI examples + wasm demo
scripts/             build/clone helpers
tests/               unittests + real-registry fixtures
```

Rules are separated in `source/antispam/rules/` to make scoring changes easy to
review; I/O and transport stay in the root `antispam` folder. The dump is for
testing/tuning only (not used by the real service flow).

## Build and test

```bash
# unit + integration tests
dub test

# score one request and print the explanation
dub run -c score-one -- tests/fixtures/legit_request.json
dub run -c score-one -- tests/fixtures/spam_request.json

# score a request together with a checkout (or clone it first)
dub run -c score-repo -- tests/fixtures/legit_request.json /path/to/repo
dub run -c score-repo -- /path/to/package.json --clone

# score latest 30 real packages from the registry fixture (metadata-only)
dub run -c score-latest30

# clone latest 30 real repos, then score with code + git dates
./scripts/clone-latest30.sh tests/.repos/latest30
dub run -c score-latest30 -- tests/.repos/latest30 latest30-scores.csv

# build the wasm module
./scripts/build-wasm.sh

# Node smoke test for the wasm ABI
node examples/wasm/test.mjs
```

The `score-one` and `score-repo` commands exit with `2` when the package is
classified as spam and `0` otherwise, so they can be used in a shell check.

## Scoring model

The scorer has two profiles (same signals, different weights):

- **new author** (no previous packages/downloads): being new is not a penalty by itself; code/readme/timing carry more weight.
- **known author**: author history carries weight.

| Signal | New author | Known author | What it looks at |
| --- | ---: | ---: | --- |
| author | 0.05 | 0.20 | previous packages/downloads/stars/activity |
| metadata | 0.12 | 0.12 | license, authors, description, homepage/repo consistency, spam terms |
| readme | 0.20 | 0.18 | links, shorteners/contact links, spam keywords, D code hints, word count |
| dependencies | 0.08 | 0.08 | known/popular registry dependencies vs unknown deps |
| project | 0.08 | 0.10 | versions, stars/forks, downloads, readme/code proxy |
| timing | 0.12 | 0.07 | repo creation / first commit / oldest-file date vs first package publish |
| code | 0.35 | 0.25 | D files/lines/declarations/imports/unittests, git history |

`timing` is excluded when unavailable (weights renormalized). **Code is always
included**: if repository code was not analyzed, code risk is set high (0.80) so
the score increases significantly until code is checked.

Rule boosts are explicit and reviewable (examples): link-heavy readme from new
author, suspicious/shortener links with no D code, spam terms, external
marketing homepage instead of repo, fresh unknown-author tiny-code package,
missing D source files / almost no code.

The default threshold is **60** (`risk >= 60` => spam/review). Override per
request:

```json
{ "package": { ... }, "config": { "spamThreshold": 60 } }
```

## Real service input

The intended flow is: dub-registry receives a package proposal, collects
`author name/registration`, `other packages of the author`, and the new package
`git repo link`, then sends this to the anti-spam service. The service clones
the repo, analyzes code+git dates, and scores.

Minimal proposal-style request (supported):

```json
{
  "package": {
    "name": "my-lib",
    "version": "1.0.0",
    "description": "...",
    "repository": "https://github.com/owner/my-lib"
  },
  "author": {
    "name": "owner",
    "registeredAt": "2024-01-01T00:00:00Z",
    "otherPackages": [{"name":"x","downloads":1200}]
  },
  "gitRepo": "https://github.com/owner/my-lib"
}
```

The scorer also accepts the richer wrapper/raw-package formats used by tests.

## Performance (estimate)

- Pure scoring (WASM/native, no clone): ~0.05 ms per request.
- Local analyze + score on an already-cloned small repo (git dates + code scan): ~0.2–0.8 s (includes process/git overhead; depends on repo size).
- Full single-request proposal check (clone + analyze + score): dominated by `git clone` network/time (seconds for small repos; more for large histories). The scoring engine itself is not the bottleneck.

## Dump (test/tuning only)

`score-dump`/`dump.json` are for offline testing and threshold tuning, not the
real service path. Example:

```bash
dub run -c score-dump -- /path/to/dump.json /path/to/scores.csv 60
```

## Request format

`score-one` and the wasm module accept either:

1. A raw package object, exactly as returned by the registry API. Author, repo
   age, and dependency download context are then unknown.
2. A wrapper object with precomputed context:

```json
{
  "package": { "...registry package object..." },
  "author": {
    "otherPackageCount": 3,
    "otherActivePackageCount": 2,
    "otherRecentPackageCount": 1,
    "otherZeroDownloadPackages": 0,
    "otherTotalDownloads": 62000,
    "otherBestDownloads": 30000,
    "otherTotalStars": 140,
    "firstPackageYear": 2016
  },
  "repo": {
    "createdAt": "2019-06-01T00:00:00Z",
    "nowUnix": 1764547200
  },
  "code": {
    "available": true,
    "fileCount": 34,
    "dFileCount": 18,
    "codeLines": 2400,
    "declarationCount": 48,
    "importCount": 21,
    "unittestBlocks": 12,
    "testFiles": 4,
    "firstCommitUnix": 1559347200,
    "lastCommitUnix": 1764547200,
    "oldestFileAddedUnix": 1559347200
  },
  "dependencies": {
    "vibe-d": 500000,
    "mir-ion": 20000
  },
  "config": { "spamThreshold": 60 }
}
```

`repo.createdAtUnix` can be used instead of `createdAt`. Supplying `repo.nowUnix`
enables the "new package" rules; without it, recency rules are skipped. The
optional `code` object carries facts produced by `repo.d`; the core scorer
stays allocation-free and the wasm module never touches the filesystem.
`sourceLines` is accepted as an alias for `codeLines`.

### Repository and git analysis

`source/antispam/repo.d` is host-only. For a checkout it records ordinary file
counts and sizes, D file counts, code/comment/blank lines, declarations,
imports, and `unittest` blocks. When `.git` is present it also reads:

- the root commit timestamp (`git rev-list --max-parents=0 --timestamp HEAD`);
- the last commit timestamp (`git log -1 --format=%ct`);
- the oldest file-addition timestamp (`git log --reverse --diff-filter=A`).

The root commit is a repository-creation proxy and the oldest file-addition date
is the fallback when using `--clone`. The timing signal prefers an explicit
`repo.createdAt`, then the root commit, then the oldest file-addition date, so a
full-history checkout also enables timing in a dump run. Shallow clones still
work for code statistics but not for dates.

For real-data tests, `tests/fixtures/latest30.json` contains the latest 30
packages extracted from the dub registry dump. `tests/latest30_tests.d` scores
them as a normal `dub test` case; with `DUB_ANTISPAM_LATEST30_REPOS` set (or via
`scripts/clone-latest30.sh`) it also verifies code/git analysis on cloned
checkouts. The fixture keeps the fields needed by the scorer (readmes truncated)
so the test stays deterministic and does not depend on the 174 MB dump.

## WebAssembly ABI

`scripts/build-wasm.sh` produces `examples/wasm/antispam.wasm` (about 60 KB).
The module has **no imports and no heap allocation**, and exports:

| Export | Signature | Meaning |
| --- | --- | --- |
| `memory` | -- | WebAssembly linear memory |
| `antispam_abi_version` | `() -> u32` | currently `2` |
| `antispam_input_ptr` | `() -> u32` | offset of the static input buffer |
| `antispam_input_capacity` | `() -> u32` | input buffer size (8 MiB) |
| `antispam_output_ptr` | `() -> u32` | offset of the static output buffer |
| `antispam_output_capacity` | `() -> u32` | output buffer size (128 KiB) |
| `antispam_evaluate` | `(u32) -> i32` | score `inputLen` bytes; returns bytes written |

`antispam_evaluate` returns:

- `>= 0`: number of JSON bytes written to the output buffer;
- `-1`: requested length is larger than the input buffer;
- `-2`: result did not fit in the output buffer.

The returned JSON has this shape:

```json
{
  "ok": true,
  "risk": 82.2,
  "spam": true,
  "threshold": 70.0,
  "signals": {
    "author": 0.75,
    "metadata": 0.83,
    "readme": 1.0,
    "dependencies": 0.55,
    "project": 0.9,
    "timing": 0.65,
    "code": 0.8
  },
  "timingAvailable": true,
  "codeAvailable": true,
  "reasons": ["..."],
  "facts": {
    "name": "...",
    "owner": "...",
    "versions": 1,
    "firstVersionUnix": 0,
    "lastVersionUnix": 0,
    "downloadsTotal": 0,
    "downloadsMonthly": 0,
    "stars": 0,
    "forks": 0,
    "license": "",
    "homepage": "",
    "repo": "github/owner/project",
    "depCount": 0,
    "readmeLinks": 0,
    "readmeExternal": 0,
    "readmeSuspicious": 0,
    "readmeDomains": 0,
    "readmeCodeHints": 0,
    "readmeWords": 0,
    "code": {
      "available": false,
      "files": 0,
      "dFiles": 0,
      "lines": 0,
      "declarations": 0,
      "imports": 0,
      "unittests": 0,
      "testFiles": 0,
      "firstCommitUnix": 0,
      "oldestFileUnix": 0
    }
  }
}
```

On invalid input the module returns `{"ok":false,"error":"..."}`.

### Worker usage

`examples/wasm/worker.js` loads the module, copies a JSON request into the
input buffer, calls `antispam_evaluate`, and posts the decoded result back.
`examples/wasm/index.html` is a self-contained demo (serve the directory over
HTTP so module workers and `fetch` work), and `examples/wasm/test.mjs` is a
Node smoke test using the same `evaluate()` function.

## Limitations / next steps

- The `project` signal still uses versions, stars/forks, downloads, and
  readme/code hints; the separate `code` signal now carries real checkout facts
  when a repository is available.
- The dump does not contain repository creation time or code, so dump runs need
  a directory of checkouts (or wrapper context) to enable the timing and code
  signals.
- Readme text still contains JSON escapes from the dump (`\n`, `\"`); the
  analyzer treats escapes as boundaries but does not fully decode them.
- Shortener/contact/social domain lists and spam terms are intentionally small
  and explicit for review. They are easy to extend in `readme.d` and `text.d`.
- The threshold and weights are a starting point. The CSV signal breakdown is
  designed so a reviewer (or a later Naive Bayes model) can tune them.
