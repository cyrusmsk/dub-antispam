# dub-antispam

Anti-spam scoring for dub registry package proposals.
It scores a package proposal (author, package, git repo, code analysis) and returns risk `0..100` with reasons.

The scoring core is allocation-free: it walks the input JSON in place and never
builds a DOM, so the same code runs natively and as WebAssembly. Host-only
tooling (repository clone/scan, dump scoring, CSV export) lives in separate
modules that need the GC and the filesystem.

## Build

```bash
# run unit tests
dub test

# native library without the wasm ABI (no exported antispam_* symbols)
dub build --config=native

# build the WASI Preview 1 module and run its ABI check
./scripts/build-wasm.sh

# stdin/stdout command: native binary, or WASI command for Wasmer Edge (WCGI)
dub build --config=local        # -> ./antispam-local (JSON in on stdin, JSON out)
./scripts/build-wasm-local.sh   # -> antispam-local.wasm
```

The wasm build uses the **standard D runtime** (not `-betterC`), targets
`wasm32-unknown-wasip1`, and is linked as a WASI Preview 1 reactor. It needs:

- LDC 1.43+ with the `addon-wasi` release package installed into the LDC
  installation (`lib-wasip1-wasm32/` and
  `etc/ldc2.conf/55-target-wasip1-wasm32.conf`);
- wasi-sdk 34 (`wasi-libc`, compiler-rt, and the `wasm32-wasip1-clang` link
  driver). Set `WASI_SDK=/path/to/wasi-sdk` if it is not in a default location.

The module imports only `wasi_snapshot_preview1` host functions. `build-wasm.sh`
runs `scripts/check-wasm.js` when Node is available; the check can also be run
on its own:

```bash
node --no-warnings scripts/check-wasm.js antispam.wasm
```

## Request

`parseScoreRequest` accepts either a raw registry package object, or a wrapper:

```json
{
  "package": { "...registry package object..." },
  "author": {
    "otherPackageCount": 2,
    "otherActivePackageCount": 1,
    "otherRecentPackageCount": 0,
    "otherZeroDownloadPackages": 1,
    "otherTotalDownloads": 5000,
    "otherBestDownloads": 3000,
    "otherTotalStars": 40
  },
  "repo": { "createdAt": "2019-01-02T03:04:05Z", "nowUnix": 1764547200 },
  "code": {
    "available": true, "fileCount": 12, "dFileCount": 8, "codeLines": 1200,
    "declarationCount": 30, "importCount": 15, "unittestBlocks": 20,
    "testFiles": 3, "buildFiles": 1, "firstCommitUnix": 1560000000
  },
  "dependencies": { "vibe-d": 500000, "mir-ion": 20000 },
  "config": { "spamThreshold": 70 }
}
```

Only `package` is required. Notes on the fields that are easy to get wrong:

- **`package`** may carry `description`, `homepage` and `license` either inside
  `versions[].info` (the registry shape, authoritative) or at the top level.
- **`author.otherPackages`** is a fallback for the aggregate counters. Each item
  may carry `downloads` and `lastVersionUnix`. A package counts as *active* when
  its last version is within 730 days — never from its download count.
- **`repo.nowUnix`** enables the "new package" rules. Without it they are
  skipped, not defaulted.
- **`code.available`** defaults to true when any code counter is non-zero. A
  scan that was never performed is treated as missing data and left out of the
  weighted average, so it does not inflate the risk.
- **`dependencies`** maps a name to that package's own download count, as an
  object or an array of `{name, downloads}`.

## Response

```json
{
  "ok": true,
  "risk": 42.5,
  "spam": false,
  "threshold": 60.0,
  "signals": {
    "author": 0.35, "metadata": 0.03, "readme": 0.15,
    "dependencies": 0.20, "project": 0.70, "timing": 0.50, "code": 0.10
  },
  "timingAvailable": false,
  "codeAvailable": true,
  "reasons": ["new author (no previous packages)"],
  "facts": { "...package facts for the review UI..." },
  "code": { "...code scan facts..." }
}
```

`risk` is a weighted average of the signals plus a small set of explicit,
reviewable rules. `spam` is `risk >= threshold`.

## Scoring model

Seven signals, each in `[0, 1]`: author, metadata, readme, dependencies,
project, timing, code. `timing` and `code` are excluded from the average when
they were not evaluated. The weight vector depends on whether the author is new
(no other packages in the registry).

On top of the average sit:

1. **Trust caps** for a large active author portfolio, high monthly downloads,
   or substantial community traction.
2. **Hard spam rules** — a short, reviewable list of concrete patterns. Each one
   that fires raises the risk to a fixed floor and is recorded in `reasons`.
3. **A final trust floor**, applied only when no hard rule fired.

A repository full of D only counts as evidence of a real package when the readme
also shows D code; padded code next to a link-only readme cannot override a hard
rule.

## WebAssembly ABI

The module uses the standard D runtime and imports only WASI Preview 1 host
functions from `wasi_snapshot_preview1`. It is linked as a reactor, so initialize
the WASI instance once before using the exports. Write JSON into the input
buffer, call `antispam_evaluate`, then read JSON from the output buffer.
`scripts/check-wasm.js` verifies the WASI import set, the exported buffers, a
round-trip request, and the structured-error path against a freshly built module.

| Export | Returns |
| --- | --- |
| `_initialize()` | WASI reactor initialization (called for you by `wasi.initialize`) |
| `antispam_abi_version()` | `2` |
| `antispam_input_ptr()` | pointer to the 8 MiB input buffer |
| `antispam_input_capacity()` | input buffer size in bytes |
| `antispam_output_ptr()` | pointer to the 128 KiB output buffer |
| `antispam_output_capacity()` | output buffer size in bytes |
| `antispam_evaluate(inputLen)` | bytes written, `-1` for an invalid length, `-2` when the output does not fit |

```js
import { WASI } from 'node:wasi';

const wasi = new WASI({ version: 'preview1', args: [], env: {} });
const { instance } = await WebAssembly.instantiate(
  bytes, wasi.getImportObject());
const { memory, antispam_evaluate, antispam_input_ptr, antispam_output_ptr } =
  instance.exports;

wasi.initialize(instance); // runs the reactor's _initialize export

const input = new TextEncoder().encode(JSON.stringify(request));
new Uint8Array(memory.buffer, antispam_input_ptr(), input.length).set(input);

const written = antispam_evaluate(input.length);
if (written < 0) throw new Error(`antispam_evaluate failed: ${written}`);

const result = new TextDecoder().decode(
  new Uint8Array(memory.buffer, antispam_output_ptr(), written));
```

## Host tooling

- `antispam.dump` — parse a full registry dump and score every package.
  Pass `reposDir` to include repository code scans; a checkout is looked up at
  `<reposDir>/<package-name>`, and a name that is not a plain directory entry
  is refused.
- `antispam.repo` — walk a checkout for code and git-history facts, or clone a
  repository. Cloning is bounded by a timeout and refuses a URL without a known
  scheme.
- `antispam.report` — export scored packages to CSV for threshold tuning,
  keeping the raw signal values and reasons.
