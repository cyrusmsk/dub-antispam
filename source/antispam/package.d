/**
 * dub-antispam — anti-spam scoring for dub registry package proposals.
 *
 * Core scoring is allocation-free. It is compiled with the standard D runtime
 * to a WASI Preview 1 reactor (see `scripts/build-wasm.sh`); the code also
 * remains `-betterC`-compatible. Host-only tools (repo clone/scan, dump/report)
 * are separate.
 */
module antispam;

public import antispam.context;      // request parsing / evaluation entry point
public import antispam.rules;        // scoring rules and signals
public import antispam.text : Str;
