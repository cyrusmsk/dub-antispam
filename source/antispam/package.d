/**
 * dub-antispam — anti-spam scoring for dub registry package proposals.
 *
 * Core scoring is allocation-free and can be compiled with `-betterC` to
 * WebAssembly. Host-only tools (repo clone/scan, dump/report) are separate.
 */
module antispam;

public import antispam.context;      // request parsing / evaluation entry point
public import antispam.rules;        // scoring rules and signals
public import antispam.text : Str;
