#!/usr/bin/env node
// End-to-end check of the antispam WASI Preview 1 ABI.
//
// Loads the reactor with Node's WASI implementation, initializes it, exercises
// the exported buffers, and validates the JSON contract. Run after
// `scripts/build-wasm.sh`:
//
//   node --no-warnings scripts/check-wasm.js antispam.wasm
'use strict';

const fs = require('fs');
const { WASI } = require('node:wasi');

const path = process.argv[2] || 'antispam.wasm';

function check(condition, message) {
  if (!condition) throw new Error(message);
}

function main(bytes) {
  const module = new WebAssembly.Module(bytes);

  // The scoring core has no host imports other than WASI Preview 1. Anything
  // else would require a custom host shim and is rejected.
  const imports = WebAssembly.Module.imports(module);
  for (const item of imports) {
    check(item.module === 'wasi_snapshot_preview1',
      `unexpected import: ${item.module}.${item.name}`);
    check(item.kind === 'function',
      `unexpected non-function import: ${item.module}.${item.name}`);
  }

  const wasi = new WASI({
    version: 'preview1',
    args: [],
    env: {},
    returnOnExit: true,
  });
  const instance = new WebAssembly.Instance(module, wasi.getImportObject());
  const ex = instance.exports;
  const memory = () => new Uint8Array(ex.memory.buffer);

  for (const name of ['antispam_abi_version', 'antispam_input_ptr',
    'antispam_input_capacity', 'antispam_output_ptr',
    'antispam_output_capacity', 'antispam_evaluate']) {
    check(typeof ex[name] === 'function', `missing export: ${name}`);
  }
  check(ex.memory instanceof WebAssembly.Memory, 'memory is not exported');
  check(typeof ex._initialize === 'function',
    'module must be a WASI reactor exporting _initialize');

  // The reactor has to run the D runtime's initialization before its exports
  // are used.
  wasi.initialize(instance);

  check(ex.antispam_abi_version() === 2, 'unexpected ABI version');
  check(ex.antispam_input_capacity() > 0, 'input buffer is empty');
  check(ex.antispam_output_capacity() > 0, 'output buffer is empty');

  function evaluate(request) {
    const encoded = new TextEncoder().encode(
      typeof request === 'string' ? request : JSON.stringify(request));
    check(encoded.length <= ex.antispam_input_capacity(),
      'test request exceeds the input buffer');

    memory().set(encoded, ex.antispam_input_ptr());
    const written = ex.antispam_evaluate(encoded.length);
    check(written >= 0, `antispam_evaluate returned ${written}`);

    const start = ex.antispam_output_ptr();
    const out = memory().slice(start, start + written);
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(out));
  }

  const request = {
    package: {
      name: 'pkg',
      owner: 'owner',
      versions: [{
        version: '1.0.0',
        info: {
          description: 'A useful library for doing useful things.',
          license: 'MIT',
          authors: ['me'],
          homepage: 'https://github.com/me/pkg',
          dependencies: { 'vibe-d': '~>0.9.0' },
        },
      }],
    },
    author: {
      otherPackageCount: 2,
      otherActivePackageCount: 1,
      otherTotalDownloads: 5000,
    },
    repo: { createdAt: '2019-01-02T03:04:05Z', nowUnix: 1764547200 },
    code: {
      available: true, fileCount: 12, dFileCount: 8, codeLines: 1200,
      declarationCount: 30, importCount: 15, unittestBlocks: 20,
      testFiles: 3, buildFiles: 1, firstCommitUnix: 1560000000,
    },
    config: { spamThreshold: 70 },
  };

  const result = evaluate(request);
  check(result.ok === true, 'valid request was rejected');
  check(typeof result.risk === 'number' && result.risk >= 0 && result.risk <= 100,
    `risk out of range: ${result.risk}`);
  check(result.spam === (result.risk >= result.threshold),
    'spam flag does not match risk >= threshold');
  check(Array.isArray(result.reasons), 'reasons is not an array');
  check(result.facts && result.facts.name === 'pkg',
    'facts.name did not round-trip');
  check(result.signals && typeof result.signals.code === 'number',
    'signals.code is missing');

  // String escapes must survive the request/response round-trip exactly once.
  const name = 'a"b\\c';
  const escaped = evaluate({
    package: {
      name,
      owner: 'x',
      versions: [{ info: { description: 'line1\nline2\ttab',
        license: 'MIT', authors: ['a'] } }],
    },
  });
  check(escaped.facts.name === name,
    `string escape round-trip failed: ${JSON.stringify(escaped.facts.name)}`);

  // Invalid input must produce a structured error, not a fake success.
  const bad = evaluate('not json at all');
  check(bad.ok === false, 'invalid input did not produce an error');
  check(typeof bad.error === 'string' && bad.error.length > 0,
    'error message is missing');

  console.log(`wasm ABI OK: ${imports.length} wasi imports, ` +
    `${ex.antispam_input_capacity()} in, ` +
    `${ex.antispam_output_capacity()} out, risk ${result.risk}`);
}

try {
  main(fs.readFileSync(path));
} catch (error) {
  console.error(`wasm check failed for ${path}: ${error.message}`);
  process.exit(1);
}
