/**
 * WebAssembly ABI for dub-antispam.
 *
 * Build with:
 *   scripts/build-wasm.sh
 *
 * The module targets WASI Preview 1 (`wasm32-unknown-wasip1`) with the standard
 * D runtime and is linked as a reactor. It imports the WASI host functions from
 * `wasi_snapshot_preview1`; the scoring core itself does not allocate. Callers
 * initialize the WASI instance, write JSON into the exported input buffer, call
 * `antispam_evaluate`, then read JSON from the exported output buffer. Parsing,
 * scoring, and JSON writing live in `antispam.json_out`, shared with the
 * stdin/stdout command (`antispam.main`).
 */
module antispam.wasm;

import antispam.json_out : evaluateJson;

private enum inputCapacity = 8 * 1024 * 1024;
private enum outputCapacity = 128 * 1024;
private enum abiVersion = 2;

// `= void` keeps these large static buffers out of the wasm data section.
// WebAssembly linear memory starts zeroed, so no initialization is needed.
private __gshared char[inputCapacity] inputBuffer = void;
private __gshared char[outputCapacity] outputBuffer = void;

// ---------------------------------------------------------------------------
// C ABI exported to JavaScript / workers
// ---------------------------------------------------------------------------

extern(C) export uint antispam_abi_version() nothrow @nogc
{
    return abiVersion;
}

extern(C) export char* antispam_input_ptr() nothrow @nogc
{
    return inputBuffer.ptr;
}

extern(C) export uint antispam_input_capacity() nothrow @nogc
{
    return cast(uint) inputBuffer.length;
}

extern(C) export char* antispam_output_ptr() nothrow @nogc
{
    return outputBuffer.ptr;
}

extern(C) export uint antispam_output_capacity() nothrow @nogc
{
    return cast(uint) outputBuffer.length;
}

/**
 * Score the JSON in the input buffer.
 *
 * Returns the number of bytes written to the output buffer, -1 for an invalid
 * length, or -2 when the output buffer is too small.
 */
extern(C) export int antispam_evaluate(uint inputLen) nothrow @nogc
{
    if (inputLen > inputBuffer.length)
        return -1;
    return evaluateJson(inputBuffer[0 .. inputLen], outputBuffer[]);
}
