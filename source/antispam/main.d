/**
 * stdin/stdout command front-end for the scoring core.
 *
 * Reads one JSON score request from stdin, writes the JSON response to
 * stdout — byte-identical to the wasm reactor's output (`antispam.json_out`
 * is shared). Build native with `dub build --config=local`, or as a WASI
 * command with `scripts/build-wasm-local.sh`.
 *
 * Two modes:
 *  - Plain: JSON in, JSON out. For local use, e.g.
 *    `echo '{"package":{"name":"x"}}' | ./antispam-local`.
 *  - CGI (Wasmer Edge WCGI): when the gateway sets `GATEWAY_INTERFACE`, the
 *    response gets CGI headers (`Status:`, `Content-Type:`) before the body,
 *    with 200 for a scored request and 400 for a structured error. Each
 *    request runs a fresh instance, so no concurrency state is shared.
 *
 * Exit code is 0 when a JSON response was produced (including structured
 * errors), 1 only when the response did not fit the maximum output size.
 *
 * I/O is plain C stdio (`core.stdc`) on purpose: the command links the same
 * druntime-only library set as the reactor build — no Phobos in the wasm
 * command.
 */
module antispam.main;

import core.stdc.stdio : stdin, stdout, fread, fwrite, fflush;
import core.stdc.stdlib : getenv;

import antispam.json_out : evaluateJson;
import antispam.text : startsWith;

private void writeOut(const(char)[] s)
{
    fwrite(s.ptr, 1, s.length, stdout);
}

int main()
{
    char[] input;
    char[8192] chunk;
    size_t n;
    while ((n = fread(chunk.ptr, 1, chunk.length, stdin)) > 0)
        input ~= chunk[0 .. n];

    // Reactor output buffer is 128 KiB; grow on overflow (scoring is pure,
    // so re-evaluating into a larger buffer is safe).
    enum maxOutput = 16 * 1024 * 1024;
    char[] output = new char[128 * 1024];
    int written = evaluateJson(input, output);
    while (written == -2 && output.length < maxOutput)
    {
        size_t next = output.length * 2;
        output = new char[next > maxOutput ? maxOutput : next];
        written = evaluateJson(input, output);
    }

    enum tooLarge = `{"ok":false,"error":"response too large"}`;
    char* gateway = getenv("GATEWAY_INTERFACE");
    bool wcgi = gateway !is null && *gateway != '\0';

    if (written < 0)
    {
        if (wcgi)
        {
            writeOut("Status: 500 Internal Server Error\r\n");
            writeOut("Content-Type: application/json\r\n\r\n");
        }
        writeOut(tooLarge);
        fflush(stdout);
        return 1;
    }

    bool ok = startsWith(output[0 .. cast(size_t) written], "{\"ok\":true");
    if (wcgi)
    {
        writeOut("Status: ");
        writeOut(ok ? "200 OK" : "400 Bad Request");
        writeOut("\r\nContent-Type: application/json\r\n\r\n");
    }
    fwrite(output.ptr, 1, cast(size_t) written, stdout);
    fflush(stdout);
    return 0;
}
