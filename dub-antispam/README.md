# dub-antispam on Wasmer Edge

Deployable package for the dub-antispam scoring core, using Wasmer Edge's
**WCGI** runner: Edge starts a fresh wasm instance per HTTP request, feeds
the request body on `stdin` (with CGI env vars such as `GATEWAY_INTERFACE`),
and reads the CGI response from `stdout`. The module is the stdin/stdout
command built by `scripts/build-wasm-local.sh` (`source/antispam/main.d`) —
no server code of our own.

## Files

- `antispam-local.wasm` — built WASI command module (request JSON in on
  stdin, response JSON out on stdout).
- `wasmer.toml` — package manifest: module + command with the WCGI runner.
- `app.yaml` — Edge app config (app name, owner, package).

## Before deploying

1. Create a Wasmer account (free Hobby plan is sufficient: 1M requests/mo,
   6 active CPU-hours/mo, 150 GB bandwidth/mo) and install the CLI:
   <https://docs.wasmer.io/install>, then `wasmer login`.
2. Replace `your-wasmer-username` in `app.yaml` and `wasmer.toml` with your
   username. The package name must match in both files
   (`<username>/dub-antispam`).
3. Refresh the wasm if the scoring core changed (from the repo root):

   ```bash
   ./scripts/build-wasm-local.sh dub-antispam/antispam-local.wasm
   ```

## Deploy

```bash
cd dub-antispam
wasmer deploy
```

`wasmer deploy` publishes a new package version (bump `version` in
`wasmer.toml` first) and deploys the app to Wasmer Edge, printing its
`https://…wasmer.app` URL.

## Test

```bash
curl -X POST https://<app-url> \
  -H 'Content-Type: application/json' \
  -d '{"package":{"name":"x","owner":"o"}}'
```

Expected: JSON with `"ok":true`, `"risk":…`, `"signals":{…}`, `"facts":{…}`
(byte-identical to the reactor ABI response). Malformed JSON returns the
structured error `{"ok":false,"error":…}` with HTTP 400.

Local smoke test without Edge: `dub build --config=local` produces the same
command natively — pipe a request into `./antispam-local`.
