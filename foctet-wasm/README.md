# foctet-wasm

The experimental WebAssembly SDK exposes Foctet's Draft v0 body envelopes,
authenticated sessions, ordered messages, datagrams and rekeying to JavaScript
and TypeScript. The wire format matches the Rust implementation. See the
[security policy](../SECURITY.md) before deploying.

## API

Each build includes TypeScript declarations in `foctet_wasm.d.ts`. Byte arrays
use `Uint8Array`. Timestamps, sequence numbers and record versions use `bigint`.
Release WASM objects with `free()` when you finish using them.

### Body envelopes and HTTP

Use an X25519 `KeyPair` with `sealBody` and `openBody`. The `WithContext`
variants require both sides to supply identical associated data. Body
encryption alone does not verify the sender's identity or prevent replay.

For HTTP, use `HttpContextCarrier` with `HttpRequestContext` or
`HttpResponseContext` to match the Rust `foctet-http` encoding. Agree on
authority and header binding before sealing. Open the request with the
current time and allowed clock skew, then atomically check and store the
message ID before acting on it. The host supplies the replay store.
Use HTTPS to protect the outer HTTP metadata.

### Authenticated sessions

Use an Ed25519 `IdentityKeyPair` and a peer key obtained over a trusted
channel. This Node.js example runs both endpoints in memory after
`npm run build:node` in `foctet-wasm`. On a network, send each handshake
and message frame in order over a reliable transport.

```js
const { AuthConfig, FoctetSession, IdentityKeyPair } = require("./pkg-node");
const client = new IdentityKeyPair();
const server = new IdentityKeyPair();
const clientAuth = AuthConfig.authenticated(client, server.publicKey);
const serverAuth = AuthConfig.authenticated(server, client.publicKey);
const sender = FoctetSession.newInitiator(clientAuth);
const receiver = FoctetSession.newResponder(serverAuth);

try {
  const hello = sender.initialHandshakeMessage();
  const reply = receiver.handleHandshakeMessage(hello);
  sender.handleHandshakeMessage(reply);
  if (!sender.peerAuthenticated() || !receiver.peerAuthenticated()) {
    throw new Error("Peer authentication failed");
  }
  const frame = sender.sealMessage(1, 0, new TextEncoder().encode("hello"));
  const message = receiver.openMessage(frame);
  try {
    if (message.streamId !== 1 || message.flags !== 0 ||
        new TextDecoder().decode(message.plaintext) !== "hello") {
      throw new Error("Unexpected message");
    }
  } finally {
    message.free();
  }
} finally {
  sender.free();
  receiver.free();
  clientAuth.free();
  serverAuth.free();
  client.free();
  server.free();
}
```

Use `newDatagramInitiator` and `newDatagramResponder` for datagrams.
Keep the handshake and rekey messages on a reliable stream. Send each
`sealDatagram` result as one datagram and pass it to `openDatagram`.

In either mode, call `prepareRekey()` only when `canRekey()` is true. Send
the returned bytes once and call `commitRekey()` after the transport accepts
them. Only call `cancelPreparedRekey()` if no bytes were accepted. If delivery
is uncertain, call `terminate()` and discard the session and transport.
Pass incoming rekey frames to `handleControlMessage()`. Discard a session
when `isTerminal()` is true. Peers using the bare rekey format in 0.6.0 must
upgrade together to use reliable control frames (profile `0x02`).

Both key types expose raw secret bytes. Keep persistent keys in a keystore
or secrets manager and never log them. The SDK requires extractable keys.

## Build

Requires [`wasm-pack`](https://drager.github.io/wasm-pack/).

```sh
# Node.js / Cloudflare Workers
npm run build:node      # -> pkg-node/

# Browser (ES modules, no bundler)
npm run build:web       # -> pkg-web/

# Bundler (webpack/Vite/Rollup)
npm run build:bundler   # -> pkg/
```

## Test

```sh
npm test                # builds for Node and runs the interop test
```

The interop test (`tests/node_interop.cjs`) checks JavaScript seal/open roundtrips,
context binding, and opening Rust-produced envelopes from `tests/interop_vector.json`.
Regenerate the fixture from the workspace root.

```sh
cargo run -p foctet-wasm --example gen_interop_fixture > foctet-wasm/tests/interop_vector.json
```

### Headless browser tests

`tests/browser.rs` uses `wasm-bindgen-test` in headless Chrome to test body
envelopes, context binding, authenticated handshakes, messages, replay rejection,
and datagrams. This suite is not part of CI. Run it locally:

```sh
wasm-pack test --headless --chrome foctet-wasm   # from the workspace root
```

If wasm-pack's auto-downloaded chromedriver is a major version ahead of your
installed Chrome (symptom: `Error: http status: 404`), download the matching
driver from [Chrome for Testing](https://googlechromelabs.github.io/chrome-for-testing/)
and set `CHROMEDRIVER=/path/to/chromedriver`.

### Browser harness

To test the SDK in a browser (body envelope, context
binding, Rust→JS interop, and a full `FoctetSession` handshake + message
roundtrip), run the harness page:

```sh
./examples/browser/serve.sh        # Unix/macOS (serve.ps1 on Windows)
# or: npm run browser
# then open http://127.0.0.1:8011/examples/browser/index.html
```

This builds `pkg-web/` and serves it with a dependency-free Node static server
(`examples/browser/serve.mjs`).
The page reports `passed`/`failed` on screen and as `window.__FOCTET_RESULT__`
for automated runners.

A second page, `examples/browser/websocket.html`, drives the SDK as the
handshake initiator over a real browser `WebSocket` against the native
`websock_message_server` example (raw-message shape). Start that server first using the
[transport example instructions](../foctet-transport/examples/README.md#browser-interoperability).

The `examples/browser/webtransport.html` page uses browser WebTransport with
either `webtrans_datagram_split` (Quinn) or `webtrans_quion_datagram_split`
(Quion). It pins the development certificate using `serverCertificateHashes`,
authenticates over a stream and exchanges encrypted datagrams. See the
[transport example instructions](../foctet-transport/examples/README.md#browser-interoperability).

## Signed TEXT storage

`SignedObject.toStorageText()` returns a bounded canonical ASCII record containing
both ciphertext and writer signature. `openSignedTextStorageRecord(text, secret,
namespace, recordId, expectedVersion, pinnedWriter)` verifies it before opening,
without unsigned fallback. Versions cross the JS boundary as `bigint`. See
[portable TEXT storage](../docs/worker-databases.md) for supported driver adapters
and the endpoint/application trust boundary.
