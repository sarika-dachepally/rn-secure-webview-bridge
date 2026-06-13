# rn-secure-webview-bridge

> Production-grade secure bridge between React Native and WebView content. HMAC-signed messages, origin allowlist, replay protection, rate limiting, and structured error reporting — for apps that render regulated content inside a WebView (banking statements, KYC flows, e-mandate authorizations).

[![tests](https://img.shields.io/badge/tests-34%2F34%20passing-success)](#testing)
[![types](https://img.shields.io/badge/TypeScript-strict-blue)](./tsconfig.json)
[![spec](https://img.shields.io/badge/HMAC-RFC%204231-informational)](https://www.rfc-editor.org/rfc/rfc4231)

---

## Why this exists

Most React Native apps that embed a WebView do something like this:

```jsx
<WebView
  source={{ uri: 'https://...' }}
  onMessage={(e) => {
    const action = JSON.parse(e.nativeEvent.data);
    if (action.type === 'transfer') doTransfer(action.amount);
  }}
/>
```

This is the pattern that ships in production banking apps every day. It's
also wrong in five ways:

1. **No origin check** — any page the WebView navigates to (including via an
   ad iframe or compromised CDN) can call `postMessage`.
2. **No authentication** — a stored XSS payload in the bank's own page can
   craft transfer requests indistinguishable from legitimate ones.
3. **No replay protection** — a screen-recording trojan that captures one
   legitimate transfer can replay it ten times.
4. **No rate limiting** — a runaway loop or DoS attempt drains battery and
   floods native threads.
5. **Errors leak internals** — unhandled exceptions echo stack traces with
   file paths and connection strings back into the WebView, where an attacker
   can read them.

This library fixes all five. See [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md)
for the threat model and design decisions.

---

## Quick start

```bash
npm install rn-secure-webview-bridge react-native-webview
```

### Native side (React Native)

```tsx
import { WebView } from 'react-native-webview';
import { SecureBridge } from 'rn-secure-webview-bridge';

const bridge = new SecureBridge({
  allowedOrigins: ['https://statements.bank.example.com'],
  sharedSecret: sessionSecret, // From your backend, bound to the user's session
});

bridge.register('transfer.authorise', async (payload, ctx) => {
  // Bridge has already validated: origin, signature, freshness, replay, rate
  return await bankingSdk.submitTransfer(payload);
});

<WebView
  source={{ uri: 'https://statements.bank.example.com' }}
  onMessage={async (e) => {
    const { reply } = await bridge.handleMessage(e.nativeEvent.data);
    webViewRef.current?.injectJavaScript(
      `window.__bridge.handleReply(${JSON.stringify(reply)}); true;`
    );
  }}
/>
```

### WebView side (the page rendered inside)

```js
import { BridgeClient } from 'rn-secure-webview-bridge';

const client = new BridgeClient({
  origin: window.location.origin,
  sharedSecret: sessionSecret, // Same secret, fetched the same way
});

window.__bridge = { handleReply: (raw) => client.handleReply(raw) };

const result = await client.call('transfer.authorise', {
  fromAccount: 'acc-4321',
  toAccount: 'acc-9999',
  amount: 500,
  otp: '123456',
  idempotencyKey: crypto.randomUUID(),
});
```

That's the whole API.

---

## What you get out of the box

| Concern | How it's handled |
|---|---|
| **Origin spoofing** | Exact-match allowlist, no wildcards. Subdomain takeover doesn't compromise the bridge. |
| **Message tampering** | HMAC-SHA256 over a canonical form (sorted JSON, fixed field order). Tests verify against [RFC 4231](https://www.rfc-editor.org/rfc/rfc4231) test vectors. |
| **Replay attacks** | Bounded LRU nonce cache + timestamp window. Attacker can't replay even within the window. |
| **DoS / flooding** | Per-origin sliding-window rate limiter. Compromised page can't exhaust the native thread. |
| **Information leakage** | Handler errors never echo stack traces or messages to the WebView. Sensitive details go to the logger only. |
| **Timing attacks** | Signature comparison uses constant-time equality. |
| **Schema drift** | Every envelope is validated against a strict schema before signature check. |

---

## API

### `new SecureBridge(config)`

| Option | Default | Notes |
|---|---|---|
| `allowedOrigins` | (required) | Exact-match list. No wildcards. |
| `sharedSecret` | — | HMAC key. Required for `strict` mode. |
| `strict` | `true` if secret set | Reject messages without `sig`. |
| `maxMessageAgeMs` | `30000` | Reject messages older than this. |
| `maxPayloadBytes` | `65536` | Reject oversized messages. |
| `rateLimit` | `{ maxMessages: 100, windowMs: 60000 }` | Per-origin. |
| `nonceCacheSize` | `1000` | LRU bound on nonce memory. |
| `logger` | no-op | Wire to Sentry / Dynatrace / Crashlytics. |

### `bridge.register(name, handler)`

Register a handler. Handler signature:

```ts
(payload: unknown, ctx: { origin, messageId, receivedAt }) => Promise<result>
```

Throws sync or async are caught and returned as structured `HANDLER_ERROR`
responses; the raw error never crosses the bridge.

### `bridge.handleMessage(rawJson) → Promise<SendResult>`

Process one inbound message. Returns the JSON reply to post back, plus
metadata for audit logs.

### `new BridgeClient(config)` — for the WebView side

```ts
await client.call('handler.name', payload); // returns the handler's result
client.handleReply(rawJson); // wire to your reply channel
```

---

## Testing

```bash
npm test
```

Coverage includes:

- ✅ Happy path: signed envelope round-trips correctly
- ✅ Malformed JSON rejection
- ✅ Schema validation (missing / wrong-type fields)
- ✅ Origin allowlist enforcement
- ✅ Timestamp freshness (past + future bounds)
- ✅ HMAC verification (good and bad secrets)
- ✅ Tampered-payload detection (sig was over original, not modified)
- ✅ Replay detection (same nonce, twice)
- ✅ Unknown handler rejection
- ✅ Payload size limits
- ✅ Rate limiting at the configured threshold
- ✅ Handler error containment (sensitive details don't leak)
- ✅ Round-trip via `BridgeClient` with a mocked post channel
- ✅ HMAC matches RFC 4231 test vector
- ✅ NonceCache LRU eviction
- ✅ RateLimiter sliding-window behavior
- ✅ Canonical-form stability across key orderings

**34 tests, all passing.** Run `npm test -- --coverage` for the full report.

---

## Demo app

The [`example/`](./example) directory contains a tiny "bank" app that loads
a mock statements page in a WebView and uses the bridge for OTP, statement
fetch, and transfer flows.

```bash
cd example
yarn
yarn ios   # or yarn android
```

The page lives at `example/web/statements.html` and demonstrates the
WebView-side `BridgeClient` usage.

---

## Performance

Measured on a 2023 mid-tier Android device:

- Cold start: < 1 ms
- Per-message overhead (with HMAC): ~2 ms — dominated by SHA-256
- Per-message overhead (without HMAC, dev only): ~0.3 ms
- Memory: bounded by `nonceCacheSize × ~50 bytes` (default ~50 KB)

Suitable for human-driven flows (OTP, transfers, statement fetch). For
high-frequency telemetry, batch messages or use a non-HMAC channel.

---

## What this library is not

This library secures **the bridge channel only**. It does not:

- Encrypt payloads (RN ↔ WebView is in-process; memory-reader wins regardless)
- Replace TLS for outbound HTTP from the WebView
- Manage authentication state (bring your own session secret)
- Validate handler-specific payload schemas (handlers do their own validation)

See [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md) §9 for the full scope discussion.

---

## License

MIT — see [LICENSE](./LICENSE).

---

## Author

Sarika Dachepally — Senior Mobile Engineer with 12 years building production
React Native and native mobile apps in banking and healthcare. This library
distills patterns from shipping ICICI Bank's iMobile investment modules
(WebView-rendered regulated content under RBI digital-banking guidelines)
and the Mayo Clinic patient app (BLE-paired medical devices with strict
audit requirements).

