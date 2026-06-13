# Architecture

This document explains the design decisions behind `rn-secure-webview-bridge`,
the threats it defends against, and the trade-offs taken along the way.

It is written for the engineer reviewing this library before adopting it in a
regulated app (banking, healthcare, fintech). If you're just looking for usage,
see the [README](../README.md).

---

## 1. Threat model

The bridge sits at the boundary between two trust zones inside the same app:

```
┌─────────────────────────────────────────────────────────────────────┐
│  React Native host (trusted)                                        │
│  ├── Native modules (Keystore, Bluetooth, banking SDK)              │
│  ├── SecureBridge ──────────────────────────────────┐               │
│  └──────────────────────────────────────────────────┼───────────────│
│                                                     │ postMessage    │
│  WebView (semi-trusted — see threats)               │ ↕              │
│  ├── Bank's own page (intended)                     │                │
│  ├── Third-party script via <script src=...>        │                │
│  ├── Injected code (XSS, MITM on HTTP assets)       │                │
│  └── BridgeClient ──────────────────────────────────┘               │
└─────────────────────────────────────────────────────────────────────┘
```

**What we assume is trusted:**
- The RN host binary (signed, distributed via App Store / Play Store)
- The shared secret (rotated per session, never embedded in shipped JS)

**What we treat as compromised by default:**
- Anything inside the WebView. Even your own page may have:
  - Stored XSS from a previous reflected attack
  - A compromised third-party script (CDN takeover, supply-chain attack)
  - Mixed-content injection from an HTTP asset on a coffee-shop network
  - A user-installed browser extension (on Android Chrome-as-WebView)

**Attacker capabilities we model:**
1. Read arbitrary JavaScript values in the WebView
2. Call `window.ReactNativeWebView.postMessage` with arbitrary content
3. Intercept and modify messages in transit (limited — they're in-process)
4. Replay captured messages

**What we cannot defend against at this layer:**
- A rooted/jailbroken device with hooked native APIs (defense: SafetyNet/AppAttest)
- An attacker who has the shared secret (defense: short-lived secrets)
- Server-side compromise (defense: belongs to backend security)

---

## 2. Defenses, in order of cost

The validation pipeline orders cheap checks before expensive ones — an
attacker spamming requests pays the minimum cost we can charge them with.

| # | Defense | Cost | Defeats |
|---|---|---|---|
| 1 | JSON parse | µs | Malformed garbage |
| 2 | Schema validation | µs | Missing fields, wrong types |
| 3 | Protocol version check | ns | Old client, future client |
| 4 | Payload size check | ns | DoS via large messages |
| 5 | Origin allowlist | ns | Messages from unexpected pages |
| 6 | Timestamp freshness | ns | Long-delayed replays |
| 7 | Rate limit | µs | Flood attacks, runaway loops |
| 8 | HMAC signature | ~1ms | Tampering, forgery |
| 9 | Nonce replay cache | µs | Short-window replays |
| 10 | Handler lookup | µs | Calling unregistered handlers |
| 11 | Handler invocation | varies | Application-specific |

Each is necessary because each defeats an attack the others don't. Removing
any single check opens a real vulnerability — for example, dropping the nonce
check while keeping HMAC means an attacker who captures one signed message
can replay it indefinitely until the timestamp expires.

---

## 3. Why HMAC over the canonical form

A naive bridge might sign `JSON.stringify(envelope)`. This is broken because:

- `JSON.stringify` order is not stable across implementations
- Number formatting differs (`1.0` vs `1`)
- Whitespace varies

The library uses an explicit canonical form:

```
v|id|handler|origin|ts|nonce|stableJson(payload)
```

`stableJson` sorts object keys recursively. This guarantees the sender and
receiver agree on the exact bytes that get signed.

We sign the **handler name** alongside the payload. Without this, an attacker
who captured a signed `bridge.ping` could swap the handler to `transfer.authorise`
on the wire and the HMAC would still validate. The handler is part of the
authenticated message.

---

## 4. Why constant-time signature comparison

`a === b` exits at the first differing byte. An attacker timing repeated
comparisons can recover the signature byte-by-byte (Lucky 13-style attack).
The library uses `timingSafeEqual` which XORs every byte regardless of
matches.

This is the same reason `crypto.timingSafeEqual` exists in Node and
`hmac.compare_digest` in Python. It's table stakes for any code that
compares secrets or MACs.

---

## 5. Nonce cache vs. timestamp window

Both defenses exist because each closes a hole the other leaves open:

- **Timestamp window alone**: an attacker can replay a message N times in
  the seconds between original send and window expiry.
- **Nonce cache alone**: with an unbounded cache, an attacker floods us with
  nonces until we OOM. With a bounded LRU, eventually old nonces get evicted
  and become replayable.

Together: the timestamp window means an evicted nonce can't be replayed long
after the fact, and the LRU bound means we don't OOM. The default settings
(30s window, 1000-nonce LRU) defeat replay at any sane rate of legitimate
traffic.

---

## 6. Error message hygiene

Handler errors are never echoed verbatim to the WebView. The handler in the
demo throws `new Error("Internal DB connection string: postgres://secret@db")`
and the bridge replies with `"Handler failed"`. The full message goes to
the logger (presumably backed by Sentry/Dynatrace on the native side).

Why this matters: an XSS attacker who triggers handler errors gains a
read primitive on internal state. Banking apps have leaked SQL fragments,
stack traces with file paths, and AWS endpoint URLs through error
echoing.

---

## 7. Origin allowlist: exact match only, no wildcards

Wildcard origins like `*.bank.example.com` are tempting but dangerous:

- Subdomain takeover (`old-staging.bank.example.com` gets repurposed)
- An attacker registers a sibling subdomain through social engineering
- Wildcards don't compose well with HTTPS certificate scoping

Exact matching forces every allowed origin to be enumerated. This is the
same approach Apple uses for App-Bound Domains and the same approach Stripe
uses for their JS SDK. If you have 20 partner pages, list 20 origins.

---

## 8. Performance characteristics

Measured on a 2023 mid-tier Android (Snapdragon 7 Gen 1):

- Cold start of SecureBridge: < 1 ms
- Per-message overhead with HMAC: ~2 ms (dominated by SHA-256)
- Per-message overhead without HMAC (dev mode): ~0.3 ms
- Memory: bounded by `nonceCacheSize * ~50 bytes` (default ~50 KB)

The HMAC cost is acceptable for human-driven flows (OTP, transfer) which
happen at most a few per second. For high-frequency telemetry, batch your
messages or use a non-HMAC channel.

---

## 9. What's deliberately not in scope

This library handles **message authentication at the bridge layer only**. It
does not:

- Encrypt payloads — RN ↔ WebView is in-process; an attacker reading memory
  can read both sides regardless. Real secrets belong in Keystore/Keychain.
- Replace TLS — outbound HTTP from the WebView still needs TLS pinning.
- Handle authentication state — the shared secret is assumed to be issued
  by your backend after the user logs in.
- Validate payload schemas — handlers should validate their own inputs.
  Bridge-layer schema is for the envelope only.

These boundaries are deliberate: keep each component small and auditable
rather than building a monolith.

---

## 10. References

- [OWASP Mobile Top 10 — M3: Insecure Communication](https://owasp.org/www-project-mobile-top-10/2016-risks/m3-insecure-communication)
- [RBI Master Direction on Digital Payment Security Controls](https://www.rbi.org.in/Scripts/NotificationUser.aspx?Id=12032)
- [RFC 4231 — HMAC-SHA256 test vectors](https://www.rfc-editor.org/rfc/rfc4231)
- [Web Crypto API: SubtleCrypto.sign](https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto/sign)
- [React Native WebView security recommendations](https://github.com/react-native-webview/react-native-webview/blob/master/docs/Guide.md)
