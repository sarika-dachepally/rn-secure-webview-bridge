# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] — 2026-06

Initial public release.

### Added
- `SecureBridge` host class with 11-step validation pipeline
- `BridgeClient` companion for WebView-side message signing and dispatch
- HMAC-SHA256 signing over a canonical envelope form (sorted JSON, fixed field order)
- Bounded LRU `NonceCache` for replay protection
- Per-origin sliding-window `RateLimiter`
- Constant-time signature comparison
- Strict envelope schema validation
- Structured error responses (12 distinct rejection reasons)
- TypeScript-first with strict-mode types throughout
- 34 tests including RFC 4231 HMAC test vectors
- Demo app: a mock bank rendering a hosted statements page in a WebView
- Architecture documentation covering threat model, defenses, and trade-offs
