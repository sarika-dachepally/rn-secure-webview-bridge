/**
 * Type definitions for the secure WebView bridge protocol.
 *
 * Why a typed protocol matters in banking:
 *   - Every message crossing the WebView <-> RN boundary is a potential injection
 *     point. Strong typing at the contract layer lets us reject malformed messages
 *     before they reach business logic.
 *   - Versioning the protocol means we can roll out new fields without breaking
 *     in-flight app sessions on older versions.
 *   - A nonce + timestamp on every message lets us prevent replay attacks.
 */

/** Current protocol version. Bump on breaking changes; keep backward-compat handlers for at least N-1. */
export const PROTOCOL_VERSION = '1.0.0' as const;

/** Reasons a bridge message can be rejected. Returned in error responses for auditability. */
export enum RejectionReason {
  INVALID_ORIGIN = 'INVALID_ORIGIN',
  INVALID_SIGNATURE = 'INVALID_SIGNATURE',
  REPLAY_DETECTED = 'REPLAY_DETECTED',
  MESSAGE_EXPIRED = 'MESSAGE_EXPIRED',
  SCHEMA_INVALID = 'SCHEMA_INVALID',
  UNKNOWN_HANDLER = 'UNKNOWN_HANDLER',
  RATE_LIMITED = 'RATE_LIMITED',
  PAYLOAD_TOO_LARGE = 'PAYLOAD_TOO_LARGE',
  HANDLER_ERROR = 'HANDLER_ERROR',
}

/**
 * Envelope wrapping every message in either direction. The envelope is what we
 * validate; the `payload` is opaque to the bridge itself and handed to handlers.
 */
export interface BridgeEnvelope<TPayload = unknown> {
  /** Protocol version. Receiver must reject if major version mismatches. */
  v: typeof PROTOCOL_VERSION;
  /** Unique message ID. Used to correlate responses with requests. */
  id: string;
  /** Handler name on the receiving side (e.g. "auth.requestOtp"). */
  handler: string;
  /** Origin URL of the sender. Validated against the allowlist. */
  origin: string;
  /** Unix epoch ms when the message was created. Used for expiry. */
  ts: number;
  /** Nonce for replay protection. Receiver must track recently-seen nonces. */
  nonce: string;
  /** HMAC signature over the canonical message. Optional; required in `strict` mode. */
  sig?: string;
  /** Arbitrary handler-defined payload. */
  payload: TPayload;
}

/** Successful response from a handler. */
export interface BridgeResponse<TResult = unknown> {
  v: typeof PROTOCOL_VERSION;
  /** ID of the request this is responding to. */
  inReplyTo: string;
  ts: number;
  ok: true;
  result: TResult;
}

/** Error response — handler rejected, validator rejected, or handler threw. */
export interface BridgeError {
  v: typeof PROTOCOL_VERSION;
  inReplyTo: string;
  ts: number;
  ok: false;
  reason: RejectionReason;
  /** Human-readable message. NEVER include sensitive data here — this can be logged. */
  message: string;
}

export type BridgeReply<T = unknown> = BridgeResponse<T> | BridgeError;

/** Configuration for the native side (the RN host). */
export interface BridgeConfig {
  /**
   * Allowed origins. Use exact match — wildcards are deliberately not supported
   * because `*.example.com` is a common source of subdomain takeover bugs.
   */
  allowedOrigins: readonly string[];

  /**
   * Shared secret for HMAC signing. If set, all incoming messages must carry a
   * valid `sig`. If undefined, signature checks are skipped (use only for dev).
   *
   * In production, derive this from a server-issued session token. Never hardcode.
   */
  sharedSecret?: string;

  /** Max age of an incoming message in ms. Defaults to 30s. */
  maxMessageAgeMs?: number;

  /** Max payload size in bytes. Defaults to 64 KB. */
  maxPayloadBytes?: number;

  /**
   * Rate limit: max messages per origin per window. Defaults to 100 per 60s.
   * Prevents a compromised WebView from DoSing the native side.
   */
  rateLimit?: { maxMessages: number; windowMs: number };

  /**
   * Size of the recently-seen nonce cache. Higher = more replay protection
   * but more memory. Defaults to 1000.
   */
  nonceCacheSize?: number;

  /** Strict mode: require `sig` on every message. Defaults to true if sharedSecret is set. */
  strict?: boolean;

  /** Optional logger. Bridge never logs payloads — only envelope metadata. */
  logger?: BridgeLogger;
}

export interface BridgeLogger {
  info(event: string, meta?: Record<string, unknown>): void;
  warn(event: string, meta?: Record<string, unknown>): void;
  error(event: string, meta?: Record<string, unknown>): void;
}

/** Handler function — receives validated payload, returns a result. */
export type BridgeHandler<TPayload = unknown, TResult = unknown> = (
  payload: TPayload,
  context: BridgeContext,
) => Promise<TResult> | TResult;

/** Context passed to handlers — useful metadata without exposing the full envelope. */
export interface BridgeContext {
  origin: string;
  messageId: string;
  receivedAt: number;
}
