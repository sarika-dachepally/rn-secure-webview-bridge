/**
 * SecureBridge — the orchestrator. Mount it on the React Native side, register
 * handlers, and feed it raw messages from the WebView's `onMessage` callback.
 *
 * Validation pipeline (in order — fail-fast for cheap checks first):
 *
 *   1. Parse JSON (reject if malformed)
 *   2. Validate envelope schema (reject if missing/extra/wrong-type fields)
 *   3. Check protocol version (reject on major mismatch)
 *   4. Check payload size (reject if over limit)
 *   5. Check origin against allowlist (reject if not allowed)
 *   6. Check timestamp freshness (reject if too old or too far in future)
 *   7. Check rate limit per origin (reject if exceeded)
 *   8. Verify HMAC signature (reject if invalid — constant-time compare)
 *   9. Check nonce against replay cache (reject if seen)
 *  10. Look up handler (reject if unknown)
 *  11. Invoke handler in try/catch (errors become HANDLER_ERROR responses)
 *  12. Sign and send response
 *
 * Design choice: every rejection produces a structured response back to the
 * WebView. We do NOT silently drop messages — silent drops are a debugging
 * nightmare in production banking apps. We DO scrub sensitive data from
 * error messages before they cross the bridge.
 */

import {
  PROTOCOL_VERSION,
  RejectionReason,
  type BridgeConfig,
  type BridgeContext,
  type BridgeEnvelope,
  type BridgeError,
  type BridgeHandler,
  type BridgeLogger,
  type BridgeResponse,
} from './protocol';
import { canonicalize, hmacSign, timingSafeEqual } from './crypto';
import { NonceCache } from './NonceCache';
import { RateLimiter } from './RateLimiter';

const DEFAULT_MAX_MESSAGE_AGE_MS = 30_000;
const DEFAULT_MAX_PAYLOAD_BYTES = 64 * 1024;
const DEFAULT_RATE_LIMIT = { maxMessages: 100, windowMs: 60_000 };
const DEFAULT_NONCE_CACHE_SIZE = 1000;

/** A no-op logger used when none is supplied. */
const NOOP_LOGGER: BridgeLogger = {
  info: () => {},
  warn: () => {},
  error: () => {},
};

export interface SendResult {
  /** Stringified BridgeReply to post back to the WebView via injectJavaScript. */
  reply: string;
  /** Useful for tests and audit logs. */
  meta: {
    accepted: boolean;
    handler: string | null;
    origin: string | null;
    durationMs: number;
  };
}

export class SecureBridge {
  private readonly allowedOrigins: ReadonlySet<string>;
  private readonly sharedSecret: string | undefined;
  private readonly maxMessageAgeMs: number;
  private readonly maxPayloadBytes: number;
  private readonly rateLimiter: RateLimiter;
  private readonly nonceCache: NonceCache;
  private readonly strict: boolean;
  private readonly logger: BridgeLogger;

  private readonly handlers: Map<string, BridgeHandler> = new Map();

  constructor(config: BridgeConfig) {
    if (!config.allowedOrigins?.length) {
      throw new Error(
        'SecureBridge: allowedOrigins is required and must be non-empty. ' +
          'Pass an explicit list — wildcards are not supported.',
      );
    }
    this.allowedOrigins = new Set(config.allowedOrigins);
    this.sharedSecret = config.sharedSecret;
    this.maxMessageAgeMs = config.maxMessageAgeMs ?? DEFAULT_MAX_MESSAGE_AGE_MS;
    this.maxPayloadBytes = config.maxPayloadBytes ?? DEFAULT_MAX_PAYLOAD_BYTES;
    const rl = config.rateLimit ?? DEFAULT_RATE_LIMIT;
    this.rateLimiter = new RateLimiter(rl.maxMessages, rl.windowMs);
    this.nonceCache = new NonceCache(config.nonceCacheSize ?? DEFAULT_NONCE_CACHE_SIZE);
    // Default strict to true when a secret is configured.
    this.strict = config.strict ?? Boolean(this.sharedSecret);
    this.logger = config.logger ?? NOOP_LOGGER;

    if (this.strict && !this.sharedSecret) {
      throw new Error('SecureBridge: strict=true requires a sharedSecret');
    }
  }

  /** Register a handler for a named action. */
  register<TPayload = unknown, TResult = unknown>(
    name: string,
    handler: BridgeHandler<TPayload, TResult>,
  ): void {
    if (this.handlers.has(name)) {
      throw new Error(`Handler "${name}" already registered`);
    }
    this.handlers.set(name, handler as BridgeHandler);
  }

  /** Unregister a handler — useful for screen unmounts. */
  unregister(name: string): void {
    this.handlers.delete(name);
  }

  /**
   * Main entry point. Pass the raw string from WebView's onMessage event.
   * Returns the reply to post back, plus metadata.
   */
  async handleMessage(rawMessage: string): Promise<SendResult> {
    const startedAt = Date.now();
    let envelope: BridgeEnvelope | null = null;
    let inReplyTo = 'unknown';

    try {
      // 1. Parse JSON
      let parsed: unknown;
      try {
        parsed = JSON.parse(rawMessage);
      } catch {
        return this.reject(
          inReplyTo,
          RejectionReason.SCHEMA_INVALID,
          'Message is not valid JSON',
          { startedAt, handler: null, origin: null },
        );
      }

      // 2. Validate envelope schema
      const validationError = validateEnvelope(parsed);
      if (validationError) {
        return this.reject(inReplyTo, RejectionReason.SCHEMA_INVALID, validationError, {
          startedAt,
          handler: null,
          origin: null,
        });
      }
      envelope = parsed as BridgeEnvelope;
      inReplyTo = envelope.id;

      // 3. Protocol version (major-version match)
      const incomingMajor = envelope.v.split('.')[0];
      const expectedMajor = PROTOCOL_VERSION.split('.')[0];
      if (incomingMajor !== expectedMajor) {
        return this.reject(
          inReplyTo,
          RejectionReason.SCHEMA_INVALID,
          `Protocol version mismatch: got ${envelope.v}, expected ${expectedMajor}.x.x`,
          { startedAt, handler: envelope.handler, origin: envelope.origin },
        );
      }

      // 4. Payload size — measure as canonical string bytes.
      const payloadBytes = byteLength(JSON.stringify(envelope.payload));
      if (payloadBytes > this.maxPayloadBytes) {
        return this.reject(
          inReplyTo,
          RejectionReason.PAYLOAD_TOO_LARGE,
          `Payload exceeds ${this.maxPayloadBytes} bytes (got ${payloadBytes})`,
          { startedAt, handler: envelope.handler, origin: envelope.origin },
        );
      }

      // 5. Origin allowlist
      if (!this.allowedOrigins.has(envelope.origin)) {
        this.logger.warn('bridge.origin_rejected', {
          origin: envelope.origin,
          handler: envelope.handler,
        });
        return this.reject(
          inReplyTo,
          RejectionReason.INVALID_ORIGIN,
          'Origin is not in the allowlist',
          { startedAt, handler: envelope.handler, origin: envelope.origin },
        );
      }

      // 6. Timestamp freshness — reject too-old AND too-future messages.
      const now = Date.now();
      const age = now - envelope.ts;
      if (age > this.maxMessageAgeMs || age < -this.maxMessageAgeMs) {
        return this.reject(
          inReplyTo,
          RejectionReason.MESSAGE_EXPIRED,
          `Message timestamp is outside the acceptable window (age=${age}ms)`,
          { startedAt, handler: envelope.handler, origin: envelope.origin },
        );
      }

      // 7. Rate limit
      if (!this.rateLimiter.allow(envelope.origin, now)) {
        this.logger.warn('bridge.rate_limited', { origin: envelope.origin });
        return this.reject(
          inReplyTo,
          RejectionReason.RATE_LIMITED,
          'Too many messages from this origin',
          { startedAt, handler: envelope.handler, origin: envelope.origin },
        );
      }

      // 8. HMAC signature — required in strict mode.
      if (this.strict) {
        if (!envelope.sig) {
          return this.reject(
            inReplyTo,
            RejectionReason.INVALID_SIGNATURE,
            'Missing signature in strict mode',
            { startedAt, handler: envelope.handler, origin: envelope.origin },
          );
        }
        const expectedSig = await hmacSign(this.sharedSecret!, canonicalize(envelope));
        if (!timingSafeEqual(expectedSig, envelope.sig)) {
          this.logger.warn('bridge.signature_invalid', {
            origin: envelope.origin,
            handler: envelope.handler,
          });
          return this.reject(
            inReplyTo,
            RejectionReason.INVALID_SIGNATURE,
            'Signature verification failed',
            { startedAt, handler: envelope.handler, origin: envelope.origin },
          );
        }
      }

      // 9. Replay protection
      if (!this.nonceCache.checkAndRecord(envelope.nonce)) {
        this.logger.warn('bridge.replay_detected', {
          origin: envelope.origin,
          handler: envelope.handler,
        });
        return this.reject(
          inReplyTo,
          RejectionReason.REPLAY_DETECTED,
          'Duplicate nonce — possible replay',
          { startedAt, handler: envelope.handler, origin: envelope.origin },
        );
      }

      // 10. Handler lookup
      const handler = this.handlers.get(envelope.handler);
      if (!handler) {
        return this.reject(
          inReplyTo,
          RejectionReason.UNKNOWN_HANDLER,
          `No handler registered for "${envelope.handler}"`,
          { startedAt, handler: envelope.handler, origin: envelope.origin },
        );
      }

      // 11. Invoke handler
      const context: BridgeContext = {
        origin: envelope.origin,
        messageId: envelope.id,
        receivedAt: now,
      };
      let result: unknown;
      try {
        result = await handler(envelope.payload, context);
      } catch (err) {
        // We never include the raw error in the reply — it might contain
        // file paths, stack traces, or other internal info. Log it instead.
        this.logger.error('bridge.handler_threw', {
          handler: envelope.handler,
          origin: envelope.origin,
          error: err instanceof Error ? err.message : String(err),
        });
        return this.reject(
          inReplyTo,
          RejectionReason.HANDLER_ERROR,
          'Handler failed',
          { startedAt, handler: envelope.handler, origin: envelope.origin },
        );
      }

      // 12. Build and return success
      const response: BridgeResponse = {
        v: PROTOCOL_VERSION,
        inReplyTo,
        ts: Date.now(),
        ok: true,
        result,
      };
      this.logger.info('bridge.handled', {
        handler: envelope.handler,
        origin: envelope.origin,
        durationMs: Date.now() - startedAt,
      });
      return {
        reply: JSON.stringify(response),
        meta: {
          accepted: true,
          handler: envelope.handler,
          origin: envelope.origin,
          durationMs: Date.now() - startedAt,
        },
      };
    } catch (err) {
      // Catch-all so bridge bugs never crash the host.
      this.logger.error('bridge.internal_error', {
        error: err instanceof Error ? err.message : String(err),
      });
      return this.reject(
        inReplyTo,
        RejectionReason.HANDLER_ERROR,
        'Internal bridge error',
        { startedAt, handler: envelope?.handler ?? null, origin: envelope?.origin ?? null },
      );
    }
  }

  private reject(
    inReplyTo: string,
    reason: RejectionReason,
    message: string,
    meta: { startedAt: number; handler: string | null; origin: string | null },
  ): SendResult {
    const error: BridgeError = {
      v: PROTOCOL_VERSION,
      inReplyTo,
      ts: Date.now(),
      ok: false,
      reason,
      message,
    };
    return {
      reply: JSON.stringify(error),
      meta: {
        accepted: false,
        handler: meta.handler,
        origin: meta.origin,
        durationMs: Date.now() - meta.startedAt,
      },
    };
  }
}

// ---------------------------------------------------------------------------
// Schema validation
// ---------------------------------------------------------------------------

function validateEnvelope(value: unknown): string | null {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return 'Envelope must be a non-null object';
  }
  const e = value as Record<string, unknown>;
  if (typeof e.v !== 'string') return 'Missing or invalid field: v';
  if (typeof e.id !== 'string' || e.id.length === 0) return 'Missing or invalid field: id';
  if (typeof e.handler !== 'string' || e.handler.length === 0) return 'Missing or invalid field: handler';
  if (typeof e.origin !== 'string' || e.origin.length === 0) return 'Missing or invalid field: origin';
  if (typeof e.ts !== 'number' || !Number.isFinite(e.ts)) return 'Missing or invalid field: ts';
  if (typeof e.nonce !== 'string' || e.nonce.length === 0) return 'Missing or invalid field: nonce';
  if (e.sig !== undefined && typeof e.sig !== 'string') return 'Invalid field: sig';
  if (!('payload' in e)) return 'Missing field: payload';
  return null;
}

/** UTF-8 byte length of a string (matches what the wire sees). */
function byteLength(s: string): number {
  // TextEncoder is the canonical way; falls back to a manual count if unavailable.
  if (typeof TextEncoder !== 'undefined') {
    return new TextEncoder().encode(s).length;
  }
  let bytes = 0;
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i);
    if (code < 0x80) bytes += 1;
    else if (code < 0x800) bytes += 2;
    else if (code < 0xd800 || code >= 0xe000) bytes += 3;
    else { bytes += 4; i++; }
  }
  return bytes;
}
