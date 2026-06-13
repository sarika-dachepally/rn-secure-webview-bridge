/**
 * Client helper for the WebView (browser) side. Builds signed envelopes
 * that the native SecureBridge will accept.
 *
 * Usage in the WebView (rendered HTML page):
 *
 *   const client = new BridgeClient({
 *     origin: window.location.origin,
 *     sharedSecret: '<session-bound secret>',
 *   });
 *
 *   const response = await client.call('auth.requestOtp', { mobile: '...' });
 *
 * The client posts via `window.ReactNativeWebView.postMessage` (RN's standard
 * channel) and routes responses back by matching `inReplyTo` to pending calls.
 */

import { PROTOCOL_VERSION, type BridgeEnvelope, type BridgeReply } from './protocol';
import { canonicalize, hmacSign } from './crypto';

export interface BridgeClientConfig {
  /** Origin to declare in messages. Typically `window.location.origin`. */
  origin: string;
  /** Shared secret for signing. Match the native side. */
  sharedSecret?: string;
  /** Timeout for awaiting a response, in ms. Defaults to 15s. */
  callTimeoutMs?: number;
  /** Override for the post function — useful for tests. */
  postFn?: (message: string) => void;
}

type Pending = {
  resolve: (reply: unknown) => void;
  reject: (err: Error) => void;
  timer: ReturnType<typeof setTimeout>;
};

export class BridgeClient {
  private readonly origin: string;
  private readonly sharedSecret?: string;
  private readonly callTimeoutMs: number;
  private readonly post: (message: string) => void;
  private readonly pending: Map<string, Pending> = new Map();

  constructor(config: BridgeClientConfig) {
    this.origin = config.origin;
    this.sharedSecret = config.sharedSecret;
    this.callTimeoutMs = config.callTimeoutMs ?? 15_000;
    this.post =
      config.postFn ??
      ((message: string) => {
        const w = globalThis as unknown as {
          ReactNativeWebView?: { postMessage: (m: string) => void };
        };
        if (!w.ReactNativeWebView) {
          throw new Error('ReactNativeWebView is not available — are you running inside an RN WebView?');
        }
        w.ReactNativeWebView.postMessage(message);
      });
  }

  /**
   * Call a native handler and await the result.
   * Rejects on bridge errors with a structured Error including `reason`.
   */
  async call<TResult = unknown>(handler: string, payload: unknown): Promise<TResult> {
    const id = randomId();
    const envelope: BridgeEnvelope = {
      v: PROTOCOL_VERSION,
      id,
      handler,
      origin: this.origin,
      ts: Date.now(),
      nonce: randomId(),
      payload,
    };
    if (this.sharedSecret) {
      envelope.sig = await hmacSign(this.sharedSecret, canonicalize(envelope));
    }

    return new Promise<TResult>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`Bridge call "${handler}" timed out after ${this.callTimeoutMs}ms`));
      }, this.callTimeoutMs);

      this.pending.set(id, {
        resolve: (reply: unknown) => resolve(reply as TResult),
        reject,
        timer,
      });

      try {
        this.post(JSON.stringify(envelope));
      } catch (err) {
        clearTimeout(timer);
        this.pending.delete(id);
        reject(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }

  /**
   * Feed a reply received from the native side. Wire this to the page's
   * `message` event listener (RN posts via `window.postMessage` on iOS,
   * directly via `injectJavaScript` on Android).
   */
  handleReply(rawReply: string): void {
    let reply: BridgeReply;
    try {
      reply = JSON.parse(rawReply) as BridgeReply;
    } catch {
      return; // Ignore malformed replies
    }
    if (!reply || typeof reply.inReplyTo !== 'string') return;
    const pending = this.pending.get(reply.inReplyTo);
    if (!pending) return;
    clearTimeout(pending.timer);
    this.pending.delete(reply.inReplyTo);
    if (reply.ok) {
      pending.resolve(reply.result);
    } else {
      const err = new Error(reply.message) as Error & { reason?: string };
      err.reason = reply.reason;
      pending.reject(err);
    }
  }
}

/** Cryptographically-strong-ish random ID. Uses crypto.getRandomValues when available. */
function randomId(): string {
  if (typeof globalThis.crypto?.getRandomValues === 'function') {
    const bytes = new Uint8Array(16);
    globalThis.crypto.getRandomValues(bytes);
    let hex = '';
    for (let i = 0; i < bytes.length; i++) hex += bytes[i].toString(16).padStart(2, '0');
    return hex;
  }
  // Fallback: timestamp + Math.random. NOT cryptographically secure, but the
  // bridge doesn't rely on ID secrecy — only uniqueness.
  return Date.now().toString(36) + Math.random().toString(36).slice(2);
}
