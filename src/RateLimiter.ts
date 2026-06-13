/**
 * Sliding-window rate limiter, per origin.
 *
 * Why this exists:
 *   If a WebView is compromised (XSS, malicious third-party script), it could
 *   flood the native side with requests — exhausting native threads, draining
 *   battery, or triggering expensive operations like network calls or DB writes.
 *   A rate limit at the bridge layer fails fast and contains the blast radius.
 *
 * Why per-origin and not global:
 *   A legitimate origin shouldn't be punished because another origin misbehaves.
 *   In practice most apps have 1-3 origins (the bank's web domain, a partner
 *   page, maybe a sandbox), so the memory cost is trivial.
 *
 * Algorithm:
 *   Sliding window via timestamp queue. O(1) amortized — old timestamps are
 *   shifted off the front in amortized constant time per call.
 */

export class RateLimiter {
  private readonly maxMessages: number;
  private readonly windowMs: number;
  private readonly buckets: Map<string, number[]>;

  constructor(maxMessages: number, windowMs: number) {
    if (maxMessages < 1) throw new Error('maxMessages must be >= 1');
    if (windowMs < 1) throw new Error('windowMs must be >= 1');
    this.maxMessages = maxMessages;
    this.windowMs = windowMs;
    this.buckets = new Map();
  }

  /**
   * Returns true if the request should be allowed, false if rate-limited.
   * Side effect: records the request timestamp on `allow=true`.
   */
  allow(key: string, now: number = Date.now()): boolean {
    const cutoff = now - this.windowMs;
    let bucket = this.buckets.get(key);
    if (!bucket) {
      bucket = [];
      this.buckets.set(key, bucket);
    }
    // Drop expired timestamps from the front.
    while (bucket.length > 0 && bucket[0] < cutoff) {
      bucket.shift();
    }
    if (bucket.length >= this.maxMessages) {
      return false;
    }
    bucket.push(now);
    return true;
  }

  /** Test-only: inspect current bucket size for a key. */
  inspect(key: string): number {
    return this.buckets.get(key)?.length ?? 0;
  }

  reset(): void {
    this.buckets.clear();
  }
}
