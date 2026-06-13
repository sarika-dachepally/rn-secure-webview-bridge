/**
 * Bounded LRU cache of recently-seen nonces for replay protection.
 *
 * Why this exists:
 *   An attacker who captures a legitimate signed message (e.g. via a screen
 *   recorder, debug logging, or an MITM that captures TLS-decrypted traffic
 *   on a compromised device) could replay it to trigger a duplicate action —
 *   "transfer ₹10,000" replayed 10 times = ₹100,000.
 *
 *   Server-side replay protection still matters, but defending at the bridge
 *   layer lets the client reject obvious replays without round-trips.
 *
 * Why LRU and not a time-based sweep:
 *   A pure time-based approach (drop nonces older than N seconds) has
 *   unbounded memory growth under attack (flooding with nonces). LRU with a
 *   fixed cap is bounded by construction. We also enforce a time-window
 *   check on the message timestamp itself (`maxMessageAgeMs`), so an
 *   evicted nonce can't be replayed long after the fact.
 */

export class NonceCache {
  private readonly capacity: number;
  private readonly map: Map<string, number>;

  constructor(capacity: number = 1000) {
    if (capacity < 1) {
      throw new Error('NonceCache capacity must be >= 1');
    }
    this.capacity = capacity;
    this.map = new Map();
  }

  /**
   * Check whether a nonce has been seen. If not, record it.
   * Returns `true` if the nonce is fresh (caller should proceed),
   * `false` if it's a replay.
   */
  checkAndRecord(nonce: string): boolean {
    if (this.map.has(nonce)) {
      // Move to most-recently-used by re-inserting
      this.map.delete(nonce);
      this.map.set(nonce, Date.now());
      return false;
    }
    // Evict oldest if at capacity
    if (this.map.size >= this.capacity) {
      const oldestKey = this.map.keys().next().value;
      if (oldestKey !== undefined) {
        this.map.delete(oldestKey);
      }
    }
    this.map.set(nonce, Date.now());
    return true;
  }

  size(): number {
    return this.map.size;
  }

  clear(): void {
    this.map.clear();
  }
}
