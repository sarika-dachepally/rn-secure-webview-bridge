import { NonceCache } from '../src/NonceCache';
import { RateLimiter } from '../src/RateLimiter';
import { canonicalize, hmacSign, stableStringify, timingSafeEqual } from '../src/crypto';
import { PROTOCOL_VERSION, type BridgeEnvelope } from '../src/protocol';

describe('NonceCache', () => {
  it('accepts a fresh nonce', () => {
    const cache = new NonceCache(10);
    expect(cache.checkAndRecord('n1')).toBe(true);
  });

  it('rejects a duplicate nonce', () => {
    const cache = new NonceCache(10);
    cache.checkAndRecord('n1');
    expect(cache.checkAndRecord('n1')).toBe(false);
  });

  it('evicts oldest when capacity is exceeded', () => {
    const cache = new NonceCache(3);
    cache.checkAndRecord('n1');
    cache.checkAndRecord('n2');
    cache.checkAndRecord('n3');
    cache.checkAndRecord('n4'); // evicts n1 → [n2, n3, n4]
    // n1 should now be accepted as fresh (and will evict n2)
    expect(cache.checkAndRecord('n1')).toBe(true); // [n3, n4, n1]
    // n3 should still be in cache (was at position 2 after first eviction)
    expect(cache.checkAndRecord('n3')).toBe(false);
  });

  it('rejects invalid capacity', () => {
    expect(() => new NonceCache(0)).toThrow();
  });
});

describe('RateLimiter', () => {
  it('allows up to the configured limit', () => {
    const rl = new RateLimiter(3, 60_000);
    expect(rl.allow('o1')).toBe(true);
    expect(rl.allow('o1')).toBe(true);
    expect(rl.allow('o1')).toBe(true);
    expect(rl.allow('o1')).toBe(false);
  });

  it('isolates buckets per key', () => {
    const rl = new RateLimiter(2, 60_000);
    expect(rl.allow('o1')).toBe(true);
    expect(rl.allow('o1')).toBe(true);
    expect(rl.allow('o1')).toBe(false);
    // Different origin still has capacity
    expect(rl.allow('o2')).toBe(true);
  });

  it('expires old entries via sliding window', () => {
    const rl = new RateLimiter(2, 1000);
    const t = 1_000_000;
    expect(rl.allow('o1', t)).toBe(true);
    expect(rl.allow('o1', t + 100)).toBe(true);
    expect(rl.allow('o1', t + 200)).toBe(false);
    // After window passes, capacity returns
    expect(rl.allow('o1', t + 2000)).toBe(true);
  });
});

describe('canonicalize / stableStringify', () => {
  it('produces stable output regardless of key order in the payload', () => {
    const e1: BridgeEnvelope = {
      v: PROTOCOL_VERSION, id: 'i', handler: 'h', origin: 'o',
      ts: 1, nonce: 'n', payload: { a: 1, b: 2, c: 3 },
    };
    const e2: BridgeEnvelope = { ...e1, payload: { c: 3, a: 1, b: 2 } };
    expect(canonicalize(e1)).toBe(canonicalize(e2));
  });

  it('serializes nested arrays in order', () => {
    expect(stableStringify({ list: [3, 1, 2] })).toBe('{"list":[3,1,2]}');
  });

  it('handles null and primitives', () => {
    expect(stableStringify(null)).toBe('null');
    expect(stableStringify(42)).toBe('42');
    expect(stableStringify('hi')).toBe('"hi"');
  });
});

describe('hmacSign', () => {
  it('produces the same signature for the same input', async () => {
    const a = await hmacSign('secret', 'message');
    const b = await hmacSign('secret', 'message');
    expect(a).toBe(b);
  });

  it('produces different signatures for different secrets', async () => {
    const a = await hmacSign('secret1', 'message');
    const b = await hmacSign('secret2', 'message');
    expect(a).not.toBe(b);
  });

  it('matches known HMAC-SHA256 test vector', async () => {
    // RFC 4231 test case 1
    const key = 'Jefe';
    const data = 'what do ya want for nothing?';
    const expected = '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843';
    const sig = await hmacSign(key, data);
    expect(sig).toBe(expected);
  });
});

describe('timingSafeEqual', () => {
  it('returns true for equal strings', () => {
    expect(timingSafeEqual('abc123', 'abc123')).toBe(true);
  });
  it('returns false for different strings of equal length', () => {
    expect(timingSafeEqual('abc123', 'abc124')).toBe(false);
  });
  it('returns false for different lengths', () => {
    expect(timingSafeEqual('abc', 'abcd')).toBe(false);
  });
});
