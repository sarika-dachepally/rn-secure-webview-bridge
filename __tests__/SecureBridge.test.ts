/**
 * End-to-end tests for SecureBridge.
 *
 * Each test exercises one rejection path. The goal is to demonstrate that
 * every defense actually fires — a passing test for "rate limit fires after
 * 100 requests" is the kind of artifact that lets an interviewer trust the
 * security claims in the README.
 */

import { SecureBridge } from '../src/SecureBridge';
import { BridgeClient } from '../src/BridgeClient';
import { PROTOCOL_VERSION, RejectionReason, type BridgeEnvelope } from '../src/protocol';
import { canonicalize, hmacSign } from '../src/crypto';

const SECRET = 'test-secret-do-not-use-in-prod';
const ORIGIN = 'https://bank.example.com';

function makeBridge(overrides: Partial<ConstructorParameters<typeof SecureBridge>[0]> = {}) {
  return new SecureBridge({
    allowedOrigins: [ORIGIN],
    sharedSecret: SECRET,
    ...overrides,
  });
}

async function signedEnvelope(
  overrides: Partial<BridgeEnvelope> = {},
  secret: string = SECRET,
): Promise<string> {
  const env: BridgeEnvelope = {
    v: PROTOCOL_VERSION,
    id: 'msg-' + Math.random().toString(36).slice(2),
    handler: 'echo',
    origin: ORIGIN,
    ts: Date.now(),
    nonce: 'nonce-' + Math.random().toString(36).slice(2),
    payload: { hello: 'world' },
    ...overrides,
  };
  env.sig = await hmacSign(secret, canonicalize(env));
  return JSON.stringify(env);
}

describe('SecureBridge — happy path', () => {
  it('routes a valid signed message to the registered handler', async () => {
    const bridge = makeBridge();
    bridge.register('echo', (payload) => ({ echoed: payload }));

    const msg = await signedEnvelope();
    const result = await bridge.handleMessage(msg);

    expect(result.meta.accepted).toBe(true);
    const reply = JSON.parse(result.reply);
    expect(reply.ok).toBe(true);
    expect(reply.result).toEqual({ echoed: { hello: 'world' } });
  });

  it('passes message context to handlers', async () => {
    const bridge = makeBridge();
    let receivedCtx: unknown;
    bridge.register('inspect', (_p, ctx) => {
      receivedCtx = ctx;
      return null;
    });

    const msg = await signedEnvelope({ handler: 'inspect', id: 'specific-id' });
    await bridge.handleMessage(msg);

    expect(receivedCtx).toMatchObject({
      origin: ORIGIN,
      messageId: 'specific-id',
    });
  });
});

describe('SecureBridge — rejections', () => {
  it('rejects malformed JSON', async () => {
    const bridge = makeBridge();
    const r = await bridge.handleMessage('not json {{{');
    const reply = JSON.parse(r.reply);
    expect(reply.ok).toBe(false);
    expect(reply.reason).toBe(RejectionReason.SCHEMA_INVALID);
  });

  it('rejects missing envelope fields', async () => {
    const bridge = makeBridge();
    const r = await bridge.handleMessage(JSON.stringify({ v: PROTOCOL_VERSION }));
    const reply = JSON.parse(r.reply);
    expect(reply.reason).toBe(RejectionReason.SCHEMA_INVALID);
  });

  it('rejects an unknown origin', async () => {
    const bridge = makeBridge();
    bridge.register('echo', () => null);
    const msg = await signedEnvelope({ origin: 'https://attacker.example.com' });
    const r = await bridge.handleMessage(msg);
    const reply = JSON.parse(r.reply);
    expect(reply.reason).toBe(RejectionReason.INVALID_ORIGIN);
  });

  it('rejects an expired message', async () => {
    const bridge = makeBridge({ maxMessageAgeMs: 1000 });
    bridge.register('echo', () => null);
    const tenSecondsAgo = Date.now() - 10_000;
    const msg = await signedEnvelope({ ts: tenSecondsAgo });
    const r = await bridge.handleMessage(msg);
    const reply = JSON.parse(r.reply);
    expect(reply.reason).toBe(RejectionReason.MESSAGE_EXPIRED);
  });

  it('rejects a future-dated message beyond the window', async () => {
    const bridge = makeBridge({ maxMessageAgeMs: 1000 });
    bridge.register('echo', () => null);
    const tenSecondsFuture = Date.now() + 10_000;
    const msg = await signedEnvelope({ ts: tenSecondsFuture });
    const r = await bridge.handleMessage(msg);
    const reply = JSON.parse(r.reply);
    expect(reply.reason).toBe(RejectionReason.MESSAGE_EXPIRED);
  });

  it('rejects an invalid signature', async () => {
    const bridge = makeBridge();
    bridge.register('echo', () => null);
    const msg = await signedEnvelope({}, 'wrong-secret');
    const r = await bridge.handleMessage(msg);
    const reply = JSON.parse(r.reply);
    expect(reply.reason).toBe(RejectionReason.INVALID_SIGNATURE);
  });

  it('rejects a tampered payload (signature was over original)', async () => {
    const bridge = makeBridge();
    bridge.register('echo', () => null);

    const env: BridgeEnvelope = {
      v: PROTOCOL_VERSION,
      id: 'm1',
      handler: 'echo',
      origin: ORIGIN,
      ts: Date.now(),
      nonce: 'n1',
      payload: { amount: 100 },
    };
    env.sig = await hmacSign(SECRET, canonicalize(env));
    // Tamper after signing
    env.payload = { amount: 1_000_000 };

    const r = await bridge.handleMessage(JSON.stringify(env));
    const reply = JSON.parse(r.reply);
    expect(reply.reason).toBe(RejectionReason.INVALID_SIGNATURE);
  });

  it('rejects a replayed nonce', async () => {
    const bridge = makeBridge();
    bridge.register('echo', () => 'ok');
    const msg = await signedEnvelope();

    const first = await bridge.handleMessage(msg);
    expect(JSON.parse(first.reply).ok).toBe(true);

    const second = await bridge.handleMessage(msg);
    const reply = JSON.parse(second.reply);
    expect(reply.reason).toBe(RejectionReason.REPLAY_DETECTED);
  });

  it('rejects messages from an unknown handler', async () => {
    const bridge = makeBridge();
    const msg = await signedEnvelope({ handler: 'does.not.exist' });
    const r = await bridge.handleMessage(msg);
    const reply = JSON.parse(r.reply);
    expect(reply.reason).toBe(RejectionReason.UNKNOWN_HANDLER);
  });

  it('rejects oversized payloads', async () => {
    const bridge = makeBridge({ maxPayloadBytes: 100 });
    bridge.register('echo', () => null);
    const bigPayload = { data: 'x'.repeat(1000) };
    const msg = await signedEnvelope({ payload: bigPayload });
    const r = await bridge.handleMessage(msg);
    const reply = JSON.parse(r.reply);
    expect(reply.reason).toBe(RejectionReason.PAYLOAD_TOO_LARGE);
  });

  it('rate-limits after configured threshold', async () => {
    const bridge = makeBridge({ rateLimit: { maxMessages: 3, windowMs: 60_000 } });
    bridge.register('echo', () => 'ok');

    for (let i = 0; i < 3; i++) {
      const msg = await signedEnvelope({ id: `m${i}`, nonce: `n${i}` });
      const r = await bridge.handleMessage(msg);
      expect(JSON.parse(r.reply).ok).toBe(true);
    }
    const overflow = await signedEnvelope({ id: 'm-over', nonce: 'n-over' });
    const r = await bridge.handleMessage(overflow);
    expect(JSON.parse(r.reply).reason).toBe(RejectionReason.RATE_LIMITED);
  });

  it('captures handler errors without leaking the stack', async () => {
    const bridge = makeBridge();
    bridge.register('broken', () => {
      throw new Error('Internal DB connection string: postgres://secret@db');
    });
    const msg = await signedEnvelope({ handler: 'broken' });
    const r = await bridge.handleMessage(msg);
    const reply = JSON.parse(r.reply);
    expect(reply.reason).toBe(RejectionReason.HANDLER_ERROR);
    expect(reply.message).not.toContain('postgres');
    expect(reply.message).not.toContain('secret');
  });
});

describe('SecureBridge — config validation', () => {
  it('throws if allowedOrigins is empty', () => {
    expect(() => new SecureBridge({ allowedOrigins: [] })).toThrow(/allowedOrigins/);
  });

  it('throws if strict mode is requested without a secret', () => {
    expect(
      () => new SecureBridge({ allowedOrigins: [ORIGIN], strict: true }),
    ).toThrow(/strict/);
  });
});

describe('BridgeClient', () => {
  it('round-trips a call through a mocked post + reply', async () => {
    const bridge = makeBridge();
    bridge.register('add', (payload: { a: number; b: number }) => payload.a + payload.b);

    let pendingClientHandle: BridgeClient | null = null;
    const client = new BridgeClient({
      origin: ORIGIN,
      sharedSecret: SECRET,
      postFn: async (msg) => {
        // Simulate the native bridge receiving and replying.
        const reply = await bridge.handleMessage(msg);
        // Async post-back so the promise resolution chain matches real RN.
        setTimeout(() => pendingClientHandle!.handleReply(reply.reply), 0);
      },
    });
    pendingClientHandle = client;

    const result = await client.call<number>('add', { a: 2, b: 3 });
    expect(result).toBe(5);
  });

  it('rejects calls when the bridge returns an error', async () => {
    const bridge = makeBridge();
    // No handler registered

    let pendingClientHandle: BridgeClient | null = null;
    const client = new BridgeClient({
      origin: ORIGIN,
      sharedSecret: SECRET,
      postFn: async (msg) => {
        const reply = await bridge.handleMessage(msg);
        setTimeout(() => pendingClientHandle!.handleReply(reply.reply), 0);
      },
    });
    pendingClientHandle = client;

    await expect(client.call('missing', {})).rejects.toThrow(/No handler/);
  });
});
