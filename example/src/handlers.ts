/**
 * Native-side handlers for the demo bank app.
 *
 * In a real app these would call native modules (Keystore for secrets,
 * Crashlytics for logging, the actual banking SDK for transfers). Here we
 * stub them but with the same shape an interviewer would expect.
 */

import type { SecureBridge } from 'rn-secure-webview-bridge';

interface OtpRequest {
  channel: 'sms' | 'email';
  purpose: string;
}

interface TransferRequest {
  fromAccount: string;
  toAccount: string;
  amount: number;
  otp: string;
  /** Idempotency key from the client. */
  idempotencyKey: string;
}

interface StatementRequest {
  accountId: string;
  fromDate: string; // ISO date
  toDate: string;
}

export function registerBankHandlers(bridge: SecureBridge): void {
  /**
   * Issue an OTP. Real implementation: call backend, which sends via SMS
   * provider. Returns a reference ID the client uses when submitting.
   */
  bridge.register<OtpRequest, { otpRef: string; expiresInSec: number }>(
    'auth.requestOtp',
    async (payload, _ctx) => {
      if (!['sms', 'email'].includes(payload.channel)) {
        throw new Error('Unsupported channel');
      }
      // Stub: in production, call backend.
      const otpRef = 'otp-' + Math.random().toString(36).slice(2, 10);
      return { otpRef, expiresInSec: 300 };
    },
  );

  /**
   * Authorise a transfer. The handler validates amount limits, looks up
   * the user from the session, and submits via the banking SDK.
   *
   * Note the idempotencyKey: the WebView may retry, but the handler must
   * not double-debit. Real banking systems enforce this at the ledger.
   */
  bridge.register<TransferRequest, { txnId: string; status: 'submitted' }>(
    'transfer.authorise',
    async (payload, ctx) => {
      // Defense in depth: validate even though schema validation accepted it.
      if (!Number.isFinite(payload.amount) || payload.amount <= 0) {
        throw new Error('Invalid amount');
      }
      if (payload.amount > 100_000) {
        // In a real app, route to step-up auth instead of rejecting.
        throw new Error('Amount exceeds session limit');
      }
      if (!payload.otp.match(/^\d{6}$/)) {
        throw new Error('Invalid OTP format');
      }
      // Stub: in production, submit to banking SDK with idempotencyKey.
      // The native side is also where we'd write to a local secure log
      // for audit (Keychain / Keystore-backed).
      console.log(`[transfer] origin=${ctx.origin} amount=${payload.amount}`);
      return {
        txnId: 'txn-' + Date.now().toString(36),
        status: 'submitted',
      };
    },
  );

  /**
   * Fetch a statement PDF. The native side talks to the backend over a
   * mutual-TLS channel that the WebView can't reach directly. The handler
   * returns a one-shot blob URL the WebView can render.
   */
  bridge.register<StatementRequest, { blobUrl: string; sizeBytes: number }>(
    'statements.fetch',
    async (payload, _ctx) => {
      if (!payload.accountId.match(/^acc-[a-z0-9]+$/)) {
        throw new Error('Invalid account ID');
      }
      // Stub: in production, fetch via native networking layer.
      return {
        blobUrl: `app://blob/statement-${Date.now()}.pdf`,
        sizeBytes: 24576,
      };
    },
  );

  /**
   * Lightweight health check — useful for the WebView to verify the bridge
   * is up before showing UI that depends on it.
   */
  bridge.register('bridge.ping', () => ({ ok: true, ts: Date.now() }));
}
