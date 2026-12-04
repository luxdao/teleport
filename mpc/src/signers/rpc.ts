/**
 * Threshold-signer transport surface.
 *
 * Status: ZAP-only on the Go side as of 2026-06-04 (HTTP+JSON+hex was
 * removed from lux.network/threshold/pkg/thresholdd). The TS-side migration
 * to a ZAP wire client is the OPEN BLOCKER — no published JS ZAP
 * client exists yet, and authoring one from scratch (QUIC, FNV-1a
 * procedure opcodes, multi-message correlation, mTLS handshake) is
 * multi-day work tracked separately.
 *
 * Today this module exposes ONE transport: `inproc`. Tests inject a
 * callback that returns the result directly — that path is unchanged
 * and the test suite still locks the per-call wire shape against the
 * Go dispatcher's expected envelope.
 *
 * Production callers that previously routed through `MPCD_URL` /
 * `THRESHOLD_DAEMON_URL` HTTP now fail to construct an HTTP transport:
 * the only way to get a real signer in production is to wire the ZAP
 * JS client when it lands. The class below throws a fail-closed error
 * if anyone tries to dial an HTTP URL — surfacing the migration
 * blocker explicitly rather than silently routing through a dead path.
 */

export interface RpcRequest {
  jsonrpc: '2.0';
  method: string;
  params: unknown;
  id: number;
}
export interface RpcResponse {
  jsonrpc: '2.0';
  id: number;
  result?: unknown;
  error?: { code: number; message: string };
}

/**
 * Available transports:
 *
 *  - 'inproc': a JS callback that returns the result directly (the
 *              canonical test-mocking path; pins wire shape).
 *
 * `http` was removed alongside the Go dispatcher's HTTP path. There is
 * no fallback transport — production callers MUST migrate to the ZAP
 * JS client (open blocker) before this module will round-trip a real
 * Go daemon.
 */
export type RpcTransport = {
  kind: 'inproc';
  handle: (req: RpcRequest) => Promise<unknown>;
};

export class RpcClient {
  private nextId = 1;
  constructor(private readonly transport: RpcTransport) {
    if ((transport as { kind: string }).kind !== 'inproc') {
      throw new Error(
        'rpc: only inproc transport is supported. The HTTP+JSON+hex ' +
          'transport was removed when lux.network/threshold/pkg/thresholdd ' +
          'consolidated on ZAP byte-passthrough (2026-06-04). The TS-side ' +
          'ZAP client is the open blocker — wire it before deploying.',
      );
    }
  }

  async call<T = unknown>(method: string, params: unknown): Promise<T> {
    const req: RpcRequest = {
      jsonrpc: '2.0',
      method,
      params,
      id: this.nextId++,
    };
    const result = await this.transport.handle(req);
    return result as T;
  }
}

/** Hex-encode bytes without 0x prefix (matches Go encoding/hex). */
export function hex(b: Uint8Array): string {
  return Buffer.from(b).toString('hex');
}

/** Decode hex (with or without 0x) to Uint8Array. */
export function unhex(s: string): Uint8Array {
  const h = s.startsWith('0x') ? s.slice(2) : s;
  return new Uint8Array(Buffer.from(h, 'hex'));
}

/**
 * defaultMpcdTransport throws at call time — production callers must
 * pass an explicit transport. The HTTP transport is gone; the ZAP JS
 * client is the open blocker. The function is kept (rather than
 * removed outright) so the call sites in pulsar.ts / corona.ts /
 * cggmp21.ts / frost.ts surface the migration message at runtime
 * instead of failing at import time with TS module-resolution noise.
 *
 * When the ZAP JS client lands, this function constructs that
 * transport from environment / config and the call sites stop
 * raising.
 */
export function defaultMpcdTransport(): RpcTransport {
  throw new Error(
    'rpc: no default transport. The HTTP transport was removed ' +
      '(2026-06-04). Wire a ZAP JS client to the dispatcher and pass ' +
      'it explicitly via the signer config. See lux.network/threshold/pkg/' +
      'thresholdd/zap_schema.go for the wire shape.',
  );
}
