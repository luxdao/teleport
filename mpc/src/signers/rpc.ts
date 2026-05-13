/**
 * Minimal JSON-RPC 2.0 client used by lattice-side signers
 * (pulsar, corona) to talk to a co-located Go daemon.
 *
 * Two transports are supported:
 *  - 'http'  : POST application/json to a URL (production path).
 *  - 'inproc': a JS callback that returns the result directly (used by
 *              tests to mock the daemon and assert wire format).
 *
 * Wire format: strict JSON-RPC 2.0 (method, params, id). The id is a
 * monotonic counter scoped to this client instance.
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

export type RpcTransport =
  | { kind: 'http'; url: string; timeoutMs?: number }
  | { kind: 'inproc'; handle: (req: RpcRequest) => Promise<unknown> };

export class RpcClient {
  private nextId = 1;
  constructor(private readonly transport: RpcTransport) {}

  async call<T = unknown>(method: string, params: unknown): Promise<T> {
    const req: RpcRequest = {
      jsonrpc: '2.0',
      method,
      params,
      id: this.nextId++,
    };
    if (this.transport.kind === 'inproc') {
      const result = await this.transport.handle(req);
      return result as T;
    }
    // http
    const ctrl = new AbortController();
    const timeoutMs = this.transport.timeoutMs ?? 30_000;
    const t = setTimeout(() => ctrl.abort(), timeoutMs);
    try {
      const r = await fetch(this.transport.url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(req),
        signal: ctrl.signal,
      });
      if (!r.ok) throw new Error(`rpc http ${r.status}`);
      const body = (await r.json()) as RpcResponse;
      if (body.error) {
        throw new Error(`rpc error ${body.error.code}: ${body.error.message}`);
      }
      return body.result as T;
    } finally {
      clearTimeout(t);
    }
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
 * Default daemon URL for every TS threshold signer.
 *
 * Single source of truth: the daemon is luxfi/mpc's production mpcd
 * binary, which embeds luxfi/threshold/pkg/thresholdd (six schemes:
 * cggmp21 / frost / pulsar / corona / bls / doerner) on its
 * --threshold-listen flag. Default bind is 127.0.0.1:7300 — loopback
 * IPC; production traffic enters via the cluster ingress.
 *
 * Env vars (first non-empty wins):
 *   MPCD_URL              — canonical; set this in new deployments.
 *   THRESHOLD_DAEMON_URL  — pre-consolidation alias kept for back-compat
 *                           with the standalone thresholdd CLI.
 *
 * Fallback: http://127.0.0.1:7300.
 */
export function defaultMpcdUrl(): string {
  return (
    process.env.MPCD_URL ??
    process.env.THRESHOLD_DAEMON_URL ??
    'http://127.0.0.1:7300'
  );
}

/** Default HTTP transport built from defaultMpcdUrl(). */
export function defaultMpcdTransport(): RpcTransport {
  return { kind: 'http', url: defaultMpcdUrl() };
}
