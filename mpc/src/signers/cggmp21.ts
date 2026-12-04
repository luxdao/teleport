/**
 * CGGMP21 threshold ECDSA signer.
 *
 * Backed by lux.network/mpc's production daemon `mpcd`, which embeds the
 * threshold dispatcher (lux.network/threshold/pkg/thresholdd) on its
 * --threshold-listen port. The dispatcher consolidated on ZAP
 * byte-passthrough (2026-06-04) — the prior HTTP+JSON+hex path was
 * removed. The TS-side ZAP client is the open migration blocker.
 *
 * Procedures (matched by daemon's cggmp21Scheme):
 *
 *   cggmp21.keygen { threshold, participants } -> { publicKey, shares: [hex] }
 *   cggmp21.sign   { messageHex, pubKeyHex }   -> { signatureHex }
 *   cggmp21.verify { messageHex, signatureHex, pubKeyHex } -> { ok }
 *
 * Tests inject an inproc transport to mock the daemon. Production
 * callers must wire the ZAP JS client (open blocker) and pass the
 * resulting transport via cfg.transport.
 */

import {
  ThresholdSigner,
  KeygenOutput,
  POLICY_ID,
} from './ThresholdSigner';
import { RpcClient, RpcTransport, hex, unhex, defaultMpcdTransport } from './rpc';

export interface Cggmp21Config {
  /**
   * Transport. Required for any real round-trip — defaultMpcdTransport()
   * throws because the HTTP path was removed (2026-06-04) and the ZAP
   * JS client is the open migration blocker. Tests pass an inproc mock.
   */
  transport?: RpcTransport;
  /** Pre-bound group public key — skips an extra keygen round-trip. */
  publicKey?: Uint8Array;
}

export class Cggmp21Signer implements ThresholdSigner {
  readonly scheme = 'cggmp21' as const;
  readonly policyId = POLICY_ID.cggmp21;
  private rpc: RpcClient;
  private boundPk?: Uint8Array;
  private lastShares?: Uint8Array[];

  constructor(cfg: Cggmp21Config = {}) {
    this.rpc = new RpcClient(cfg.transport ?? defaultMpcdTransport());
    this.boundPk = cfg.publicKey;
  }

  async sign(message: Uint8Array): Promise<Uint8Array> {
    if (!this.boundPk) {
      throw new Error('cggmp21: no publicKey bound — run keygenInit first');
    }
    const r = await this.rpc.call<{ signatureHex: string }>('cggmp21.sign', {
      messageHex: hex(message),
      pubKeyHex: hex(this.boundPk),
    });
    return unhex(r.signatureHex);
  }

  async verify(
    message: Uint8Array,
    signature: Uint8Array,
    pubKey?: Uint8Array,
  ): Promise<boolean> {
    const pk = pubKey ?? this.boundPk;
    if (!pk) throw new Error('cggmp21 verify: pubKey required');
    const r = await this.rpc.call<{ ok: boolean }>('cggmp21.verify', {
      messageHex: hex(message),
      signatureHex: hex(signature),
      pubKeyHex: hex(pk),
    });
    return !!r.ok;
  }

  async keygenInit(params: {
    threshold: number;
    participants: number;
  }): Promise<void> {
    const r = await this.rpc.call<{ publicKey: string; shares: string[] }>(
      'cggmp21.keygen',
      params,
    );
    this.boundPk = unhex(r.publicKey);
    this.lastShares = r.shares.map(unhex);
  }

  async keygenRound(): Promise<Uint8Array[]> {
    return [];
  }

  async keygenFinish(): Promise<KeygenOutput> {
    if (!this.boundPk) throw new Error('cggmp21: no key — call keygenInit first');
    return { publicKey: this.boundPk, shares: this.lastShares ?? [] };
  }
}
