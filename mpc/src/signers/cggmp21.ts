/**
 * CGGMP21 threshold ECDSA signer.
 *
 * Backed by luxfi/mpc's production daemon `mpcd`, which embeds the
 * threshold dispatcher (luxfi/threshold/pkg/thresholdd) on its
 * --threshold-listen port. The TS module is a thin JSON-RPC 2.0
 * client; the daemon owns the protocol state (keygen results indexed
 * by group public-key hex) and runs the in-process CGGMP21 keygen +
 * sign protocols via luxfi/threshold/protocols/cmp.
 *
 * Wire surface (matches the rest of the bus):
 *
 *   cggmp21.keygen { threshold, participants } -> { publicKey, shares: [hex] }
 *   cggmp21.sign   { messageHex, pubKeyHex }   -> { signatureHex }
 *   cggmp21.verify { messageHex, signatureHex, pubKeyHex } -> { ok }
 *
 * Daemon URL is selected via defaultMpcdUrl() — MPCD_URL is the
 * canonical env var; THRESHOLD_DAEMON_URL is the back-compat alias.
 */

import {
  ThresholdSigner,
  KeygenOutput,
  POLICY_ID,
} from './ThresholdSigner';
import { RpcClient, RpcTransport, hex, unhex, defaultMpcdTransport } from './rpc';

export interface Cggmp21Config {
  /** Optional explicit transport (used by tests). Defaults to defaultMpcdTransport(). */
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
