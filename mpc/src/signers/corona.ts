/**
 * Corona (R-LWE / Ringtail threshold) signer.
 *
 * Corona lives in github.com/luxfi/corona (Go). It ships per-round
 * oracles under cmd/sign_oracle, cmd/dkg_oracle, etc., suitable for
 * vector generation. A long-running JSON-RPC daemon does NOT yet exist;
 * this TS module is the canonical client and defines the wire surface
 * a daemon must expose:
 *
 *   corona.keygen   { threshold, participants }
 *                   -> { publicKey, shares: [hex...] }
 *   corona.sign     { messageHex, pubKeyHex }
 *                   -> { signatureHex }
 *   corona.verify   { messageHex, signatureHex, pubKeyHex }
 *                   -> { ok: boolean }
 *
 * Follow-up: corona/cmd/coronad (or similar) needs to expose this
 * surface. Tests run against an inproc mock daemon to lock the wire
 * format.
 */

import {
  ThresholdSigner,
  KeygenOutput,
  POLICY_ID,
} from './ThresholdSigner';
import { RpcClient, RpcTransport, hex, unhex } from './rpc';

export interface CoronaConfig {
  transport: RpcTransport;
  publicKey?: Uint8Array;
}

export class CoronaSigner implements ThresholdSigner {
  readonly scheme = 'corona' as const;
  readonly policyId = POLICY_ID.corona;
  private rpc: RpcClient;
  private boundPk?: Uint8Array;
  private lastShares?: Uint8Array[];

  constructor(cfg: CoronaConfig) {
    this.rpc = new RpcClient(cfg.transport);
    this.boundPk = cfg.publicKey;
  }

  async sign(message: Uint8Array): Promise<Uint8Array> {
    if (!this.boundPk) {
      throw new Error('corona: no publicKey bound — run keygenFinish first');
    }
    const r = await this.rpc.call<{ signatureHex: string }>('corona.sign', {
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
    if (!pk) throw new Error('corona verify: pubKey required');
    const r = await this.rpc.call<{ ok: boolean }>('corona.verify', {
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
      'corona.keygen',
      params,
    );
    this.boundPk = unhex(r.publicKey);
    this.lastShares = r.shares.map(unhex);
  }
  async keygenRound(): Promise<Uint8Array[]> {
    return [];
  }
  async keygenFinish(): Promise<KeygenOutput> {
    if (!this.boundPk) throw new Error('corona: no key — call keygenInit first');
    return { publicKey: this.boundPk, shares: this.lastShares ?? [] };
  }
}
