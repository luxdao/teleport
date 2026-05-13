/**
 * Pulsar (M-LWE / FIPS 204 threshold) signer.
 *
 * Pulsar lives in github.com/luxfi/pulsar (Go). It currently ships
 * vector generators + KAT oracles (ref/go/cmd/genkat,
 * cmd/sign_oracle equivalent in corona), but no production JSON-RPC
 * daemon. This TS module is the canonical wire client: it expects a
 * pulsar daemon exposing the following JSON-RPC 2.0 methods:
 *
 *   pulsar.keygen   { threshold, participants }
 *                   -> { publicKey, shares: [hex...] }
 *   pulsar.sign     { messageHex, pubKeyHex }
 *                   -> { signatureHex }
 *   pulsar.verify   { messageHex, signatureHex, pubKeyHex }
 *                   -> { ok: boolean }
 *
 * Follow-up: pulsar/cmd/pulsard (or similar) needs to expose this
 * surface. Until then, tests use the inproc transport with a
 * mock daemon to assert the wire format is correct.
 */

import {
  ThresholdSigner,
  KeygenOutput,
  POLICY_ID,
} from './ThresholdSigner';
import { RpcClient, RpcTransport, hex, unhex } from './rpc';

export interface PulsarConfig {
  transport: RpcTransport;
  /** Bound group public key (lattice — variable length, depends on params). */
  publicKey?: Uint8Array;
}

export class PulsarSigner implements ThresholdSigner {
  readonly scheme = 'pulsar' as const;
  readonly policyId = POLICY_ID.pulsar;
  private rpc: RpcClient;
  private boundPk?: Uint8Array;

  constructor(cfg: PulsarConfig) {
    this.rpc = new RpcClient(cfg.transport);
    this.boundPk = cfg.publicKey;
  }

  async sign(message: Uint8Array): Promise<Uint8Array> {
    if (!this.boundPk) {
      throw new Error('pulsar: no publicKey bound — run keygenFinish first');
    }
    const r = await this.rpc.call<{ signatureHex: string }>('pulsar.sign', {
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
    if (!pk) throw new Error('pulsar verify: pubKey required');
    const r = await this.rpc.call<{ ok: boolean }>('pulsar.verify', {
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
      'pulsar.keygen',
      params,
    );
    this.boundPk = unhex(r.publicKey);
    this.lastShares = r.shares.map(unhex);
  }
  async keygenRound(): Promise<Uint8Array[]> {
    // Single-shot keygen via daemon — no per-round transcripts surfaced here.
    return [];
  }
  async keygenFinish(): Promise<KeygenOutput> {
    if (!this.boundPk) throw new Error('pulsar: no key — call keygenInit first');
    return { publicKey: this.boundPk, shares: this.lastShares ?? [] };
  }

  private lastShares?: Uint8Array[];
}
