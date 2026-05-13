/**
 * Corona (R-LWE / Ringtail threshold) signer.
 *
 * Corona is wired through luxfi/mpc's production daemon `mpcd`, which
 * embeds the threshold dispatcher (luxfi/threshold/pkg/thresholdd) on
 * its --threshold-listen port. The dispatcher binds the Ringtail
 * kernel (luxfi/ringtail/threshold) into a JSON-RPC 2.0 surface
 * shared with pulsar / cggmp21 / frost / bls. Default endpoint is
 * 127.0.0.1:7300 (process-local IPC).
 *
 * Methods (matched by daemon's coronaScheme):
 *
 *   corona.keygen   { threshold, participants }
 *                   -> { publicKey, shares: [hex...] }
 *   corona.sign     { messageHex, pubKeyHex }
 *                   -> { signatureHex }
 *   corona.verify   { messageHex, signatureHex, pubKeyHex }
 *                   -> { ok: boolean }
 *
 * Tests inject an inproc transport to mock the daemon.
 */

import {
  ThresholdSigner,
  KeygenOutput,
  POLICY_ID,
} from './ThresholdSigner';
import { RpcClient, RpcTransport, hex, unhex, defaultMpcdTransport } from './rpc';

export interface CoronaConfig {
  /** Optional explicit transport. Defaults to defaultMpcdTransport(). */
  transport?: RpcTransport;
  publicKey?: Uint8Array;
}

export class CoronaSigner implements ThresholdSigner {
  readonly scheme = 'corona' as const;
  readonly policyId = POLICY_ID.corona;
  private rpc: RpcClient;
  private boundPk?: Uint8Array;
  private lastShares?: Uint8Array[];

  constructor(cfg: CoronaConfig = {}) {
    this.rpc = new RpcClient(cfg.transport ?? defaultMpcdTransport());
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
