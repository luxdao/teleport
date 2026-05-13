/**
 * Pulsar (M-LWE / FIPS 204 threshold) signer.
 *
 * Pulsar is wired through luxfi/mpc's production daemon `mpcd`, which
 * embeds the threshold dispatcher (luxfi/threshold/pkg/thresholdd) on
 * its --threshold-listen port. The dispatcher binds the Pulsar kernel
 * (luxfi/corona/threshold) into a JSON-RPC 2.0 surface shared with the
 * other five threshold schemes; default endpoint is 127.0.0.1:7300
 * (process-local IPC).
 *
 * Methods (matched by daemon's pulsarScheme):
 *
 *   pulsar.keygen   { threshold, participants }
 *                   -> { publicKey, shares: [hex...] }
 *   pulsar.sign     { messageHex, pubKeyHex }
 *                   -> { signatureHex }
 *   pulsar.verify   { messageHex, signatureHex, pubKeyHex }
 *                   -> { ok: boolean }
 *
 * Tests inject an inproc transport to mock the daemon and lock the
 * wire format; production callers omit the transport and pick up the
 * MPCD_URL env var (THRESHOLD_DAEMON_URL is the back-compat alias).
 */

import {
  ThresholdSigner,
  KeygenOutput,
  POLICY_ID,
} from './ThresholdSigner';
import { RpcClient, RpcTransport, hex, unhex, defaultMpcdTransport } from './rpc';

export interface PulsarConfig {
  /** Optional explicit transport. Defaults to defaultMpcdTransport(). */
  transport?: RpcTransport;
  /** Bound group public key (lattice — variable length, depends on params). */
  publicKey?: Uint8Array;
}

export class PulsarSigner implements ThresholdSigner {
  readonly scheme = 'pulsar' as const;
  readonly policyId = POLICY_ID.pulsar;
  private rpc: RpcClient;
  private boundPk?: Uint8Array;

  constructor(cfg: PulsarConfig = {}) {
    this.rpc = new RpcClient(cfg.transport ?? defaultMpcdTransport());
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
