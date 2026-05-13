/**
 * FROST threshold Schnorr signer (RFC 9591).
 *
 * Two transports, both real:
 *
 *   - Default: @noble/curves@^2.2 secp256k1_FROST in-process. Fast,
 *     no IPC. Used for the coordinator-mode single-host case.
 *   - Daemon: when MPCD_URL (or THRESHOLD_DAEMON_URL back-compat alias)
 *     is set — or cfg.transport is passed — routes keygen/sign/verify
 *     through luxfi/mpc's production daemon `mpcd`, which embeds the
 *     threshold dispatcher (luxfi/threshold/pkg/thresholdd). The
 *     dispatcher drives protocols/frost's round-based protocol
 *     end-to-end. Wire format: hex-encoded signature compatible with
 *     protocols/frost/sign Signature.MarshalBinary.
 *
 * The default in-process path is the canonical one for back-compat;
 * the daemon path exists so byte-equal cross-validation tests can run
 * against the Go primitive.
 */

import { secp256k1_FROST } from '@noble/curves/secp256k1.js';
import {
  ThresholdSigner,
  KeygenOutput,
  POLICY_ID,
} from './ThresholdSigner';
import { RpcClient, RpcTransport, hex, unhex } from './rpc';

export interface FrostConfig {
  threshold: number;
  participants: number;
  /** Optional pre-existing dealer output to skip in-process keygen. */
  dealerOutput?: ReturnType<typeof secp256k1_FROST.trustedDealer>;
  /** Identifiers (32-byte hex) of signers participating in sign(). */
  signerIds?: string[];
  /**
   * Route through mpcd's embedded threshold dispatcher instead of
   * running the in-process noble flow. When set, the signer is a
   * JSON-RPC client and `threshold`/`participants` are forwarded.
   */
  transport?: RpcTransport;
}

// Opt-in env transport. Returns a transport ONLY when the operator
// explicitly opts in via env (MPCD_URL or THRESHOLD_DAEMON_URL); a bare
// constructor with no env and no cfg.transport keeps the local noble
// path so back-compat callers don't suddenly need a daemon running.
function envTransport(): RpcTransport | undefined {
  const url = process.env.MPCD_URL ?? process.env.THRESHOLD_DAEMON_URL;
  if (!url) return undefined;
  return { kind: 'http', url };
}

export class FrostSigner implements ThresholdSigner {
  readonly scheme = 'frost' as const;
  readonly policyId = POLICY_ID.frost;

  // In-process noble path
  private dealer!: ReturnType<typeof secp256k1_FROST.trustedDealer>;
  private signerIds!: string[];

  // Daemon path (set when transport / env var is supplied)
  private rpc?: RpcClient;
  private boundPk?: Uint8Array;
  private lastShares?: Uint8Array[];

  constructor(private readonly cfg: FrostConfig) {
    if (cfg.threshold < 1 || cfg.participants < cfg.threshold) {
      throw new Error('frost: invalid threshold/participants');
    }
    const transport = cfg.transport ?? envTransport();
    if (transport) {
      this.rpc = new RpcClient(transport);
      return;
    }
    this.dealer =
      cfg.dealerOutput ??
      secp256k1_FROST.trustedDealer({
        min: cfg.threshold,
        max: cfg.participants,
      });
    // Default: first `threshold` ids 0x..01, 0x..02, ...
    this.signerIds =
      cfg.signerIds ??
      Array.from({ length: cfg.threshold }, (_, i) =>
        ((i + 1) | 0).toString(16).padStart(64, '0'),
      );
  }

  /** 33-byte (or scheme-native) group public key. */
  publicKey(): Uint8Array {
    if (this.rpc) {
      if (!this.boundPk) throw new Error('frost: no key (daemon) — call keygenInit first');
      return this.boundPk;
    }
    return this.dealer.public.commitments[0] as Uint8Array;
  }

  async sign(message: Uint8Array): Promise<Uint8Array> {
    if (this.rpc) {
      if (!this.boundPk) throw new Error('frost: no key (daemon) — call keygenInit first');
      const r = await this.rpc.call<{ signatureHex: string }>('frost.sign', {
        messageHex: hex(message),
        pubKeyHex: hex(this.boundPk),
      });
      return unhex(r.signatureHex);
    }
    const F = secp256k1_FROST;
    const participants = this.signerIds.map((id) => {
      const c = F.commit(this.dealer.secretShares[id]);
      return { id, nonces: c.nonces, commitment: c.commitments };
    });
    const commitmentList = participants.map((p) => p.commitment);
    const sigShares: Record<string, Uint8Array> = {};
    for (const p of participants) {
      sigShares[p.id] = F.signShare(
        this.dealer.secretShares[p.id],
        this.dealer.public,
        p.nonces,
        commitmentList,
        message,
      );
    }
    return F.aggregate(this.dealer.public, commitmentList, message, sigShares);
  }

  async verify(
    message: Uint8Array,
    signature: Uint8Array,
    pubKey?: Uint8Array,
  ): Promise<boolean> {
    if (this.rpc) {
      const pk = pubKey ?? this.boundPk;
      if (!pk) throw new Error('frost verify: pubKey required');
      const r = await this.rpc.call<{ ok: boolean }>('frost.verify', {
        messageHex: hex(message),
        signatureHex: hex(signature),
        pubKeyHex: hex(pk),
      });
      return !!r.ok;
    }
    const pk = pubKey ?? this.publicKey();
    try {
      return secp256k1_FROST.verify(signature, message, pk);
    } catch {
      return false;
    }
  }

  async keygenInit(params: { threshold: number; participants: number }): Promise<void> {
    if (this.rpc) {
      const r = await this.rpc.call<{ publicKey: string; shares: string[] }>(
        'frost.keygen',
        params,
      );
      this.boundPk = unhex(r.publicKey);
      this.lastShares = r.shares.map(unhex);
      return;
    }
    this.dealer = secp256k1_FROST.trustedDealer({
      min: params.threshold,
      max: params.participants,
    });
    this.signerIds = Array.from({ length: params.threshold }, (_, i) =>
      ((i + 1) | 0).toString(16).padStart(64, '0'),
    );
  }
  async keygenRound(): Promise<Uint8Array[]> {
    return [];
  }
  async keygenFinish(): Promise<KeygenOutput> {
    if (this.rpc) {
      if (!this.boundPk) throw new Error('frost: no key (daemon) — call keygenInit first');
      return { publicKey: this.boundPk, shares: this.lastShares ?? [] };
    }
    return {
      publicKey: this.publicKey(),
      shares: Object.values(this.dealer.secretShares).map(
        (s: { signingShare: Uint8Array }) => s.signingShare,
      ),
    };
  }
}
