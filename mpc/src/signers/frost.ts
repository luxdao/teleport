/**
 * FROST threshold Schnorr signer (RFC 9591).
 *
 * Real implementation backed by @noble/curves@^2.2 secp256k1_FROST.
 * Coordinator-mode: this module runs the full t-of-n flow in-process
 * (trustedDealer keygen by default), suitable for single-host MPC
 * configurations and for use as the local participant in a real
 * multi-party deployment.
 *
 * Wire format: 65 bytes (compressed group commitment R || scalar z),
 * per noble's Signature.encode for secp256k1_FROST.
 */

import { secp256k1_FROST } from '@noble/curves/secp256k1.js';
import {
  ThresholdSigner,
  KeygenOutput,
  POLICY_ID,
} from './ThresholdSigner';

export interface FrostConfig {
  threshold: number;
  participants: number;
  /** Optional pre-existing dealer output to skip in-process keygen. */
  dealerOutput?: ReturnType<typeof secp256k1_FROST.trustedDealer>;
  /** Identifiers (32-byte hex) of signers participating in sign(). */
  signerIds?: string[];
}

export class FrostSigner implements ThresholdSigner {
  readonly scheme = 'frost' as const;
  readonly policyId = POLICY_ID.frost;

  private dealer!: ReturnType<typeof secp256k1_FROST.trustedDealer>;
  private signerIds!: string[];

  constructor(private readonly cfg: FrostConfig) {
    if (cfg.threshold < 1 || cfg.participants < cfg.threshold) {
      throw new Error('frost: invalid threshold/participants');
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

  /** 33-byte (or scheme-native) group public key, == dealer.public.commitments[0]. */
  publicKey(): Uint8Array {
    return this.dealer.public.commitments[0] as Uint8Array;
  }

  async sign(message: Uint8Array): Promise<Uint8Array> {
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
    const pk = pubKey ?? this.publicKey();
    try {
      return secp256k1_FROST.verify(signature, message, pk);
    } catch {
      return false;
    }
  }

  async keygenInit(params: { threshold: number; participants: number }): Promise<void> {
    this.dealer = secp256k1_FROST.trustedDealer({
      min: params.threshold,
      max: params.participants,
    });
    this.signerIds = Array.from({ length: params.threshold }, (_, i) =>
      ((i + 1) | 0).toString(16).padStart(64, '0'),
    );
  }
  async keygenRound(): Promise<Uint8Array[]> {
    // Trusted-dealer flow has no rounds; full DKG via secp256k1_FROST.DKG
    // is exposed separately by callers that need it.
    return [];
  }
  async keygenFinish(): Promise<KeygenOutput> {
    return {
      publicKey: this.publicKey(),
      shares: Object.values(this.dealer.secretShares).map(
        (s: { signingShare: Uint8Array }) => s.signingShare,
      ),
    };
  }
}
