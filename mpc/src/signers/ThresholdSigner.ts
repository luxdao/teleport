/**
 * Pluggable threshold-signer interface.
 *
 * All six schemes route through this interface so the Teleport bus can
 * drop in any of {ecdsa, cggmp21, frost, pulsar, corona, double-lattice}
 * without touching wire code. The scheme name is also exposed as a
 * policyId so on-chain verifiers (IVerifier / IP3QVerifier) and the
 * StrictPQ profile gate can reject schemes that are not allowed in the
 * active profile slot.
 *
 * Decomplected: the signer does the cryptographic work, the gate
 * decides admissibility. No braiding.
 */

export type SchemeName =
  | 'ecdsa'
  | 'cggmp21'
  | 'frost'
  | 'pulsar'
  | 'corona'
  | 'double-lattice';

export interface KeygenOutput {
  /** Group public key encoded per-scheme (e.g. 33-byte compressed sec for ecdsa/frost). */
  publicKey: Uint8Array;
  /** Per-party share material, opaque to callers. */
  shares: ReadonlyArray<Uint8Array>;
}

export interface ThresholdSigner {
  /** Identifier of the threshold scheme; routed at the bus layer. */
  readonly scheme: SchemeName;

  /**
   * Policy identifier consumed by StrictPQProfileGate.refuseUnderStrictPQ.
   * Classical schemes return their RFC name; lattice schemes return the
   * canonical Lux PQ profile string.
   *
   * Stable strings:
   *   ecdsa           -> "ECDSA-SECP256K1-GG18"
   *   cggmp21         -> "ECDSA-SECP256K1-CGGMP21"
   *   frost           -> "SCHNORR-SECP256K1-FROST-RFC9591"
   *   pulsar          -> "PULSAR-M-LWE-FIPS204T"
   *   corona          -> "CORONA-R-LWE-RINGTAIL"
   *   double-lattice  -> "DOUBLE-LATTICE-PULSAR+CORONA"
   */
  readonly policyId: string;

  /** Produce a threshold signature over `message`. */
  sign(message: Uint8Array): Promise<Uint8Array>;

  /** Verify a signature; uses `pubKey` if supplied, else the scheme's bound key. */
  verify(
    message: Uint8Array,
    signature: Uint8Array,
    pubKey?: Uint8Array,
  ): Promise<boolean>;

  /**
   * Distributed key generation hooks. Implementations that do not use
   * DKG (e.g. ecdsa via existing gg18 binary, where keygen is offline)
   * may throw 'unsupported' — callers are expected to use the scheme's
   * native keygen flow in that case.
   */
  keygenInit?(params: { threshold: number; participants: number }): Promise<void>;
  keygenRound?(round: number, incoming: ReadonlyArray<Uint8Array>): Promise<Uint8Array[]>;
  keygenFinish?(): Promise<KeygenOutput>;
}

// Canonical scheme strings live in @luxfi/pq-profile-ids-ts — single
// source of truth shared with the on-chain gate and the Go side.
import {
  SCHEME_ECDSA_GG18,
  SCHEME_ECDSA_CGGMP21,
  SCHEME_FROST_RFC9591,
  SCHEME_PULSAR_M_LWE,
  SCHEME_CORONA_R_LWE,
  SCHEME_DOUBLE_LATTICE,
} from '@luxfi/pq-profile-ids-ts';

/** Helper: scheme -> default policyId mapping (single source of truth). */
export const POLICY_ID: Record<SchemeName, string> = {
  ecdsa: SCHEME_ECDSA_GG18,
  cggmp21: SCHEME_ECDSA_CGGMP21,
  frost: SCHEME_FROST_RFC9591,
  pulsar: SCHEME_PULSAR_M_LWE,
  corona: SCHEME_CORONA_R_LWE,
  'double-lattice': SCHEME_DOUBLE_LATTICE,
};
