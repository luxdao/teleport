/**
 * pqSigner — ML-DSA-65 signing path for the Teleport API.
 *
 * Mirrors the wallet-side `PQAccount` / `signTx` shape from
 * `@luxfi/wallet` (`pkgs/wallet/src/features/wallet/pq/pqAccount.ts`,
 * v1.0.11 onwards). The on-the-wire signing-bytes layout is fixed by
 * the Go side (`github.com/luxfi/sdk/wallet/account`) and the wallet
 * pkg pins the cSHAKE customization strings. This module imports those
 * exact constants so a wire-incompatible regression on either side
 * will fail the KAT in `pqSigner.test.ts`.
 *
 * Decomplected: ECDSA path stays in `bridge.ts` untouched. This module
 * is opt-in behind `STRICT_PQ=1` env var. The wallet pkg deliberately
 * does NOT ship an ML-DSA implementation in the browser bundle, so we
 * accept a pluggable `MLDSAProvider` (the wallet's own interface).
 *
 * @see ~/work/lux/wallet/pkgs/wallet/src/features/wallet/pq/pqAccount.ts
 * @see ~/work/lux/papers/pq/pq.tex
 */

import { cshake256 } from '@noble/hashes/sha3-addons';

// ─── Pinned cSHAKE customization strings ──────────────────────────
// MUST be byte-identical to `@luxfi/wallet`'s pqAccount module. The
// values are reproduced here (NOT re-derived) because importing from
// `@luxfi/wallet/src/features/wallet/pq` would pull in the wallet
// package's React Native dep graph. The KAT in `pqSigner.test.ts`
// asserts equality with `@luxfi/wallet`'s exported constants — if the
// wallet pkg ever rolls the V1 strings forward, the KAT fails and
// this file must be updated in lock-step.
export const CSHAKE_CUSTOMIZATION_TX = 'LUX/WALLET/TX/V1';
export const CSHAKE_CUSTOMIZATION_ACCOUNT_ID = 'LUX/WALLET/ACCOUNT_ID/V1';
export const ACCOUNT_ID_SIZE = 48;
const ACCOUNT_ID_LABEL = 'LUX_ACCOUNT_V1';

// ─── Scheme byte (mirrors WalletSchemeID) ─────────────────────────
export const WALLET_SCHEME_MLDSA65 = 0x42;

// ─── PQAccount shape (subset used by the signer) ──────────────────
export interface PQAccount {
  schemeID: number;        // expected WALLET_SCHEME_MLDSA65 in production
  publicKey: Uint8Array;   // packed FIPS 204 public key
  privateKey?: Uint8Array; // packed FIPS 204 private key (signer only)
}

/**
 * MLDSAProvider is the minimal capability the api supplies for the PQ
 * path. A concrete provider would wrap @noble/post-quantum's mlDsa65
 * or call out to the MPC daemon. Mirrors the wallet pkg's interface
 * so a wallet-built signer is plug-compatible.
 */
export interface MLDSAProvider {
  readonly schemeID: number;
  readonly signatureSize: number;
  sign(privateKey: Uint8Array, digest: Uint8Array): Uint8Array;
}

// ─── Outbound envelope bytes the api signs ────────────────────────
/**
 * SigningEnvelope is the canonical bytes payload the api signs on
 * behalf of the validator set. The layout MUST be reproducible byte-
 * for-byte by the Go side; we therefore build it from primitive
 * fields and serialize ourselves rather than relying on JSON.
 *
 * Layout (network-byte-order):
 *   u32be(burnChainID) || u32be(claimChainID) || u64be(nonce) ||
 *   pad32(token) || pad32(recipient) || pad32(amountBE)
 *
 * Total: 4 + 4 + 8 + 32 + 32 + 32 = 112 bytes.
 *
 * The signing digest is `cshake256(envelope, "LUX/WALLET/TX/V1",
 * LUX_ACCOUNT_V1, 48)` — same primitive the wallet pkg uses for tx
 * authorization, with a 48-byte digest matching `ACCOUNT_ID_SIZE`.
 */
export interface SigningEnvelope {
  burnChainID: number;
  claimChainID: number;
  nonce: bigint;
  token: string;     // 0x-prefixed 20-byte hex
  recipient: string; // 0x-prefixed 20-byte hex
  amount: bigint;
}

function u32be(v: number): Uint8Array {
  if (!Number.isInteger(v) || v < 0 || v >= 2 ** 32) {
    throw new Error(`pqSigner: u32 ${v} out of range`);
  }
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, v, false);
  return b;
}

function u64be(v: bigint): Uint8Array {
  if (v < 0n || v >= 1n << 64n) {
    throw new Error(`pqSigner: u64 ${v} out of range`);
  }
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, v, false);
  return b;
}

function pad32Hex(hex: string): Uint8Array {
  if (!/^0x[0-9a-fA-F]+$/.test(hex)) {
    throw new Error(`pqSigner: bad hex ${hex}`);
  }
  const raw = hex.slice(2);
  if (raw.length > 64) {
    throw new Error(`pqSigner: hex ${hex} exceeds 32 bytes`);
  }
  const padded = raw.padStart(64, '0');
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    out[i] = parseInt(padded.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function pad32Big(v: bigint): Uint8Array {
  if (v < 0n || v >= 1n << 256n) {
    throw new Error(`pqSigner: u256 ${v} out of range`);
  }
  let hex = v.toString(16);
  if (hex.length % 2) hex = '0' + hex;
  if (hex.length > 64) throw new Error(`pqSigner: u256 ${v} too large`);
  return pad32Hex('0x' + hex);
}

/**
 * Serialize a SigningEnvelope to its canonical 112-byte payload. Pure
 * function; same input → same output. The byte layout is the contract
 * with the Go side.
 */
export function serializeEnvelope(env: SigningEnvelope): Uint8Array {
  const parts = [
    u32be(env.burnChainID),
    u32be(env.claimChainID),
    u64be(env.nonce),
    pad32Hex(env.token),
    pad32Hex(env.recipient),
    pad32Big(env.amount),
  ];
  const total = parts.reduce((s, p) => s + p.length, 0);
  if (total !== 112) {
    throw new Error(`pqSigner: envelope length ${total} != 112`);
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

/**
 * Compute the 48-byte signing digest for an envelope. Identical to
 * the digest the wallet's `signTx` would compute for the same bytes:
 *   cshake256(envelope_bytes, N="LUX_ACCOUNT_V1", S="LUX/WALLET/TX/V1",
 *             dkLen=48).
 */
export function envelopeDigest(env: SigningEnvelope): Uint8Array {
  return cshake256(serializeEnvelope(env), {
    NISTfn: ACCOUNT_ID_LABEL,
    personalization: CSHAKE_CUSTOMIZATION_TX,
    dkLen: ACCOUNT_ID_SIZE,
  });
}

/**
 * Sign a SigningEnvelope with an ML-DSA-65 PQAccount. Returns the
 * raw packed FIPS-204 signature bytes. The caller is responsible for
 * binding the signature to the on-chain claim (typically by including
 * `envelopeDigest(env)` as a public input of any subsequent proof).
 *
 * Throws if the account scheme is not MLDSA65 or the provider doesn't
 * match.
 */
export function signEnvelope(
  account: PQAccount,
  env: SigningEnvelope,
  provider: MLDSAProvider,
): Uint8Array {
  if (!account) throw new Error('pqSigner: account required');
  if (!provider) throw new Error('pqSigner: provider required');
  if (account.schemeID !== WALLET_SCHEME_MLDSA65) {
    throw new Error(
      `pqSigner: account scheme 0x${account.schemeID.toString(16)} is not MLDSA65 (0x42)`,
    );
  }
  if (provider.schemeID !== WALLET_SCHEME_MLDSA65) {
    throw new Error(
      `pqSigner: provider scheme 0x${provider.schemeID.toString(16)} is not MLDSA65 (0x42)`,
    );
  }
  if (!account.privateKey || account.privateKey.length === 0) {
    throw new Error('pqSigner: account.privateKey missing');
  }

  const digest = envelopeDigest(env);
  const sig = provider.sign(account.privateKey, digest);
  if (sig.length === 0) {
    throw new Error('pqSigner: provider returned empty signature');
  }
  return sig;
}

// ─── Profile gate ─────────────────────────────────────────────────
/**
 * isStrictPQ returns true when the api should sign envelopes with the
 * PQ path. Reads `LUX_PROFILE` (preferred) then falls back to the
 * legacy `STRICT_PQ` env var with a one-time deprecation warning so
 * existing deployments don't break.
 *
 * Precedence:
 *   1. LUX_PROFILE=quasar-strict-pq → true
 *      LUX_PROFILE=classical-compat → false
 *      LUX_PROFILE=hybrid           → false (reserved; PQ path off
 *                                     until on-chain gate accepts hybrid)
 *   2. STRICT_PQ=1|true|on (legacy) → true + deprecation warning
 *   3. Neither set                   → false (classical-compat default)
 *
 * Mirrors the on-chain `StrictPQProfileGate.PROFILE_QUASAR_STRICT_PQ`
 * flag — when the bridge is configured strict-PQ on-chain, the api
 * MUST report strict-PQ here or signed envelopes will be refused by
 * the verifier.
 */
let warnedDeprecatedStrictPQ = false;

export function isStrictPQ(env: NodeJS.ProcessEnv = process.env): boolean {
  const profile = env.LUX_PROFILE?.toLowerCase().trim();
  if (profile) {
    if (profile === 'quasar-strict-pq') return true;
    if (profile === 'classical-compat' || profile === 'hybrid') return false;
    throw new Error(
      `LUX_PROFILE='${profile}' is not one of: quasar-strict-pq, classical-compat, hybrid`,
    );
  }

  const v = env.STRICT_PQ;
  if (v === undefined) return false;
  const on = v === '1' || v.toLowerCase() === 'true' || v.toLowerCase() === 'on';
  if (on && !warnedDeprecatedStrictPQ) {
    warnedDeprecatedStrictPQ = true;
    // eslint-disable-next-line no-console
    console.warn(
      "[lux-profile] STRICT_PQ is deprecated. " +
        "Set LUX_PROFILE=quasar-strict-pq instead. " +
        "Legacy STRICT_PQ still honored for back-compat.",
    );
  }
  return on;
}

/**
 * Reset the deprecation-warning latch. Test-only. Lets pqSigner.test.ts
 * exercise the warn-fires path deterministically.
 */
export function _resetStrictPQDeprecationWarning(): void {
  warnedDeprecatedStrictPQ = false;
}
