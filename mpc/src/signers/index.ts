/**
 * Threshold-signer registry.
 *
 * Single place that maps MPC_SCHEME -> concrete signer. Caller passes
 * scheme name (or omits it to read process.env.MPC_SCHEME, default
 * 'ecdsa') plus scheme-specific config. Returned signer satisfies the
 * common ThresholdSigner interface and is consumed by the
 * teleporter.ts HTTP surface.
 *
 * Adding a new scheme = one file under signers/ + one case here.
 */

import path from 'path';
import {
  ThresholdSigner,
  SchemeName,
  POLICY_ID,
} from './ThresholdSigner';
import { EcdsaSigner, EcdsaConfig } from './ecdsa';
import { FrostSigner, FrostConfig } from './frost';
import { Cggmp21Signer, Cggmp21Config } from './cggmp21';
import { PulsarSigner, PulsarConfig } from './pulsar';
import { CoronaSigner, CoronaConfig } from './corona';
import { DoubleLatticeSigner, DoubleLatticeConfig } from './doubleLattice';

export type { ThresholdSigner, SchemeName };
export {
  POLICY_ID,
  EcdsaSigner,
  FrostSigner,
  Cggmp21Signer,
  PulsarSigner,
  CoronaSigner,
  DoubleLatticeSigner,
};

export type SignerConfig =
  | { scheme: 'ecdsa'; config: EcdsaConfig }
  | { scheme: 'cggmp21'; config: Cggmp21Config }
  | { scheme: 'frost'; config: FrostConfig }
  | { scheme: 'pulsar'; config: PulsarConfig }
  | { scheme: 'corona'; config: CoronaConfig }
  | { scheme: 'double-lattice'; config: DoubleLatticeConfig };

export const VALID_SCHEMES: ReadonlyArray<SchemeName> = [
  'ecdsa',
  'cggmp21',
  'frost',
  'pulsar',
  'corona',
  'double-lattice',
];

export function isSchemeName(s: string): s is SchemeName {
  return (VALID_SCHEMES as readonly string[]).includes(s);
}

/**
 * LUX_PROFILE — single env var that replaces the two-flag dance of
 * `STRICT_PQ=1` (api) + `MPC_SCHEME=double-lattice` (mpc). One source
 * of truth for "what end-to-end profile is this deployment running".
 *
 *   quasar-strict-pq   → PQ everywhere; MPC defaults to double-lattice.
 *   classical-compat   → ECDSA / GG18; MPC defaults to ecdsa.
 *   hybrid             → reserved; today behaves like classical-compat
 *                        for the MPC default and is rejected by the
 *                        on-chain gate.
 */
export type LuxProfile = 'quasar-strict-pq' | 'classical-compat' | 'hybrid';

const VALID_PROFILES: ReadonlyArray<LuxProfile> = [
  'quasar-strict-pq',
  'classical-compat',
  'hybrid',
];

function isLuxProfile(s: string): s is LuxProfile {
  return (VALID_PROFILES as readonly string[]).includes(s);
}

/**
 * Resolve `LUX_PROFILE` (preferred) then fall back to legacy
 * `MPC_SCHEME` (with a deprecation warning).
 *
 * Precedence:
 *   1. LUX_PROFILE set: derives default scheme (quasar-strict-pq →
 *      'double-lattice'; classical-compat / hybrid → 'ecdsa'). If
 *      MPC_SCHEME is ALSO set, it must be compatible with the profile
 *      (e.g. strict-PQ + classical scheme = explicit error). MPC_SCHEME
 *      otherwise overrides within the compatible set (e.g. strict-PQ +
 *      'pulsar' is fine).
 *   2. LUX_PROFILE unset, MPC_SCHEME set: legacy path, no warning.
 *   3. Neither set: default 'ecdsa'.
 *
 * Throws on unknown values rather than silently falling back, per Lux
 * PHILOSOPHY: explicit errors at boundaries.
 */
export function resolveSchemeFromEnv(env: NodeJS.ProcessEnv = process.env): SchemeName {
  const rawProfile = env.LUX_PROFILE?.toLowerCase().trim();
  const rawScheme = env.MPC_SCHEME?.toLowerCase().trim();

  if (rawProfile) {
    if (!isLuxProfile(rawProfile)) {
      throw new Error(
        `LUX_PROFILE='${rawProfile}' is not one of: ${VALID_PROFILES.join(', ')}`,
      );
    }
    const profileDefault: SchemeName =
      rawProfile === 'quasar-strict-pq' ? 'double-lattice' : 'ecdsa';

    if (!rawScheme) return profileDefault;

    if (!isSchemeName(rawScheme)) {
      throw new Error(
        `MPC_SCHEME='${rawScheme}' is not one of: ${VALID_SCHEMES.join(', ')}`,
      );
    }
    // Compatibility check: strict-PQ refuses classical schemes.
    if (rawProfile === 'quasar-strict-pq') {
      const pqOk = rawScheme === 'pulsar' || rawScheme === 'corona' || rawScheme === 'double-lattice';
      if (!pqOk) {
        throw new Error(
          `LUX_PROFILE='quasar-strict-pq' incompatible with MPC_SCHEME='${rawScheme}'. ` +
            `Use one of: pulsar, corona, double-lattice (or unset MPC_SCHEME for default 'double-lattice').`,
        );
      }
    }
    return rawScheme;
  }

  if (rawScheme !== undefined) {
    // eslint-disable-next-line no-console
    console.warn(
      "[lux-profile] MPC_SCHEME without LUX_PROFILE is deprecated. " +
        "Set LUX_PROFILE=quasar-strict-pq|classical-compat|hybrid instead. " +
        "Legacy MPC_SCHEME still honored for back-compat.",
    );
    if (!isSchemeName(rawScheme)) {
      throw new Error(
        `MPC_SCHEME='${rawScheme}' is not one of: ${VALID_SCHEMES.join(', ')}`,
      );
    }
    return rawScheme;
  }

  return 'ecdsa';
}

/**
 * Build a signer from a SignerConfig. The discriminator is the scheme
 * field; the compiler narrows config accordingly.
 */
export function getSigner(input: SignerConfig): ThresholdSigner {
  switch (input.scheme) {
    case 'ecdsa':
      return new EcdsaSigner(input.config);
    case 'cggmp21':
      return new Cggmp21Signer(input.config);
    case 'frost':
      return new FrostSigner(input.config);
    case 'pulsar':
      return new PulsarSigner(input.config);
    case 'corona':
      return new CoronaSigner(input.config);
    case 'double-lattice':
      return new DoubleLatticeSigner(input.config);
  }
}

/**
 * Construct a signer using process.env.MPC_SCHEME plus legacy ECDSA
 * settings already shipped with the teleporter (gg18 binary path,
 * signing manager URL, keystore filename). For non-default schemes
 * the caller must pass an explicit override via getSigner().
 *
 * This is the small back-compat shim that keeps the existing wire
 * format intact when MPC_SCHEME is unset or 'ecdsa'.
 */
export function defaultEcdsaSigner(opts: {
  signingManager: string;
  keyStore: string;
  cwd: string;
  binPath?: string;
  publicKey?: Uint8Array;
}): EcdsaSigner {
  return new EcdsaSigner({
    binPath: opts.binPath ?? path.join(opts.cwd, 'gg18_sign_client'),
    signingManager: opts.signingManager,
    keyStore: opts.keyStore,
    cwd: opts.cwd,
    publicKey: opts.publicKey,
  });
}
