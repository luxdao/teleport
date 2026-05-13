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
 * The PQ schemes — the only schemes admissible under
 * `LUX_PROFILE=quasar-strict-pq`. Symmetric refusal: a deployment that
 * declares classical-compat MUST NOT silently pick up a PQ scheme,
 * because operators rely on the profile to predict the wire format.
 */
const PQ_SCHEMES: ReadonlySet<SchemeName> = new Set([
  'pulsar',
  'corona',
  'double-lattice',
]);

/**
 * Resolve `LUX_PROFILE` (required) and optional `MPC_SCHEME`.
 *
 * Fail-closed contract — there is no implicit default:
 *
 *   1. `LUX_PROFILE` MUST be set. If unset, throw. There is no longer
 *      a "silent ECDSA" fallback (Red HIGH #4: missing env config used
 *      to mean classical signing on a strict-PQ deployment).
 *   2. `LUX_PROFILE=quasar-strict-pq`:
 *        - default scheme: `double-lattice`
 *        - explicit `MPC_SCHEME` must be in `{pulsar, corona, double-lattice}`
 *      A classical `MPC_SCHEME` (ecdsa/cggmp21/frost) under strict-PQ
 *      throws — the existing rule.
 *   3. `LUX_PROFILE=classical-compat`:
 *        - default scheme: `ecdsa`
 *        - explicit `MPC_SCHEME` must be classical (ecdsa/cggmp21/frost).
 *      A PQ `MPC_SCHEME` (pulsar/corona/double-lattice) under
 *      classical-compat throws — symmetric to the strict-PQ rule.
 *   4. `LUX_PROFILE=hybrid`:
 *        - any valid `MPC_SCHEME` accepted.
 *        - default scheme: `ecdsa` (back-compat with deployments that
 *          set LUX_PROFILE=hybrid + omit MPC_SCHEME).
 *        - the chosen scheme is logged at WARN so deployments auditing
 *          their wire format can detect the choice.
 *
 * Throws on any unknown / invalid value rather than silently falling
 * back, per Lux PHILOSOPHY: explicit errors at boundaries.
 */
export function resolveSchemeFromEnv(env: NodeJS.ProcessEnv = process.env): SchemeName {
  const rawProfile = env.LUX_PROFILE?.toLowerCase().trim();
  const rawScheme = env.MPC_SCHEME?.toLowerCase().trim();

  if (!rawProfile) {
    throw new Error(
      "LUX_PROFILE must be set: quasar-strict-pq | classical-compat | hybrid. " +
        "There is no implicit default — the profile chooses the on-the-wire " +
        "signature scheme and the on-chain admissibility gate; an unset " +
        "profile used to mean silent ECDSA, which downgraded strict-PQ " +
        "deployments. Set LUX_PROFILE explicitly.",
    );
  }
  if (!isLuxProfile(rawProfile)) {
    throw new Error(
      `LUX_PROFILE='${rawProfile}' is not one of: ${VALID_PROFILES.join(', ')}`,
    );
  }

  // Validate MPC_SCHEME (if set) eagerly so we don't pick up profile
  // defaults while a bad MPC_SCHEME hides in the env.
  if (rawScheme !== undefined && !isSchemeName(rawScheme)) {
    throw new Error(
      `MPC_SCHEME='${rawScheme}' is not one of: ${VALID_SCHEMES.join(', ')}`,
    );
  }
  const scheme: SchemeName | undefined = rawScheme as SchemeName | undefined;

  if (rawProfile === 'quasar-strict-pq') {
    if (scheme === undefined) return 'double-lattice';
    if (!PQ_SCHEMES.has(scheme)) {
      throw new Error(
        `LUX_PROFILE='quasar-strict-pq' incompatible with MPC_SCHEME='${scheme}'. ` +
          `Use one of: pulsar, corona, double-lattice (or unset MPC_SCHEME for default 'double-lattice').`,
      );
    }
    return scheme;
  }

  if (rawProfile === 'classical-compat') {
    if (scheme === undefined) return 'ecdsa';
    if (PQ_SCHEMES.has(scheme)) {
      throw new Error(
        `LUX_PROFILE='classical-compat' incompatible with MPC_SCHEME='${scheme}'. ` +
          `Use one of: ecdsa, cggmp21, frost (or unset MPC_SCHEME for default 'ecdsa'). ` +
          `If you want a PQ scheme, set LUX_PROFILE=quasar-strict-pq or LUX_PROFILE=hybrid.`,
      );
    }
    return scheme;
  }

  // rawProfile === 'hybrid'. Permissive on scheme by design — hybrid is
  // "classical + PQ in parallel" and any single scheme is admissible.
  // Log at WARN so deployment audits can pin down the actual wire format.
  const chosen: SchemeName = scheme ?? 'ecdsa';
  // eslint-disable-next-line no-console
  console.warn(
    `[lux-profile] LUX_PROFILE=hybrid: MPC scheme='${chosen}'. ` +
      `Hybrid permits any scheme; audit your deployment if you expected a specific one.`,
  );
  return chosen;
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
