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
 * Resolve `MPC_SCHEME` from env (default 'ecdsa'). Throws on unknown
 * value rather than silently falling back, per Lux PHILOSOPHY: explicit
 * errors at boundaries.
 */
export function resolveSchemeFromEnv(env: NodeJS.ProcessEnv = process.env): SchemeName {
  const raw = (env.MPC_SCHEME ?? 'ecdsa').toLowerCase().trim();
  if (!isSchemeName(raw)) {
    throw new Error(
      `MPC_SCHEME='${raw}' is not one of: ${VALID_SCHEMES.join(', ')}`,
    );
  }
  return raw;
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
