/**
 * Double-lattice (Pulsar + Corona) threshold signer.
 *
 * Belt-and-braces post-quantum: both M-LWE (Pulsar / FIPS-204 family)
 * and R-LWE (Corona / Ringtail) sign the same message; both must
 * verify. The combined signature is the concatenation:
 *
 *   sig = u32_be(len(pulsar_sig)) || pulsar_sig || corona_sig
 *
 * The big-endian length prefix lets verifiers split unambiguously even
 * though both sub-signatures are variable-length lattice signatures.
 *
 * The combined public key is similarly:
 *
 *   pk = u32_be(len(pulsar_pk)) || pulsar_pk || corona_pk
 *
 * This is "composition over inheritance" — DoubleLatticeSigner does
 * not extend PulsarSigner or CoronaSigner, it owns one of each.
 */

import {
  ThresholdSigner,
  KeygenOutput,
  POLICY_ID,
} from './ThresholdSigner';
import { PulsarSigner, PulsarConfig } from './pulsar';
import { CoronaSigner, CoronaConfig } from './corona';

export interface DoubleLatticeConfig {
  pulsar: PulsarConfig;
  corona: CoronaConfig;
}

function u32be(n: number): Uint8Array {
  const b = new Uint8Array(4);
  b[0] = (n >>> 24) & 0xff;
  b[1] = (n >>> 16) & 0xff;
  b[2] = (n >>> 8) & 0xff;
  b[3] = n & 0xff;
  return b;
}
function readU32be(b: Uint8Array, off: number): number {
  return ((b[off] << 24) | (b[off + 1] << 16) | (b[off + 2] << 8) | b[off + 3]) >>> 0;
}
function concat(...parts: Uint8Array[]): Uint8Array {
  let n = 0;
  for (const p of parts) n += p.length;
  const out = new Uint8Array(n);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

export class DoubleLatticeSigner implements ThresholdSigner {
  readonly scheme = 'double-lattice' as const;
  readonly policyId = POLICY_ID['double-lattice'];

  readonly pulsar: PulsarSigner;
  readonly corona: CoronaSigner;

  constructor(cfg: DoubleLatticeConfig) {
    this.pulsar = new PulsarSigner(cfg.pulsar);
    this.corona = new CoronaSigner(cfg.corona);
  }

  async sign(message: Uint8Array): Promise<Uint8Array> {
    // Sign with both, independently. Both signatures cover the same message.
    const [ps, cs] = await Promise.all([
      this.pulsar.sign(message),
      this.corona.sign(message),
    ]);
    return concat(u32be(ps.length), ps, cs);
  }

  async verify(
    message: Uint8Array,
    signature: Uint8Array,
    pubKey?: Uint8Array,
  ): Promise<boolean> {
    if (signature.length < 4) return false;
    const pulsarLen = readU32be(signature, 0);
    if (signature.length < 4 + pulsarLen) return false;
    const pulsarSig = signature.subarray(4, 4 + pulsarLen);
    const coronaSig = signature.subarray(4 + pulsarLen);

    let pulsarPk: Uint8Array | undefined;
    let coronaPk: Uint8Array | undefined;
    if (pubKey) {
      if (pubKey.length < 4) return false;
      const plen = readU32be(pubKey, 0);
      if (pubKey.length < 4 + plen) return false;
      pulsarPk = pubKey.subarray(4, 4 + plen);
      coronaPk = pubKey.subarray(4 + plen);
    }
    const [p, c] = await Promise.all([
      this.pulsar.verify(message, pulsarSig, pulsarPk),
      this.corona.verify(message, coronaSig, coronaPk),
    ]);
    return p && c;
  }

  async keygenInit(params: {
    threshold: number;
    participants: number;
  }): Promise<void> {
    await this.pulsar.keygenInit(params);
    await this.corona.keygenInit(params);
  }
  async keygenRound(): Promise<Uint8Array[]> {
    return [];
  }
  async keygenFinish(): Promise<KeygenOutput> {
    const p = await this.pulsar.keygenFinish();
    const c = await this.corona.keygenFinish();
    const combinedPk = concat(u32be(p.publicKey.length), p.publicKey, c.publicKey);
    // Combine same-index shares with the same length-prefix layout.
    const n = Math.min(p.shares.length, c.shares.length);
    const shares: Uint8Array[] = [];
    for (let i = 0; i < n; i++) {
      shares.push(concat(u32be(p.shares[i].length), p.shares[i], c.shares[i]));
    }
    return { publicKey: combinedPk, shares };
  }
}
