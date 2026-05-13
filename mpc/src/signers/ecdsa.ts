/**
 * ECDSA threshold signer (existing GG18 flow).
 *
 * This is the legacy path. It is wire-byte-identical to the inline
 * signWithMPC() that previously lived in teleporter.ts: spawn gg18_sign_client
 * with (signingManager, keyStore, msgHash hex without 0x), parse stdout,
 * return 65-byte ethers ECDSA signature (r || s || v).
 *
 * Default scheme when MPC_SCHEME is unset.
 */

import { spawn, ChildProcess } from 'child_process';
import path from 'path';
import * as fs from 'fs';
import { ethers } from 'ethers';
import {
  ThresholdSigner,
  KeygenOutput,
  POLICY_ID,
} from './ThresholdSigner';

const HEX_REGEX = /^[0-9a-f]{64}$/i;
const MAX_RETRIES = 3;
const RETRY_BASE_DELAY_MS = 1000;
const MPC_TIMEOUT_MS = 60_000;

export interface EcdsaConfig {
  /** Path to the gg18_sign_client binary. */
  binPath: string;
  /** Signing-manager URL passed as arg[0]. */
  signingManager: string;
  /** KeyStore filename passed as arg[1]. */
  keyStore: string;
  /** Working directory for the spawned process. */
  cwd: string;
  /** Optional 33-byte compressed public key for verify(). */
  publicKey?: Uint8Array;
}

export class EcdsaSigner implements ThresholdSigner {
  readonly scheme = 'ecdsa' as const;
  readonly policyId = POLICY_ID.ecdsa;
  private readonly active = new Map<string, ChildProcess>();

  constructor(private readonly cfg: EcdsaConfig) {
    if (!fs.existsSync(cfg.binPath)) {
      // We do not fail constructor — runtime sign() will surface the error.
      // This lets tests instantiate without the binary present.
    }
  }

  async sign(message: Uint8Array): Promise<Uint8Array> {
    if (message.length !== 32) {
      throw new Error(`ECDSA expects 32-byte digest, got ${message.length}`);
    }
    const digest = '0x' + Buffer.from(message).toString('hex');
    const sigHex = await this.signWithGG18(digest, 0);
    // sigHex is 0x-prefixed 65-byte r||s||v as in legacy path.
    return ethers.getBytes(sigHex);
  }

  async verify(
    message: Uint8Array,
    signature: Uint8Array,
    pubKey?: Uint8Array,
  ): Promise<boolean> {
    if (message.length !== 32) return false;
    const pk = pubKey ?? this.cfg.publicKey;
    if (!pk) throw new Error('ecdsa verify: pubKey required');
    try {
      // ecrecover-style verify via ethers: recover address from sig and digest,
      // compare to the address derived from the supplied compressed public key.
      const sigHex = ethers.hexlify(signature);
      const digestHex = ethers.hexlify(message);
      const recovered = ethers.recoverAddress(digestHex, sigHex);
      const expected = ethers.computeAddress(ethers.hexlify(pk));
      return recovered.toLowerCase() === expected.toLowerCase();
    } catch {
      return false;
    }
  }

  async keygenInit(): Promise<void> {
    throw new Error('ecdsa: keygen runs offline via gg18 — not exposed here');
  }
  async keygenRound(): Promise<Uint8Array[]> {
    throw new Error('ecdsa: keygen runs offline via gg18 — not exposed here');
  }
  async keygenFinish(): Promise<KeygenOutput> {
    throw new Error('ecdsa: keygen runs offline via gg18 — not exposed here');
  }

  /** Internal: original gg18 spawn flow, preserved byte-identical. */
  private signWithGG18(digest: string, attempt: number): Promise<string> {
    const msgHash = digest.slice(2);
    if (!HEX_REGEX.test(msgHash)) {
      return Promise.reject(new Error('Invalid message hash format'));
    }
    return new Promise((resolve, reject) => {
      const procId = `${msgHash}_${attempt}`;
      const proc = spawn(
        this.cfg.binPath,
        [this.cfg.signingManager, this.cfg.keyStore, msgHash],
        { timeout: MPC_TIMEOUT_MS, cwd: this.cfg.cwd },
      );
      this.active.set(procId, proc);

      let stdout = '';
      let stderr = '';
      let done = false;
      const cleanup = () => {
        this.active.delete(procId);
        done = true;
      };
      const tid = setTimeout(() => {
        if (!done) {
          proc.kill('SIGKILL');
          cleanup();
          reject(new Error('MPC signing timeout'));
        }
      }, MPC_TIMEOUT_MS);

      proc.stdout.on('data', (d) => (stdout += d.toString()));
      proc.stderr.on('data', (d) => (stderr += d.toString()));

      proc.on('close', async (code) => {
        clearTimeout(tid);
        cleanup();
        if (code !== 0) {
          if (
            attempt < MAX_RETRIES &&
            stderr.includes('elements in xs are not pairwise distinct')
          ) {
            await new Promise((r) =>
              setTimeout(r, RETRY_BASE_DELAY_MS * Math.pow(2, attempt)),
            );
            try {
              resolve(await this.signWithGG18(digest, attempt + 1));
            } catch (e) {
              reject(e);
            }
            return;
          }
          reject(new Error(`MPC signing failed after ${attempt + 1} attempts: ${stderr}`));
          return;
        }
        try {
          const sigParts = stdout.split('sig_json')[1]?.split(',');
          if (!sigParts || sigParts.length < 3) {
            throw new Error('Invalid signature output format');
          }
          const r = sigParts[0].replace(': ', '').replace(/['"]/g, '').trim();
          const s = sigParts[1].replace(/['"]/g, '').trim();
          const v = Number(sigParts[2].replace(/['"]/g, '')) === 0 ? '1b' : '1c';
          let sig = `0x${r}${s}${v}`;
          if (sig.length < 132) throw new Error('Signature too short');
          if (sig.length % 2 !== 0) sig = '0x0' + sig.slice(2);
          resolve(sig);
        } catch (e) {
          reject(e);
        }
      });
      proc.on('error', (err) => {
        clearTimeout(tid);
        cleanup();
        reject(err);
      });
    });
  }
}
