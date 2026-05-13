/**
 * CGGMP21 threshold ECDSA signer.
 *
 * STATUS: stub. The literal packages requested in the task spec
 * (@silencelaboratories/cggmp21, @taurushq/cggmp21) do NOT exist on
 * the public npm registry as of 2026-05. The closest available real
 * implementations are:
 *
 *   - @pier-wallet/mpc-ecdsa-wasm   (Rust→WASM bindings, 0.3.0-rotation.1)
 *   - @leo-003/cggmp-wasm           (Rust→WASM, 0.2.1)
 *   - github.com/taurusgroup/multi-party-sig  (Go reference)
 *
 * Wiring any of these requires picking a WASM artifact and shipping its
 * blob + DKG transcripts, which is a non-trivial product decision (key
 * format, network transport for the 8 rounds of CGGMP21 sign + the
 * keygen / refresh subprotocols). Until that decision is made the
 * signer surface is in place: callers selecting MPC_SCHEME=cggmp21 get
 * a clear "unimplemented" error from the bus rather than a silent
 * fallback.
 *
 * Follow-up: pick lib, wire keygen + sign rounds, gate the npm dep
 * behind an optionalDependencies entry so the rest of the mpc service
 * still builds on hosts that don't pull WASM.
 */

import {
  ThresholdSigner,
  KeygenOutput,
  POLICY_ID,
} from './ThresholdSigner';

export interface Cggmp21Config {
  threshold: number;
  participants: number;
}

export class Cggmp21Signer implements ThresholdSigner {
  readonly scheme = 'cggmp21' as const;
  readonly policyId = POLICY_ID.cggmp21;

  constructor(_cfg: Cggmp21Config) {
    // Constructor is intentionally side-effect-free; no real lib loaded.
  }

  async sign(_message: Uint8Array): Promise<Uint8Array> {
    throw new Error(
      'cggmp21: not wired — pick @pier-wallet/mpc-ecdsa-wasm or @leo-003/cggmp-wasm and implement the DKG + sign rounds. See signers/cggmp21.ts header.',
    );
  }

  async verify(
    _message: Uint8Array,
    _signature: Uint8Array,
    _pubKey?: Uint8Array,
  ): Promise<boolean> {
    throw new Error('cggmp21: verify unimplemented (see header)');
  }

  async keygenInit(): Promise<void> {
    throw new Error('cggmp21: keygenInit unimplemented (see header)');
  }
  async keygenRound(): Promise<Uint8Array[]> {
    throw new Error('cggmp21: keygenRound unimplemented (see header)');
  }
  async keygenFinish(): Promise<KeygenOutput> {
    throw new Error('cggmp21: keygenFinish unimplemented (see header)');
  }
}
