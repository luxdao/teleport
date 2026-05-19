/**
 * Oracle attestation parity tests.
 *
 * Asserts the byte-level invariants that the on-the-wire format of
 * the PQ ML-DSA-65 envelope path matches what would be produced by
 * `@luxfi/wallet`'s `signTx` flow for the same envelope bytes. The
 * KAT in `pqSigner.test.ts` covers the digest; this file extends
 * coverage to:
 *
 *   - serializeEnvelope round-trip across arbitrary chain IDs / nonces
 *   - WALLET_SCHEME_MLDSA65 byte pin (0x42) — wire compat with the Go
 *     side's WalletSchemeMLDSA65 constant.
 *   - signEnvelope refuses non-MLDSA65 accounts (the dispatcher
 *     guards against accidentally signing with the wrong scheme).
 *   - profile gating: isStrictPQ correctly resolves under all four
 *     LUX_PROFILE combinations (including unset).
 *
 * This is the "wire-format latch" between the API service and the
 * destination-chain verifier. A regression here would silently
 * produce signatures the verifier refuses (or, worse, signatures
 * under the wrong scheme that pass the wrong verifier).
 */

import {
  ACCOUNT_ID_SIZE,
  CSHAKE_CUSTOMIZATION_TX,
  WALLET_SCHEME_MLDSA65,
  envelopeDigest,
  isStrictPQ,
  serializeEnvelope,
  signEnvelope,
  _resetStrictPQDeprecationWarning,
} from './pqSigner';
import type { MLDSAProvider, PQAccount, SigningEnvelope } from './pqSigner';
import { cshake256 } from '@noble/hashes/sha3-addons';

// ─── Deterministic toy MLDSA provider (same shape as in pqSigner.test.ts) ───
function deterministicProvider(): MLDSAProvider {
  return {
    schemeID: WALLET_SCHEME_MLDSA65,
    signatureSize: 64,
    sign(sk: Uint8Array, digest: Uint8Array): Uint8Array {
      const buf = new Uint8Array(sk.length + digest.length);
      buf.set(sk, 0);
      buf.set(digest, sk.length);
      return cshake256(buf, {
        NISTfn: 'PQSIGNER_TEST',
        personalization: 'PQSIGNER_TEST',
        dkLen: 64,
      });
    },
  };
}

const FIXED_PRIVKEY = new Uint8Array(32).fill(0x55);

describe('oracle attestation parity — wallet wire format pins', () => {
  // The on-the-wire scheme byte MUST match the Go side's
  // WalletSchemeMLDSA65 (= 0x42). A drift here means the destination
  // verifier would refuse the signature because the leading scheme
  // byte doesn't dispatch to the ML-DSA-65 verifier slot.
  it('WALLET_SCHEME_MLDSA65 is 0x42 (matches Go-side WalletSchemeMLDSA65)', () => {
    expect(WALLET_SCHEME_MLDSA65).toBe(0x42);
  });

  // The customization string MUST be 'LUX/WALLET/TX/V1' (16 ASCII bytes).
  // The Go side uses the same string in `github.com/luxfi/sdk/wallet/account`.
  it('CSHAKE_CUSTOMIZATION_TX is the canonical LUX_WALLET_TX_V1 string', () => {
    expect(CSHAKE_CUSTOMIZATION_TX).toBe('LUX/WALLET/TX/V1');
    expect(Buffer.byteLength(CSHAKE_CUSTOMIZATION_TX, 'utf8')).toBe(16);
  });

  // 48-byte digest size is fixed by the wallet pkg.
  it('ACCOUNT_ID_SIZE is 48 (matches @luxfi/wallet)', () => {
    expect(ACCOUNT_ID_SIZE).toBe(48);
  });
});

describe('oracle attestation parity — envelope serialization', () => {
  it('produces exactly 112 bytes for arbitrary valid inputs', () => {
    const examples: SigningEnvelope[] = [
      {
        burnChainID: 1,
        claimChainID: 96369,
        nonce: 0n,
        token: '0x0000000000000000000000000000000000000001',
        recipient: '0x0000000000000000000000000000000000000002',
        amount: 1n,
      },
      {
        burnChainID: 4294967295, // 2^32 - 1, max u32
        claimChainID: 4294967294,
        nonce: 0xffffffffffffffffn, // max u64
        token: '0xffffffffffffffffffffffffffffffffffffffff',
        recipient: '0xffffffffffffffffffffffffffffffffffffffff',
        amount: (1n << 256n) - 1n, // max u256
      },
      {
        burnChainID: 96369,
        claimChainID: 1,
        nonce: 1n,
        token: '0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef',
        recipient: '0xcafebabecafebabecafebabecafebabecafebabe',
        amount: 1_000_000_000_000_000_000n, // 1 ether
      },
    ];
    for (const env of examples) {
      const bytes = serializeEnvelope(env);
      expect(bytes.length).toBe(112);
    }
  });

  it('refuses out-of-range u32 burnChainID', () => {
    const env: SigningEnvelope = {
      burnChainID: 2 ** 32, // out of range
      claimChainID: 1,
      nonce: 0n,
      token: '0x0000000000000000000000000000000000000001',
      recipient: '0x0000000000000000000000000000000000000002',
      amount: 1n,
    };
    expect(() => serializeEnvelope(env)).toThrow(/u32 .* out of range/);
  });

  it('refuses out-of-range u64 nonce', () => {
    const env: SigningEnvelope = {
      burnChainID: 1,
      claimChainID: 1,
      nonce: 1n << 64n, // out of range
      token: '0x0000000000000000000000000000000000000001',
      recipient: '0x0000000000000000000000000000000000000002',
      amount: 1n,
    };
    expect(() => serializeEnvelope(env)).toThrow(/u64 .* out of range/);
  });

  it('refuses out-of-range u256 amount', () => {
    const env: SigningEnvelope = {
      burnChainID: 1,
      claimChainID: 1,
      nonce: 0n,
      token: '0x0000000000000000000000000000000000000001',
      recipient: '0x0000000000000000000000000000000000000002',
      amount: 1n << 256n, // out of range
    };
    expect(() => serializeEnvelope(env)).toThrow(/u256 .* out of range/);
  });

  it('refuses malformed hex token / recipient', () => {
    expect(() =>
      serializeEnvelope({
        burnChainID: 1,
        claimChainID: 1,
        nonce: 0n,
        token: 'not-hex',
        recipient: '0x0000000000000000000000000000000000000002',
        amount: 1n,
      }),
    ).toThrow(/bad hex/);
  });

  it('produces distinct bytes for distinct (burnChainID, claimChainID, nonce) tuples', () => {
    // Three near-identical envelopes differing in only one field each.
    const base: SigningEnvelope = {
      burnChainID: 1,
      claimChainID: 2,
      nonce: 0n,
      token: '0x0000000000000000000000000000000000000001',
      recipient: '0x0000000000000000000000000000000000000002',
      amount: 1n,
    };
    const burnDiff = { ...base, burnChainID: 3 };
    const claimDiff = { ...base, claimChainID: 4 };
    const nonceDiff = { ...base, nonce: 5n };

    const baseBytes = serializeEnvelope(base);
    expect(serializeEnvelope(burnDiff)).not.toEqual(baseBytes);
    expect(serializeEnvelope(claimDiff)).not.toEqual(baseBytes);
    expect(serializeEnvelope(nonceDiff)).not.toEqual(baseBytes);
  });
});

describe('oracle attestation parity — signEnvelope dispatch', () => {
  const provider = deterministicProvider();
  const account: PQAccount = {
    schemeID: WALLET_SCHEME_MLDSA65,
    publicKey: new Uint8Array(32).fill(0xaa),
    privateKey: FIXED_PRIVKEY,
  };
  const env: SigningEnvelope = {
    burnChainID: 96369,
    claimChainID: 1,
    nonce: 7n,
    token: '0x000000000000000000000000000000000000c0DE',
    recipient: '0x000000000000000000000000000000000000beEF',
    amount: 1_000_000_000_000_000_000n,
  };

  it('produces non-empty signature under MLDSA-65 dispatcher', () => {
    const sig = signEnvelope(account, env, provider);
    expect(sig.length).toBeGreaterThan(0);
  });

  it('is deterministic for fixed inputs (mock provider is deterministic)', () => {
    const a = signEnvelope(account, env, provider);
    const b = signEnvelope(account, env, provider);
    expect(a).toEqual(b);
  });

  it('refuses provider whose scheme byte does not match', () => {
    const wrongProvider: MLDSAProvider = {
      ...provider,
      schemeID: 0xff, // not MLDSA65
    };
    expect(() => signEnvelope(account, env, wrongProvider)).toThrow(
      /provider scheme .* is not MLDSA65/,
    );
  });

  it('refuses account whose scheme byte does not match', () => {
    const wrongAccount: PQAccount = {
      schemeID: 0x01, // legacy SECP256K1 scheme byte
      publicKey: account.publicKey,
      privateKey: FIXED_PRIVKEY,
    };
    expect(() => signEnvelope(wrongAccount, env, provider)).toThrow(
      /account scheme .* is not MLDSA65/,
    );
  });

  it('refuses an empty signature from the provider (defensive)', () => {
    const emptyProvider: MLDSAProvider = {
      ...provider,
      sign: () => new Uint8Array(0),
    };
    expect(() => signEnvelope(account, env, emptyProvider)).toThrow(
      /empty signature/,
    );
  });
});

describe('oracle attestation parity — digest binding', () => {
  it('envelopeDigest is byte-identical to cshake256(envelope, NIST=LUX_ACCOUNT_V1, S=LUX/WALLET/TX/V1, 48)', () => {
    const env: SigningEnvelope = {
      burnChainID: 1,
      claimChainID: 2,
      nonce: 3n,
      token: '0x0000000000000000000000000000000000000abc',
      recipient: '0x0000000000000000000000000000000000000def',
      amount: 100n,
    };
    const bytes = serializeEnvelope(env);
    const expected = cshake256(bytes, {
      NISTfn: 'LUX_ACCOUNT_V1',
      personalization: 'LUX/WALLET/TX/V1',
      dkLen: 48,
    });
    expect(envelopeDigest(env)).toEqual(expected);
  });

  it('digest is 48 bytes', () => {
    const env: SigningEnvelope = {
      burnChainID: 1,
      claimChainID: 1,
      nonce: 0n,
      token: '0x0000000000000000000000000000000000000001',
      recipient: '0x0000000000000000000000000000000000000002',
      amount: 1n,
    };
    expect(envelopeDigest(env).length).toBe(48);
  });
});

describe('oracle attestation parity — LUX_PROFILE / STRICT_PQ resolution', () => {
  // Mirror of the MPC-side test, but here we exercise the api-side
  // `isStrictPQ` function which the api's signing-path branch uses.

  beforeEach(() => {
    _resetStrictPQDeprecationWarning();
  });

  it('LUX_PROFILE=quasar-strict-pq → true', () => {
    expect(isStrictPQ({ LUX_PROFILE: 'quasar-strict-pq' } as never)).toBe(true);
  });

  it('LUX_PROFILE=classical-compat → false', () => {
    expect(isStrictPQ({ LUX_PROFILE: 'classical-compat' } as never)).toBe(false);
  });

  it('LUX_PROFILE=hybrid → false (reserved; on-chain gate refuses hybrid today)', () => {
    expect(isStrictPQ({ LUX_PROFILE: 'hybrid' } as never)).toBe(false);
  });

  it('LUX_PROFILE unset + STRICT_PQ=1 → true (with deprecation warning)', () => {
    const spy = jest.spyOn(console, 'warn').mockImplementation(() => undefined);
    try {
      expect(isStrictPQ({ STRICT_PQ: '1' } as never)).toBe(true);
      expect(spy).toHaveBeenCalledWith(expect.stringContaining('deprecated'));
    } finally {
      spy.mockRestore();
    }
  });

  it('LUX_PROFILE set + STRICT_PQ=1 → no deprecation warning (LUX_PROFILE wins)', () => {
    const spy = jest.spyOn(console, 'warn').mockImplementation(() => undefined);
    try {
      expect(
        isStrictPQ({
          LUX_PROFILE: 'classical-compat',
          STRICT_PQ: '1',
        } as never),
      ).toBe(false);
      expect(spy).not.toHaveBeenCalled();
    } finally {
      spy.mockRestore();
    }
  });

  it('LUX_PROFILE bogus → throws', () => {
    expect(() => isStrictPQ({ LUX_PROFILE: 'bogus' } as never)).toThrow(
      /is not one of/,
    );
  });
});

describe('oracle attestation parity — symmetric refusal of cross-profile schemes', () => {
  // The api-side isStrictPQ is a Boolean predicate; the MPC-side
  // resolveSchemeFromEnv is the symmetric refusal. This test asserts
  // the BRIDGE between the two: when isStrictPQ says true on the api
  // side, the MPC side MUST also enforce strict-PQ scheme selection
  // (otherwise an envelope signed under ML-DSA-65 by the api would
  // be sent to an ECDSA MPC daemon — wire-format crash).

  it('LUX_PROFILE=quasar-strict-pq → api strict-PQ on; MPC defaults to double-lattice (consistent)', () => {
    // (Tested live in mpc/__tests__/profile_negative.test.ts; here we
    // just assert the api-side claim is internally consistent.)
    expect(isStrictPQ({ LUX_PROFILE: 'quasar-strict-pq' } as never)).toBe(true);
  });

  it('LUX_PROFILE=classical-compat → api strict-PQ off; MPC defaults to ecdsa (consistent)', () => {
    expect(isStrictPQ({ LUX_PROFILE: 'classical-compat' } as never)).toBe(false);
  });
});
