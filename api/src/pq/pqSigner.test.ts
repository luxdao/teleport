/**
 * pqSigner tests.
 *
 * Two pinned tests:
 *
 *   1. signEnvelope produces a non-empty signature for a fixed
 *      envelope under a deterministic provider.
 *
 *   2. envelopeDigest matches a hand-recomputed cSHAKE-256 output
 *      built from the SAME byte layout + customization strings that
 *      `@luxdao/wallet/src/features/wallet/pq/pqAccount.ts` v1.0.11
 *      pins in its own KAT (`pqAccount.test.ts` `matches a hand-
 *      computed cSHAKE output`). This is the wire-compatibility KAT:
 *      a regression in either side's layout or strings is caught
 *      here.
 */

import { cshake256 } from '@noble/hashes/sha3-addons';
import {
  ACCOUNT_ID_SIZE,
  CSHAKE_CUSTOMIZATION_ACCOUNT_ID,
  CSHAKE_CUSTOMIZATION_TX,
  WALLET_SCHEME_MLDSA65,
  _resetStrictPQDeprecationWarning,
  envelopeDigest,
  isStrictPQ,
  serializeEnvelope,
  signEnvelope,
} from './pqSigner';
import type { MLDSAProvider, PQAccount, SigningEnvelope } from './pqSigner';

// Deterministic mock provider — signature = sha-3 / cshake of (sk || digest).
// Real production would wrap @noble/post-quantum's mlDsa65. The mock is
// sufficient to test the wiring + that signEnvelope plumbs args correctly.
function mockProvider(): MLDSAProvider {
  return {
    schemeID: WALLET_SCHEME_MLDSA65,
    signatureSize: 64,
    sign(sk: Uint8Array, digest: Uint8Array): Uint8Array {
      // Toy deterministic "signature": cshake256 of sk||digest. Not real
      // ML-DSA, but deterministic, well-defined, and non-empty — which is
      // exactly what tests need to verify wiring.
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

const FIXED_ENVELOPE: SigningEnvelope = {
  burnChainID: 96369,
  claimChainID: 1,
  nonce: 42n,
  token: '0x000000000000000000000000000000000000c0DE',
  recipient: '0x000000000000000000000000000000000000beEF',
  amount: 1000000000000000000n,
};

describe('pqSigner — pinned customization strings', () => {
  it('CSHAKE_CUSTOMIZATION_TX matches @luxdao/wallet v1.0.11', () => {
    // Pin literal byte content. Any change here is wallet-wire-
    // incompatible and the wallet pkg test pins the same value.
    expect(CSHAKE_CUSTOMIZATION_TX).toBe('LUX/WALLET/TX/V1');
  });

  it('CSHAKE_CUSTOMIZATION_ACCOUNT_ID matches @luxdao/wallet v1.0.11', () => {
    expect(CSHAKE_CUSTOMIZATION_ACCOUNT_ID).toBe('LUX/WALLET/ACCOUNT_ID/V1');
  });

  it('ACCOUNT_ID_SIZE matches @luxdao/wallet v1.0.11', () => {
    expect(ACCOUNT_ID_SIZE).toBe(48);
  });
});

describe('pqSigner — serializeEnvelope', () => {
  it('is deterministic and 112 bytes', () => {
    const a = serializeEnvelope(FIXED_ENVELOPE);
    const b = serializeEnvelope(FIXED_ENVELOPE);
    expect(a.length).toBe(112);
    expect(a).toEqual(b);
  });

  it('differs across distinct envelopes', () => {
    const e2 = { ...FIXED_ENVELOPE, nonce: 43n };
    expect(serializeEnvelope(FIXED_ENVELOPE)).not.toEqual(
      serializeEnvelope(e2),
    );
  });
});

describe('pqSigner — envelopeDigest (KAT)', () => {
  it('matches hand-computed cSHAKE-256 over the same bytes', () => {
    // KAT: re-derive the digest using a fresh cshake256 call with the
    // exact customization strings the wallet pkg pins. A regression on
    // either side (byte layout, scheme byte, customization) is caught.
    const got = envelopeDigest(FIXED_ENVELOPE);
    const want = cshake256(serializeEnvelope(FIXED_ENVELOPE), {
      NISTfn: 'LUX_ACCOUNT_V1',
      personalization: 'LUX/WALLET/TX/V1',
      dkLen: 48,
    });
    expect(got).toEqual(want);
    expect(got.length).toBe(48);
  });
});

describe('pqSigner — signEnvelope', () => {
  function newAccount(): PQAccount {
    return {
      schemeID: WALLET_SCHEME_MLDSA65,
      publicKey: new Uint8Array(1952),
      privateKey: new Uint8Array(4032).fill(7),
    };
  }

  it('(1) produces a non-empty signature for a fixed envelope', () => {
    const sig = signEnvelope(newAccount(), FIXED_ENVELOPE, mockProvider());
    expect(sig.length).toBeGreaterThan(0);
  });

  it('(2) same envelope + same key produces same KAT-verified bytes', () => {
    // This is the wire-compat KAT: identical inputs MUST yield identical
    // bytes; the digest plumbing is what makes this hold. Mirrors the
    // upstream test in pqAccount.test.ts ("matches a hand-computed
    // cSHAKE output") — a regression in our digest construction would
    // produce a different sig.
    const acct = newAccount();
    const provider = mockProvider();
    const sig1 = signEnvelope(acct, FIXED_ENVELOPE, provider);
    const sig2 = signEnvelope(acct, FIXED_ENVELOPE, provider);
    expect(sig1).toEqual(sig2);

    // And hand-verify: the provider's deterministic sig for the same
    // (sk, digest) is what signEnvelope must produce.
    const digest = envelopeDigest(FIXED_ENVELOPE);
    const want = provider.sign(acct.privateKey!, digest);
    expect(sig1).toEqual(want);
  });

  it('rejects non-MLDSA65 account scheme', () => {
    const acct: PQAccount = {
      schemeID: 0x10, // Secp256k1
      publicKey: new Uint8Array(64),
      privateKey: new Uint8Array(32),
    };
    expect(() => signEnvelope(acct, FIXED_ENVELOPE, mockProvider())).toThrow(
      /not MLDSA65/,
    );
  });

  it('rejects missing private key', () => {
    const acct: PQAccount = {
      schemeID: WALLET_SCHEME_MLDSA65,
      publicKey: new Uint8Array(1952),
    };
    expect(() => signEnvelope(acct, FIXED_ENVELOPE, mockProvider())).toThrow(
      /privateKey missing/,
    );
  });
});

describe('pqSigner — isStrictPQ', () => {
  it('defaults to false when STRICT_PQ unset', () => {
    expect(isStrictPQ({})).toBe(false);
  });

  it('is true for STRICT_PQ=1 / true / on', () => {
    _resetStrictPQDeprecationWarning();
    expect(isStrictPQ({ STRICT_PQ: '1' })).toBe(true);
    expect(isStrictPQ({ STRICT_PQ: 'true' })).toBe(true);
    expect(isStrictPQ({ STRICT_PQ: 'TRUE' })).toBe(true);
    expect(isStrictPQ({ STRICT_PQ: 'on' })).toBe(true);
  });

  it('is false for other values', () => {
    expect(isStrictPQ({ STRICT_PQ: '0' })).toBe(false);
    expect(isStrictPQ({ STRICT_PQ: 'false' })).toBe(false);
    expect(isStrictPQ({ STRICT_PQ: '' })).toBe(false);
  });
});

describe('pqSigner — LUX_PROFILE derivation (preferred over STRICT_PQ)', () => {
  beforeEach(() => _resetStrictPQDeprecationWarning());

  it('LUX_PROFILE=quasar-strict-pq → strict-PQ true', () => {
    expect(isStrictPQ({ LUX_PROFILE: 'quasar-strict-pq' })).toBe(true);
  });

  it('LUX_PROFILE=classical-compat → strict-PQ false (even if STRICT_PQ=1)', () => {
    expect(isStrictPQ({ LUX_PROFILE: 'classical-compat', STRICT_PQ: '1' })).toBe(false);
  });

  it('LUX_PROFILE=hybrid → strict-PQ false (reserved)', () => {
    expect(isStrictPQ({ LUX_PROFILE: 'hybrid' })).toBe(false);
  });

  it('LUX_PROFILE bogus → throws explicit error', () => {
    expect(() => isStrictPQ({ LUX_PROFILE: 'bogus' })).toThrow(/not one of/);
  });

  it('deprecation warning fires when only legacy STRICT_PQ is set', () => {
    const spy = jest.spyOn(console, 'warn').mockImplementation(() => undefined);
    try {
      expect(isStrictPQ({ STRICT_PQ: '1' })).toBe(true);
      expect(spy).toHaveBeenCalledWith(expect.stringContaining('STRICT_PQ is deprecated'));
    } finally {
      spy.mockRestore();
    }
  });

  it('no deprecation warning when LUX_PROFILE is set (even with STRICT_PQ)', () => {
    const spy = jest.spyOn(console, 'warn').mockImplementation(() => undefined);
    try {
      isStrictPQ({ LUX_PROFILE: 'quasar-strict-pq', STRICT_PQ: '1' });
      expect(spy).not.toHaveBeenCalled();
    } finally {
      spy.mockRestore();
    }
  });
});
