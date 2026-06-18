/**
 * bridgeCore — pure, side-effect-free helpers for the Teleport bridge
 * oracle.
 *
 * The bridge API entrypoint (`bridge.ts`) wires Express, MongoDB, and
 * the MPC subprocess together at module load, which makes the file
 * awkward to unit-test directly. `bridgeCore` extracts the pure logic
 * — claim-id derivation, EIP-712 digest construction, and request
 * input validation — so each invariant can be exercised in isolation.
 *
 * The helpers exported here MUST stay byte-identical to the previous
 * inline implementations in `bridge.ts`. Any change to the ABI layout
 * or EIP-712 domain breaks wire compatibility with deployed bridge
 * contracts and the on-chain `IWarp2Verifier`. The tests in
 * `bridgeCore.test.ts` pin the exact byte layouts so a regression is
 * caught at CI time, not in production.
 *
 * Decomplected: side effects (DB, RPC, subprocess) stay in `bridge.ts`.
 * Pure functions live here. Mirrors the same split applied earlier to
 * `pq/pqSigner.ts`.
 */

import { ethers } from 'ethers';

// ─── EIP-712 domain constants ─────────────────────────────────────
// Pinned by the on-chain BridgeV2 verifier. Changing either string
// invalidates every in-flight claim signature.
export const EIP712_DOMAIN = {
  name: 'TeleportBridge',
  version: '2',
} as const;

/**
 * keccak256 of the EIP-712 type-string for the Claim struct. Exported
 * so callers (and tests) can verify the type-string the API signs
 * matches the on-chain verifier's expectation.
 */
export const CLAIM_TYPEHASH = ethers.keccak256(
  ethers.toUtf8Bytes(
    'Claim(bytes32 burnTxHash,uint256 logIndex,address token,uint256 amount,uint256 toChainId,address recipient,bool vault,uint256 nonce,uint256 deadline)',
  ),
);

/**
 * keccak256 of the EIP-712 EIP712Domain type-string. Exported for the
 * same reason as `CLAIM_TYPEHASH`.
 */
export const EIP712_DOMAIN_TYPEHASH = ethers.keccak256(
  ethers.toUtf8Bytes(
    'EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)',
  ),
);

// ─── Pure helpers ─────────────────────────────────────────────────

/**
 * Derive the bridge claim identifier. Same inputs always produce the
 * same `claimId`; the API uses this both as the MongoDB unique index
 * (replay protection) and as the public identifier returned to clients
 * for status polling.
 *
 * The ABI layout matches the on-chain `BridgeV2.claim` expectations
 * byte-for-byte. See `contracts/contracts/BridgeV2.sol` for the
 * verifying side.
 */
export const computeClaimId = (
  burnTxHash: string,
  logIndex: number,
  token: string,
  amount: bigint,
  toChainId: bigint,
  recipient: string,
  vault: boolean,
  nonce: bigint,
  deadline: number,
): string => {
  return ethers.keccak256(
    ethers.AbiCoder.defaultAbiCoder().encode(
      [
        'bytes32',
        'uint256',
        'address',
        'uint256',
        'uint256',
        'address',
        'bool',
        'uint256',
        'uint256',
      ],
      [burnTxHash, logIndex, token, amount, toChainId, recipient, vault, nonce, deadline],
    ),
  );
};

/**
 * Compute the EIP-712 digest the MPC validators sign. The two struct
 * hashes (domain separator + Claim struct) are pre-padded uint256-
 * style values, then prefixed with the standard `0x1901` EIP-712
 * marker.
 */
export const computeDigest = (
  toChainId: number,
  bridgeAddress: string,
  burnTxHash: string,
  logIndex: number,
  token: string,
  amount: bigint,
  recipient: string,
  vault: boolean,
  nonce: bigint,
  deadline: number,
): string => {
  const domainSeparator = ethers.keccak256(
    ethers.AbiCoder.defaultAbiCoder().encode(
      ['bytes32', 'bytes32', 'bytes32', 'uint256', 'address'],
      [
        EIP712_DOMAIN_TYPEHASH,
        ethers.keccak256(ethers.toUtf8Bytes(EIP712_DOMAIN.name)),
        ethers.keccak256(ethers.toUtf8Bytes(EIP712_DOMAIN.version)),
        toChainId,
        bridgeAddress,
      ],
    ),
  );

  const structHash = ethers.keccak256(
    ethers.AbiCoder.defaultAbiCoder().encode(
      [
        'bytes32',
        'bytes32',
        'uint256',
        'address',
        'uint256',
        'uint256',
        'address',
        'bool',
        'uint256',
        'uint256',
      ],
      [
        CLAIM_TYPEHASH,
        burnTxHash,
        logIndex,
        token,
        amount,
        toChainId,
        recipient,
        vault,
        nonce,
        deadline,
      ],
    ),
  );

  return ethers.keccak256(
    ethers.solidityPacked(
      ['bytes2', 'bytes32', 'bytes32'],
      ['0x1901', domainSeparator, structHash],
    ),
  );
};

// ─── Input validation ─────────────────────────────────────────────
/**
 * Shape returned by `validateSignatureRequest`. `ok=false` carries a
 * human-readable error string suitable for surfacing as the 400 body.
 */
export type ValidateResult =
  | { ok: true; burnTxHash: string; fromChainId: number; logIndex: number }
  | { ok: false; error: string };

/**
 * Validate an incoming `/api/v2/signature` request body. Pulled out of
 * the Express handler so the validation rules can be exercised without
 * standing up an HTTP server.
 *
 * Rules:
 *   - burnTxHash: 0x-prefixed 32-byte hex (case-insensitive).
 *   - fromChainId: integer > 0.
 *   - logIndex: non-negative integer.
 *
 * Anything else returns `{ ok: false, error }`.
 */
export function validateSignatureRequest(body: unknown): ValidateResult {
  if (!body || typeof body !== 'object') {
    return { ok: false, error: 'Invalid request body' };
  }
  const { burnTxHash, fromChainId, logIndex } = body as Record<string, unknown>;

  if (typeof burnTxHash !== 'string' || !/^0x[0-9a-f]{64}$/i.test(burnTxHash)) {
    return { ok: false, error: 'Invalid burnTxHash' };
  }
  if (
    typeof fromChainId !== 'number' ||
    !Number.isInteger(fromChainId) ||
    fromChainId <= 0
  ) {
    return { ok: false, error: 'Invalid fromChainId' };
  }
  if (
    typeof logIndex !== 'number' ||
    !Number.isInteger(logIndex) ||
    logIndex < 0
  ) {
    return { ok: false, error: 'Invalid logIndex' };
  }

  return { ok: true, burnTxHash, fromChainId, logIndex };
}

/**
 * Validate a 32-byte hex claim identifier (the `/api/v2/claim/:claimId`
 * route param). Same case-insensitive rule as `burnTxHash`.
 */
export function isValidClaimId(claimId: unknown): claimId is string {
  return typeof claimId === 'string' && /^0x[0-9a-f]{64}$/i.test(claimId);
}

/**
 * Validate the digest before handing it to the MPC subprocess.
 * Mirrors the pre-spawn guard in `signWithMPC` — kept here so the
 * regex contract can be tested without invoking the binary.
 */
export function isValidDigest(digest: unknown): digest is string {
  return typeof digest === 'string' && /^0x[0-9a-f]{64}$/i.test(digest);
}
