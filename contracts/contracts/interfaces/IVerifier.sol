// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title IVerifier
/// @notice Generic proof-verifier interface plugged into Teleport's
///         Z-Chain anchor / ZK-bridge slot.
/// @dev    The Teleport bridge supports two end-to-end profiles:
///
///           - `PROFILE_CLASSICAL_COMPAT` (default for external-L1
///             bridges to Ethereum mainnet etc.): the verifier MAY be
///             a Groth16, PLONK, or KZG backend, which lets the
///             counterparty L1 EVM use BN254/BLS12-381 precompiles for
///             cheap proof checking. This is acceptable because the
///             relying party is itself classical.
///
///           - `PROFILE_QUASAR_STRICT_PQ`: the verifier MUST be a
///             post-quantum backend (STARK / FRI over SHA-3, or an
///             ML-DSA-bound proof). Groth16 / PLONK / KZG are refused
///             at the profile gate regardless of operator flag — see
///             `~/work/lux/papers/pq/pq.tex` and the strict-PQ profile
///             gate documented in LLM.md.
///
///         The corresponding ProofPolicy IDs match the values used by
///         `lux.network/node/quasar/contract.RefuseUnderStrictPQ`:
///
///           keccak256("ProofPolicyGroth16BN254")
///           keccak256("ProofPolicyPLONKBN254")
///           keccak256("ProofPolicyKZGBLS12381")
///           keccak256("ProofPolicySTARKFRISHA3PQ")
///           keccak256("ProofPolicyMLDSA65FIPS204")
interface IVerifier {
    /// @notice Verify `proof` against `publicInputHash`.
    /// @dev    MUST be view-pure. The caller (BridgeV2 / ZK bridge)
    ///         performs replay protection and binding.
    function verify(bytes calldata proof, bytes32 publicInputHash)
        external
        view
        returns (bool);

    /// @notice Returns the ProofPolicy ID this verifier implements.
    ///         The strict-PQ profile gate uses this to allow / refuse
    ///         the verifier in a given slot.
    function policyId() external view returns (bytes32);
}
