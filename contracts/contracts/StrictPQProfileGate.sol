// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "./interfaces/IVerifier.sol";

/// @title StrictPQProfileGate
/// @notice ONE function in ONE place that refuses non-PQ verifiers in
///         the Z-Chain proof slot under `PROFILE_QUASAR_STRICT_PQ`.
/// @dev    This mirrors `contract.RefuseUnderStrictPQ` in
///         `~/work/lux/node/quasar/contract` — verification logic and
///         policy enforcement stay decomplected: the verifier does its
///         job, the gate decides whether the verifier is allowed in
///         this slot.
///
///         Profiles:
///           - PROFILE_CLASSICAL_COMPAT (default): all backends allowed.
///           - PROFILE_QUASAR_STRICT_PQ:           PQ backends only.
///
///         Refused-under-strict-PQ policies (BN254 / BLS12-381 family):
///           - ProofPolicyGroth16BN254
///           - ProofPolicyPLONKBN254
///           - ProofPolicyKZGBLS12381
///
///         Allowed under both profiles:
///           - ProofPolicySTARKFRISHA3PQ
///           - ProofPolicyMLDSA65FIPS204
library StrictPQProfileGate {
    // ─── Profile IDs ──────────────────────────────────────────────
    bytes32 internal constant PROFILE_CLASSICAL_COMPAT =
        keccak256("PROFILE_CLASSICAL_COMPAT");
    bytes32 internal constant PROFILE_QUASAR_STRICT_PQ =
        keccak256("PROFILE_QUASAR_STRICT_PQ");

    // ─── ProofPolicy IDs (must match luxfi/node/quasar/contract) ──
    bytes32 internal constant POLICY_GROTH16_BN254 =
        keccak256("ProofPolicyGroth16BN254");
    bytes32 internal constant POLICY_PLONK_BN254 =
        keccak256("ProofPolicyPLONKBN254");
    bytes32 internal constant POLICY_KZG_BLS12381 =
        keccak256("ProofPolicyKZGBLS12381");

    error VerifierRefusedUnderStrictPQ(bytes32 profile, bytes32 policy);
    error UnknownProfile(bytes32 profile);

    /// @notice Refuses `verifier` if the active profile is strict-PQ
    ///         and the verifier's policy is BN254 / BLS12-381 family.
    ///         No-ops under PROFILE_CLASSICAL_COMPAT.
    /// @dev    Pure check — does not call into the verifier.
    function refuseUnderStrictPQ(bytes32 profile, IVerifier verifier)
        internal
        view
    {
        if (profile == PROFILE_CLASSICAL_COMPAT) {
            return;
        }
        if (profile != PROFILE_QUASAR_STRICT_PQ) {
            revert UnknownProfile(profile);
        }
        bytes32 policy = verifier.policyId();
        if (
            policy == POLICY_GROTH16_BN254 ||
            policy == POLICY_PLONK_BN254 ||
            policy == POLICY_KZG_BLS12381
        ) {
            revert VerifierRefusedUnderStrictPQ(profile, policy);
        }
    }
}
