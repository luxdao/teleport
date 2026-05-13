// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "./interfaces/IVerifier.sol";
import "@luxfi/pq-profile-ids/src/PQProfileIDs.sol";
import "@luxfi/pq-profile-ids/src/IPolicyId.sol";

/// @title StrictPQProfileGate
/// @notice ONE function in ONE place that refuses non-PQ verifiers in
///         the Z-Chain proof slot under `PROFILE_QUASAR_STRICT_PQ`.
/// @dev    Constants are imported from the canonical luxfi/pq-profile-ids
///         npm package — the single source of truth shared with Go and
///         TypeScript. This library is the historical Teleport-local
///         entry point; downstream code may also use the OnlyStrictPQ
///         modifier from the same package.
///
///         Verifier behaviour and admissibility policy stay
///         decomplected: the verifier does its job, the gate decides
///         whether the verifier is allowed in this slot.
library StrictPQProfileGate {
    // ─── Profile IDs (re-exported from canonical package) ─────────
    bytes32 internal constant PROFILE_CLASSICAL_COMPAT =
        PQProfileIDs.PROFILE_CLASSICAL_COMPAT;
    bytes32 internal constant PROFILE_QUASAR_STRICT_PQ =
        PQProfileIDs.PROFILE_QUASAR_STRICT_PQ;

    // ─── ProofPolicy IDs (re-exported from canonical package) ─────
    bytes32 internal constant POLICY_GROTH16_BN254 =
        PQProfileIDs.POLICY_GROTH16_BN254;
    bytes32 internal constant POLICY_PLONK_BN254 =
        PQProfileIDs.POLICY_PLONK_BN254;
    bytes32 internal constant POLICY_KZG_BLS12381 =
        PQProfileIDs.POLICY_KZG_BLS12381;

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
