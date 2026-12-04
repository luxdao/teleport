// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "../contracts/interfaces/IVerifier.sol";
import "@luxdao/p3q-evm/src/IP3QVerifier.sol";
import "@luxdao/pq-profile-ids/src/PQProfileIDs.sol";
import "../contracts/StrictPQProfileGate.sol";

/// @dev Test-only mock that returns a configured policyId. Lets the
///      StrictPQProfileGate test exercise allow / refuse paths without
///      depending on a real proof backend.
contract MockVerifier is IVerifier {
    bytes32 private immutable _policyId;

    constructor(bytes32 policy) {
        _policyId = policy;
    }

    function verify(bytes calldata, bytes32) external pure returns (bool) {
        return true;
    }

    function policyId() external view returns (bytes32) {
        return _policyId;
    }
}

/// @dev Thin harness so the library `internal view` function can be
///      reached from Hardhat tests.
contract StrictPQProfileGateHarness {
    function check(bytes32 profile, IVerifier verifier) external view {
        StrictPQProfileGate.refuseUnderStrictPQ(profile, verifier);
    }

    function profileClassical() external pure returns (bytes32) {
        return StrictPQProfileGate.PROFILE_CLASSICAL_COMPAT;
    }

    function profileStrictPQ() external pure returns (bytes32) {
        return StrictPQProfileGate.PROFILE_QUASAR_STRICT_PQ;
    }

    function policyGroth16BN254() external pure returns (bytes32) {
        return StrictPQProfileGate.POLICY_GROTH16_BN254;
    }

    function policyPLONKBN254() external pure returns (bytes32) {
        return StrictPQProfileGate.POLICY_PLONK_BN254;
    }

    function policyKZGBLS12381() external pure returns (bytes32) {
        return StrictPQProfileGate.POLICY_KZG_BLS12381;
    }
}

/// @dev Test-only IP3QVerifier mock with a NON-PQ policyId (Groth16).
///      Exercises the gate-fires-first path in `claimWithProof`.
contract NonPQP3QStub is IP3QVerifier {
    function policyId() external pure returns (bytes32) {
        return PQProfileIDs.POLICY_GROTH16_BN254;
    }

    function verify(bytes calldata, bytes32) external returns (bool) {
        // Would happily accept any proof — but the gate should refuse
        // this verifier before we ever get here under strict-PQ.
        return true;
    }
}
