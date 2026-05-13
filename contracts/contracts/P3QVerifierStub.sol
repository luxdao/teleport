// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "./interfaces/IP3QVerifier.sol";

/// @title P3QVerifierStub
/// @notice Audit-gated stub of `IP3QVerifier`. `verify` ALWAYS
///         returns `false` and emits `AuditGatedReject`.
/// @dev    Mirrors the upstream `luxfi/p3q` audit-gated state:
///         the on-chain verifier bodies do not ship until the P3Q
///         audit is complete, but the bridge can be deployed and the
///         `claimWithProof` surface exercised against this stub so
///         migration tooling and integration tests run cleanly. The
///         stub's `policyId()` returns `keccak256("ProofPolicySTARKFRISHA3PQ")`
///         so the `StrictPQProfileGate` accepts it under strict-PQ.
///         Once `luxfi/p3q` ships, deploy the real verifier and call
///         `BridgeV2.setActiveProfile(PROFILE_QUASAR_STRICT_PQ, <real>)`
///         to swap it in.
contract P3QVerifierStub is IP3QVerifier {
    /// @inheritdoc IP3QVerifier
    /// @dev Returns the canonical PQ proof-policy ID so that
    ///      StrictPQProfileGate.refuseUnderStrictPQ admits the stub
    ///      in the strict-PQ slot. The audit gate is enforced inside
    ///      `verify` (always false), not via the policy ID.
    function policyId() external pure returns (bytes32) {
        return keccak256("ProofPolicySTARKFRISHA3PQ");
    }

    /// @inheritdoc IP3QVerifier
    /// @dev Stub: emits the audit gate event and returns false. The
    ///      caller (`BridgeV2.claimWithProof`) is expected to
    ///      `require(verify(...))`, so every claim attempt reverts
    ///      with the bridge's "p3q: proof rejected" message.
    function verify(bytes calldata, bytes32 publicInputsHash)
        external
        returns (bool)
    {
        emit AuditGatedReject(publicInputsHash);
        return false;
    }
}
