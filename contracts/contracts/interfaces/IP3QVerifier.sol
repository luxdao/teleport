// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title IP3QVerifier
/// @notice Verifier surface for the eventual on-chain P3Q (Post-Quantum
///         Plausible-Provable-Programmable) proof system documented in
///         `~/work/lux/papers/pq/pq.tex` and implemented by
///         `github.com/luxfi/p3q`.
/// @dev    P3Q is the strict-PQ proof system used in the ZK-claim slot
///         under `PROFILE_QUASAR_STRICT_PQ`. The verifier `policyId()`
///         MUST be `keccak256("ProofPolicySTARKFRISHA3PQ")` so the
///         `StrictPQProfileGate` admits it (STARK / FRI / SHA-3, no
///         pairings, no BN254 / BLS12-381 in the proof witness).
///
///         P3Q's on-chain verifier bodies are audit-gated; until
///         `luxfi/p3q` ships its post-audit constants, the canonical
///         in-tree implementation is `P3QVerifierStub` which rejects
///         every proof and emits `AuditGatedReject`. The interface is
///         frozen so the bridge wiring can land ahead of the audit.
///
///         Same `policyId()` shape as `IVerifier` (intentional — the
///         strict-PQ profile gate consumes that bytes32 the same way
///         regardless of which verifier interface produced it), but
///         `verify` is NOT view here: the audit gate emits an event
///         on every call until the real bodies ship.
interface IP3QVerifier {
    /// @notice Audit gate event. Emitted by stub / pre-audit builds
    ///         every time a `verify` call is attempted. Off-chain
    ///         observers can use this as a deployment signal that no
    ///         real verification is happening yet.
    event AuditGatedReject(bytes32 indexed publicInputsHash);

    /// @notice Verify `proof` against `publicInputsHash`. Returns
    ///         true iff the proof is valid for the given inputs.
    /// @dev    Non-view to permit `AuditGatedReject` emission in the
    ///         stub. Production verifiers MAY implement this as a
    ///         pure precompile call.
    function verify(bytes calldata proof, bytes32 publicInputsHash)
        external
        returns (bool);

    /// @notice Returns the ProofPolicy ID this verifier implements.
    ///         The strict-PQ profile gate uses this to admit / refuse
    ///         the verifier in the ZK-claim slot.
    function policyId() external view returns (bytes32);
}
