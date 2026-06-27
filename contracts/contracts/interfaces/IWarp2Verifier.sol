// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title IWarp2Verifier
/// @notice On-chain verifier for Lux Warp 2.0 envelopes.
/// @dev    The Warp 2.0 envelope is the canonical cross-chain
///         attestation format defined in `github.com/luxfi/warp`
///         (`envelope.go`, `EnvelopeV2`). It carries three
///         independently-verifiable attestation lanes:
///
///           1. Beam:    BLS12-381 aggregate over the source-chain
///                       validator set (LP-075, LP-118).
///           2. CertSet: per-validator ML-DSA-65 signatures
///                       (FIPS 204, LP-070). Variable-size; ~3.3 KB
///                       per validator.
///           3. Pulse:   Pulsar lattice threshold signature
///                       (LP-073). Pulsar is Lux's lattice threshold
///                       scheme built on the two-round Corona
///                       construction (eprint 2024/1113) with
///                       DKG2 + Pulsar-SHA3, see
///                       `github.com/luxfi/pulsar`. Variable-size;
///                       ~33 KB Ring-LWE.
///
///         Production verification is implemented as a Lux EVM
///         precompile dispatcher (LP-2517 / LP-2311 / LP-2312). On
///         non-Lux destination chains the verifier may be implemented
///         in Solidity over the Beam lane plus a Z-Chain Groth16
///         rollup of the ML-DSA cert set (per LP-105
///         §"HorizonCertificate").
///
///         This interface is the surface that `BridgeV2.sol` calls.
///         Implementations MUST bind verification to ALL of:
///           - Envelope.messageHash
///           - Envelope.sourceChainId
///           - Envelope.destChainId == block.chainid
///           - the source-chain validator set at envelope.epoch
///         in keeping with `warp.VerifyV2` semantics
///         (see `github.com/luxfi/warp/envelope.go`).
interface IWarp2Verifier {
    /// @notice Encoded Warp 2.0 envelope as it appears on the
    ///         destination chain. Fields mirror `EnvelopeV2` in
    ///         `github.com/luxfi/warp/envelope.go` minus the RLP
    ///         framing — the verifier consumes the structured form,
    ///         not the wire bytes, so the calling contract can
    ///         hash-bind into the claim it authorises.
    struct Envelope {
        /// @dev keccak256 of the canonical UnsignedMessage; this is
        ///      also `EnvelopeV2.ID()` in the Go reference impl.
        bytes32 messageHash;
        /// @dev Lux network ID of the source chain.
        uint64 sourceChainId;
        /// @dev ZAP source identity bound by the digest D: the source
        ///      primary-network id (uint32) and the 32-byte Lux source
        ///      chain id. BridgeV2 recomputes D from these + the transfer
        ///      fields and checks it equals `messageHash` (the signed value).
        uint32  sourceNetworkId;
        bytes32 sourceChainId32;
        /// @dev Lux network ID of the destination chain. MUST equal
        ///      `block.chainid` of the verifier.
        uint64 destChainId;
        /// @dev Beam lane — 48-byte BLS12-381 G1 aggregate signature
        ///      over `messageHash` plus a packed signer bitmap.
        ///      Layout: bitmap_len (uint16 BE) || bitmap || sig (48 B).
        bytes blsAggregate;
        /// @dev ML-DSA cert set — concatenated FIPS 204 ML-DSA-65
        ///      signatures, one per attesting validator. Variable
        ///      size; layout per `EnvelopeV2.MLDSACertSet` in the Go
        ///      reference impl. Empty bytes mean "lane absent".
        bytes mldsaCertSet;
        /// @dev Pulse lane — Pulsar threshold signature bytes per
        ///      `pulsar.BuildSigningBytes`. Variable size; ~33 KB.
        ///      Empty bytes mean "lane absent".
        bytes pulseSignature;
        /// @dev Validator-set epoch the envelope binds to. The
        ///      verifier resolves this against its source-chain key
        ///      registry (the K-Chain / KMS) to fetch the BLS group
        ///      key, ML-DSA validator pubkeys, and Pulsar GroupKey.
        uint256 epoch;
    }

    /// @notice Returns true iff the envelope satisfies the
    ///         configured lane policy (Beam required, optional
    ///         CertSet, optional Pulse).
    /// @dev    Implementations MUST be view-pure and MUST NOT
    ///         mutate state — the caller (BridgeV2) handles replay
    ///         protection.
    function verify(Envelope calldata env) external view returns (bool);

    /// @notice Returns the policy flags of this verifier:
    ///           bit 0: requireBeam     (always 1 in production)
    ///           bit 1: requireCertSet  (1 once Phase 3 complete)
    ///           bit 2: requirePulse    (1 once Phase 4 complete)
    /// @dev    BridgeV2 reads this so it can reject claims against a
    ///         verifier whose policy is below the asset's required
    ///         security level.
    function policyFlags() external view returns (uint8);
}
