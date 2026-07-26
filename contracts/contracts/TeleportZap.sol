// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title TeleportZap
/// @notice Canonical Lux Warp ZAP codec for the Teleport binding, mirrored
///         byte-for-byte from the Go reference implementation
///         (`github.com/luxfi/warp`, branch feat/warp-zap-native):
///
///           - teleport/payload.go  — the fixed 90-byte Teleport payload
///           - message.go           — SignedCore.marshalZAP (the c14n
///                                    digest preimage)
///           - codec.go             — the digest D and the per-lane
///                                    domain-separation tags
///
/// @dev    There is exactly ONE digest and ONE preimage on both sides:
///
///           D = keccak256("LUX-WARP-ZAP-CORE-v1" ‖ zap_c14n(SignedCore))
///
///         The EVM `keccak256` opcode is Ethereum's keccak (Keccak padding
///         0x01) — identical to Go's
///         `golang.org/x/crypto/sha3.NewLegacyKeccak256`, NOT NIST SHA3
///         (pad 0x06) and NOT sha256. So D matches the Go
///         `warp.SignedCore.ID()` / `teleport.ComputeMessageHash`
///         byte-for-byte. A cross-language fixture test
///         (`TeleportZap.fixture.test.ts`, fed by
///         `warp/teleport/fixtures`) pins the equality.
///
///         D is the Warp message ID, the replay key, and the single value
///         every signature lane signs — each under its own tag ‖ D
///         (the "Prism" transcript). There is no RLP path, no codec
///         version, no 7-tuple abi.encode. One codec, one digest.
library TeleportZap {
    // ── ZAP kind discriminator (codec.go zapKindSignedCore) ──────────
    uint8 internal constant ZAP_KIND_SIGNED_CORE = 0x01;

    // ── Teleport binding version (teleport/payload.go) ───────────────
    //     v3 == the pure-PQ ZAP binding. Pinned on-chain so a stale relayer
    //     payload (v1 EIP-712 / v2 hybrid) cannot be replayed past the fork.
    uint8 internal constant TELEPORT_BINDING_VERSION = 3;

    // ── Fixed teleport payload size (1+8+20+32+20+1+8) ───────────────
    uint256 internal constant PAYLOAD_SIZE = 90;

    // ── Default Pulsar hash suite (message.go DefaultHashSuiteID) ─────
    string internal constant DEFAULT_HASH_SUITE = "Pulsar-SHA3";

    // ── Domain-separation tags (codec.go) ────────────────────────────
    //     D folds in the core; each lane prepends its tag to D so a
    //     signature in one lane can never be replayed into another.
    string internal constant CORE_DST  = "LUX-WARP-ZAP-CORE-v1";
    string internal constant BEAM_DST  = "LUX-WARP-ZAP-BEAM-v1";
    string internal constant PULSE_DST = "LUX-WARP-ZAP-PULSE-v1";
    string internal constant MLDSA_DST = "LUX-WARP-ZAP-MLDSA-v1";

    /// @notice The fixed 90-byte Teleport payload block — mirror of
    ///         `teleport/payload.go` MarshalBinary. Big-endian, no length
    ///         prefixes:
    ///
    ///           version(1) ‖ destChainId(u64) ‖ token(20) ‖ amount(32) ‖
    ///           recipient(20) ‖ vaultIsZero(1) ‖ nonce(u64)
    ///
    /// @dev    `amount` is the FULL 32-byte big-endian uint256 (no
    ///         leading-zero strip), produced by `bytes32(amount)` exactly
    ///         as Go's `big.Int.FillBytes`. `vaultIsZero` is the negation
    ///         of the Solidity "vault" flag: burn-and-mint (no vault) is
    ///         the 0x01 wire form.
    function teleportPayload(
        uint64  destChainId,
        address token,
        uint256 amount,
        address recipient,
        bool    vaultIsZero,
        uint64  nonce
    ) internal pure returns (bytes memory) {
        return abi.encodePacked(
            TELEPORT_BINDING_VERSION,            // 1
            destChainId,                         // 8  (u64 BE)
            token,                               // 20
            bytes32(amount),                     // 32 (FULL big-endian)
            recipient,                           // 20
            vaultIsZero ? uint8(1) : uint8(0),   // 1
            nonce                                // 8  (u64 BE)
        );
    }

    /// @notice The canonical SignedCore c14n preimage — mirror of
    ///         `message.go` marshalZAP:
    ///
    ///           kind(0x01) ‖ networkID(u32) ‖ sourceChainID(32) ‖
    ///           nebulaRoot(32) ‖ keyEraID(u64) ‖ generation(u64) ‖
    ///           u32(len(suite)) ‖ suite ‖ u32(len(payload)) ‖ payload
    ///
    /// @dev    Every integer is fixed-width big-endian; every variable
    ///         field is u32-BE length-prefixed. This is exactly the ZAP
    ///         total-order-canonical TLV discipline.
    function coreC14n(
        uint32  networkID,
        bytes32 sourceChainID,
        bytes32 nebulaRoot,
        uint64  keyEraID,
        uint64  generation,
        string memory hashSuite,
        bytes  memory payload
    ) internal pure returns (bytes memory) {
        return abi.encodePacked(
            ZAP_KIND_SIGNED_CORE,                  // 1
            networkID,                             // 4  (u32 BE)
            sourceChainID,                         // 32
            nebulaRoot,                            // 32
            keyEraID,                              // 8  (u64 BE)
            generation,                            // 8  (u64 BE)
            uint32(bytes(hashSuite).length),       // 4  (u32 BE length)
            bytes(hashSuite),                      // len(suite)
            uint32(payload.length),                // 4  (u32 BE length)
            payload                                // len(payload)
        );
    }

    /// @notice D = keccak256(CORE_DST ‖ core_c14n).
    function digest(bytes memory core) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(CORE_DST, core));
    }

    /// @notice D for an explicit-lineage SignedCore. Used by the claim
    ///         path, where the PQ lineage is carried in the envelope.
    function messageHash(
        uint32  networkID,
        bytes32 sourceChainID,
        bytes32 nebulaRoot,
        uint64  keyEraID,
        uint64  generation,
        string memory hashSuite,
        bytes  memory payload
    ) internal pure returns (bytes32) {
        return digest(
            coreC14n(networkID, sourceChainID, nebulaRoot, keyEraID, generation, hashSuite, payload)
        );
    }

    /// @notice D for a locally-originated teleport message: zero PQ
    ///         lineage + the default hash suite — exactly the SignedCore
    ///         `warp.NewSignedCore` builds and `teleport.ComputeMessageHash`
    ///         hashes. Used by the burn path.
    function teleportMessageHash(
        uint32  networkID,
        bytes32 sourceChainID,
        uint64  destChainId,
        address token,
        uint256 amount,
        address recipient,
        bool    vaultIsZero,
        uint64  nonce
    ) internal pure returns (bytes32) {
        bytes memory payload =
            teleportPayload(destChainId, token, amount, recipient, vaultIsZero, nonce);
        return messageHash(networkID, sourceChainID, bytes32(0), 0, 0, DEFAULT_HASH_SUITE, payload);
    }

    // ── Per-lane domain-separated signing messages (codec.go) ────────
    //     Each is `tag ‖ D` raw — exactly the bytes the Go lane verifiers
    //     hand to their primitive (`bls.Verify(_, _, BeamSigningBytes(D))`,
    //     `corona.Verify(_, string(PulseSigningBytes(D)), _)`, the ML-DSA
    //     precompile over `MLDSASigningBytes(D)`). No pre-hash, no extra
    //     framing.

    /// @notice "LUX-WARP-ZAP-BEAM-v1" ‖ D — the BLS Beam lane message.
    function beamMsg(bytes32 d) internal pure returns (bytes memory) {
        return abi.encodePacked(BEAM_DST, d);
    }

    /// @notice "LUX-WARP-ZAP-PULSE-v1" ‖ D — the Pulsar Pulse lane message.
    function pulseMsg(bytes32 d) internal pure returns (bytes memory) {
        return abi.encodePacked(PULSE_DST, d);
    }

    /// @notice "LUX-WARP-ZAP-MLDSA-v1" ‖ D — the ML-DSA cert-set lane message.
    function mldsaMsg(bytes32 d) internal pure returns (bytes memory) {
        return abi.encodePacked(MLDSA_DST, d);
    }
}
