// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title WarpZapDigest
/// @notice Canonical Warp ZAP message digest D, byte-identical to the Go
///         reference (github.com/luxfi/warp: message.go marshalZAP +
///         teleport/payload.go ComputeMessageHash). HARD-FORK LOCKSTEP — the
///         on-chain bridge MUST recompute the SAME D the Lux validator set
///         signed, or no cross-chain message ever verifies.
///
/// D = keccak256("LUX-WARP-ZAP-CORE-v1" || core), where
///   core = 0x01                              // zapKindSignedCore
///        || uint32_be(networkId)
///        || sourceChainId                    // 32 bytes
///        || bytes32(0)                        // SourceNebulaRoot (teleport: 0)
///        || uint64_be(0)                      // SourceKeyEraID   (teleport: 0)
///        || uint64_be(0)                      // SourceGeneration (teleport: 0)
///        || uint32_be(11) || "Pulsar-SHA3"    // HashSuiteID (DefaultHashSuiteID)
///        || uint32_be(90) || teleportPayload  // Payload
/// and the FIXED 90-byte teleport payload =
///   uint8(3) || uint64_be(destChainId) || token(20) || bytes32(amount)
///   || recipient(20) || uint8(vaultIsZero) || uint64_be(nonce)
///
/// abi.encodePacked encodes integers big-endian and addresses as 20 bytes, so
/// the packed bytes match Go's marshalZAP appendU8/appendU32/appendU64/
/// appendFixed/appendVar exactly.
library WarpZapDigest {
    string private constant CORE_DST   = "LUX-WARP-ZAP-CORE-v1";
    string private constant HASH_SUITE = "Pulsar-SHA3"; // warp DefaultHashSuiteID (11 bytes)
    uint8  private constant ZAP_KIND   = 0x01;           // zapKindSignedCore
    uint8  private constant TP_VERSION = 3;              // TeleportBindingVersion

    /// @notice The fixed 90-byte teleport payload. `vaultIsZero` is the wire
    ///         form — the NEGATION of the bridge "vault" bool (burn-and-mint /
    ///         no-vault is the 0x01 wire form).
    function teleportPayload(
        uint64 destChainId,
        address token,
        uint256 amount,
        address recipient,
        bool vaultIsZero,
        uint64 nonce
    ) internal pure returns (bytes memory p) {
        p = abi.encodePacked(
            TP_VERSION,
            destChainId,
            token,
            bytes32(amount),
            recipient,
            vaultIsZero ? uint8(1) : uint8(0),
            nonce
        );
        // invariant by construction: p.length == 90
    }

    /// @notice Compute D for a teleport transfer. `sourceChainId` is the
    ///         32-byte Lux source chain id; `networkId` the source primary
    ///         network id — together they are the ZAP core's source identity.
    function computeD(
        uint32 networkId,
        bytes32 sourceChainId,
        uint64 destChainId,
        address token,
        uint256 amount,
        address recipient,
        bool vaultIsZero,
        uint64 nonce
    ) internal pure returns (bytes32) {
        bytes memory payload = teleportPayload(destChainId, token, amount, recipient, vaultIsZero, nonce);
        bytes memory core = abi.encodePacked(
            ZAP_KIND,
            networkId,
            sourceChainId,
            bytes32(0),                       // SourceNebulaRoot
            uint64(0),                        // SourceKeyEraID
            uint64(0),                        // SourceGeneration
            uint32(bytes(HASH_SUITE).length), // 11
            HASH_SUITE,
            uint32(payload.length),           // 90
            payload
        );
        return keccak256(abi.encodePacked(CORE_DST, core));
    }
}
