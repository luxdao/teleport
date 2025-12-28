// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "./ILightClient.sol";

/**
 * @title ILuxLightClient
 * @notice Interface for Lux blockchain light client verification
 * @dev Verifies Lux Snow consensus using BLS multi-signatures from validators
 * 
 * Lux uses Snow consensus (Snowman for linear chains) where blocks are finalized
 * when a sufficient number of validators vote for them. This light client verifies:
 * 1. BLS aggregate signatures from validators
 * 2. Validator set from P-Chain
 */
interface ILuxLightClient is ILightClient {
    /// @notice Lux block header structure (C-Chain)
    struct LuxBlockHeader {
        bytes32 parentHash;
        bytes32 sha3Uncles;
        address coinbase;
        bytes32 stateRoot;
        bytes32 transactionsRoot;
        bytes32 receiptsRoot;
        bytes logsBloom;
        uint256 difficulty;
        uint256 blockNumber;
        uint256 gasLimit;
        uint256 gasUsed;
        uint256 timestamp;
        bytes extraData;
        bytes32 mixHash;
        uint64 nonce;
        uint256 baseFeePerGas;
        bytes32 blockHash;
    }

    /// @notice Validator info structure
    struct ValidatorInfo {
        bytes32 nodeId;         // 20-byte NodeID
        bytes blsPublicKey;     // BLS12-381 public key
        uint256 weight;         // Stake weight
        uint64 startTime;
        uint64 endTime;
    }

    /// @notice Block attestation with BLS signature
    struct BlockAttestation {
        bytes32 blockHash;
        uint64 blockNumber;
        bytes signature;        // Aggregated BLS signature
        bytes signerBits;       // Bitmap of which validators signed
    }

    /// @notice Emitted when validator set is updated
    event ValidatorSetUpdated(uint256 indexed epoch, bytes32 validatorSetRoot, uint256 totalWeight);

    /// @notice Submit a block attestation with BLS signature
    /// @param header The block header being attested
    /// @param attestation The BLS attestation from validators
    function submitAttestation(
        LuxBlockHeader calldata header,
        BlockAttestation calldata attestation
    ) external;

    /// @notice Update the validator set from P-Chain proof
    /// @param validators New validator set
    /// @param proof Merkle proof of validator set in P-Chain state
    function updateValidatorSet(
        ValidatorInfo[] calldata validators,
        bytes calldata proof
    ) external;

    /// @notice Get the current validator set root
    /// @return The Merkle root of current validators
    function validatorSetRoot() external view returns (bytes32);

    /// @notice Get the total stake weight of current validators
    /// @return The total weight
    function totalValidatorWeight() external view returns (uint256);

    /// @notice Get the minimum signature weight required for finality
    /// @return The threshold weight (typically 67% of total)
    function signatureThreshold() external view returns (uint256);

    /// @notice Verify a BLS signature against the current validator set
    /// @param message The signed message
    /// @param signature The aggregated BLS signature
    /// @param signerBits Bitmap indicating which validators signed
    /// @return True if signature is valid and meets threshold
    function verifySignature(
        bytes32 message,
        bytes calldata signature,
        bytes calldata signerBits
    ) external view returns (bool);
}
