// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "./ILightClient.sol";

/**
 * @title IEthereumLightClient
 * @notice Interface for Ethereum Beacon Chain light client verification
 * @dev Verifies Ethereum consensus using sync committee signatures (512 validators)
 * 
 * The Ethereum Beacon Chain uses a sync committee of 512 validators that rotates
 * every ~27 hours (256 epochs). This light client verifies:
 * 1. Sync committee BLS signatures on block headers
 * 2. Merkle proofs connecting execution layer to beacon state
 */
interface IEthereumLightClient is ILightClient {
    /// @notice Beacon block header structure
    struct BeaconBlockHeader {
        uint64 slot;
        uint64 proposerIndex;
        bytes32 parentRoot;
        bytes32 stateRoot;
        bytes32 bodyRoot;
    }

    /// @notice Execution payload header (post-Merge)
    struct ExecutionPayloadHeader {
        bytes32 parentHash;
        address feeRecipient;
        bytes32 stateRoot;
        bytes32 receiptsRoot;
        bytes32 logsBloom;
        bytes32 prevRandao;
        uint64 blockNumber;
        uint64 gasLimit;
        uint64 gasUsed;
        uint64 timestamp;
        bytes32 extraData;
        uint256 baseFeePerGas;
        bytes32 blockHash;
        bytes32 transactionsRoot;
        bytes32 withdrawalsRoot;
    }

    /// @notice Sync committee update structure
    struct SyncCommitteeUpdate {
        BeaconBlockHeader attestedHeader;
        bytes32 nextSyncCommitteeRoot;
        bytes32[] nextSyncCommitteeBranch;
        BeaconBlockHeader finalizedHeader;
        bytes32[] finalityBranch;
        bytes syncCommitteeBits;        // 512 bits indicating which validators signed
        bytes syncCommitteeSignature;   // Aggregated BLS signature
    }

    /// @notice Emitted when sync committee is updated
    event SyncCommitteeUpdated(uint64 indexed period, bytes32 syncCommitteeRoot);

    /// @notice Update the light client with a new sync committee period
    /// @param update The sync committee update proof
    function updateSyncCommittee(SyncCommitteeUpdate calldata update) external;

    /// @notice Update with a finality proof for a specific header
    /// @param update The update containing the finality proof
    function updateFinality(SyncCommitteeUpdate calldata update) external;

    /// @notice Get the current sync committee root
    /// @return The SSZ root of the current sync committee
    function currentSyncCommitteeRoot() external view returns (bytes32);

    /// @notice Get the next sync committee root (if known)
    /// @return The SSZ root of the next sync committee
    function nextSyncCommitteeRoot() external view returns (bytes32);

    /// @notice Get the current sync committee period
    /// @return The current period number
    function currentPeriod() external view returns (uint64);

    /// @notice Verify an execution payload is part of a finalized beacon block
    /// @param beaconBlockRoot The finalized beacon block root
    /// @param executionPayload The execution payload header
    /// @param proof Merkle proof connecting execution payload to beacon block
    /// @return True if the proof is valid
    function verifyExecutionPayload(
        bytes32 beaconBlockRoot,
        ExecutionPayloadHeader calldata executionPayload,
        bytes32[] calldata proof
    ) external view returns (bool);
}
