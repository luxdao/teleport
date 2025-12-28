// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title ILightClient
 * @notice Base interface for cross-chain light client verification
 * @dev Implementations verify foreign chain consensus and provide header/state access
 */
interface ILightClient {
    /// @notice Emitted when a new header is finalized
    event HeaderFinalized(uint256 indexed blockNumber, bytes32 indexed blockHash, bytes32 stateRoot);

    /// @notice Check if a block hash is finalized (confirmed by consensus)
    /// @param blockHash The block hash to check
    /// @return True if the block is finalized
    function isFinalized(bytes32 blockHash) external view returns (bool);

    /// @notice Get the state root for a finalized block
    /// @param blockHash The finalized block hash
    /// @return The state root of the block
    function getStateRoot(bytes32 blockHash) external view returns (bytes32);

    /// @notice Get the receipts root for a finalized block
    /// @param blockHash The finalized block hash
    /// @return The receipts root of the block
    function getReceiptsRoot(bytes32 blockHash) external view returns (bytes32);

    /// @notice Get the latest finalized block number
    /// @return The latest finalized block number
    function latestFinalizedBlock() external view returns (uint256);

    /// @notice Get the chain ID this light client verifies
    /// @return The chain ID
    function sourceChainId() external view returns (uint256);
}
