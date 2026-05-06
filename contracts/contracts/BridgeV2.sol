// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/access/AccessControl.sol";
import "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import "@openzeppelin/contracts/utils/Pausable.sol";
import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import "./IBridgeToken.sol";
import "./interfaces/IWarp2Verifier.sol";

/// @title BridgeV2
/// @notice Teleport bridge authorised by Lux Warp 2.0 envelopes
///         instead of EIP-712 oracle signatures.
/// @dev    Replaces `Bridge.sol`'s ECDSA / oracle-key trust anchor
///         with a Warp 2.0 envelope verifier (Beam BLS aggregate +
///         ML-DSA cert set + Pulsar Pulse). The envelope carries the
///         attestation of the Lux validator set at a specific epoch;
///         the destination chain reduces to a stateless verifier
///         call plus replay protection.
///
///         For external-asset custody (BTC, ETH on Ethereum, …) the
///         underlying private material lives in M-Chain T-Chain
///         threshold custody (LP-7330). BridgeV2 is the destination-
///         chain endpoint of the protocol; it never holds raw keys.
///
///         See `WARP2_BRIDGE.md` for the full architecture and
///         migration plan (Phase 1 → Phase 5).
contract BridgeV2 is AccessControl, ReentrancyGuard, Pausable {
    using SafeERC20 for IERC20;

    // ─── Roles ────────────────────────────────────────────────────
    bytes32 public constant ADMIN_ROLE  = keccak256("ADMIN_ROLE");
    bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");

    // ─── Constants ────────────────────────────────────────────────
    uint256 public constant MAX_FEE_RATE   = 1e17;  // 10%
    uint256 public constant FEE_DENOMINATOR = 1e18;

    // ─── State ────────────────────────────────────────────────────
    /// @notice The Warp 2.0 envelope verifier (precompile dispatcher
    ///         on Lux EVM, Solidity verifier on external chains).
    IWarp2Verifier public verifier;

    /// @notice Required policy flags (matches IWarp2Verifier.policyFlags()).
    ///         Asset-specific overrides may demand stricter policies.
    uint8 public minPolicyFlags;

    uint256 public feeRate;
    address public feeRecipient;
    uint256 public burnNonce;

    /// @notice Replay protection: env.messageHash => consumed.
    ///         The Warp 2.0 envelope ID is keccak256 of the canonical
    ///         UnsignedMessage and is identical to the v1 Message ID
    ///         (see `EnvelopeV2.ID()` in luxfi/warp/envelope.go).
    mapping(bytes32 => bool) public usedMessages;

    /// @notice Token whitelist.
    mapping(address => bool) public allowedTokens;

    /// @notice Per-asset minimum policy flag override. Address(0) =
    ///         use minPolicyFlags. Higher = stricter.
    mapping(address => uint8) public assetMinPolicyFlags;

    // ─── Structs ──────────────────────────────────────────────────
    struct BurnRequest {
        address token;
        uint256 amount;
        uint64  destChainId;
        address recipient;
        bool    vault;       // true: lock; false: burn-and-mint
    }

    struct ClaimData {
        uint64  sourceChainId;
        uint64  destChainId;
        address token;
        uint256 amount;
        address recipient;
        bool    vault;
        uint256 nonce;
    }

    // ─── Events ───────────────────────────────────────────────────
    event BridgeBurnedV2(
        bytes32 indexed messageHash,
        address indexed token,
        address indexed sender,
        uint256 amount,
        uint64  destChainId,
        address recipient,
        bool    vault,
        uint256 nonce
    );

    event BridgeMintedV2(
        bytes32 indexed messageHash,
        address indexed token,
        address indexed recipient,
        uint256 amount,
        uint256 fee,
        uint256 epoch
    );

    event VerifierUpdated(address indexed verifier, uint8 minPolicyFlags);
    event TokenAllowlistUpdated(address indexed token, bool allowed);
    event AssetPolicyUpdated(address indexed token, uint8 flags);
    event FeeConfigUpdated(address indexed recipient, uint256 rate);

    // ─── Errors ───────────────────────────────────────────────────
    error TokenNotAllowed(address token);
    error InvalidAmount();
    error InvalidRecipient();
    error InvalidChainId();
    error InvalidVerifier();
    error InvalidPolicy(uint8 want, uint8 got);
    error EnvelopeBindingMismatch();
    error EnvelopeRejected();
    error MessageAlreadyUsed(bytes32 messageHash);
    error InvalidFeeRate();
    error InvalidFeeRecipient();

    constructor(
        address _admin,
        address _verifier,
        address _feeRecipient,
        uint256 _feeRate,
        uint8   _minPolicyFlags
    ) {
        if (_admin == address(0))         revert InvalidRecipient();
        if (_verifier == address(0))      revert InvalidVerifier();
        if (_feeRecipient == address(0))  revert InvalidFeeRecipient();
        if (_feeRate > MAX_FEE_RATE)      revert InvalidFeeRate();

        _grantRole(DEFAULT_ADMIN_ROLE, _admin);
        _grantRole(ADMIN_ROLE,         _admin);
        _grantRole(PAUSER_ROLE,        _admin);

        verifier        = IWarp2Verifier(_verifier);
        feeRecipient    = _feeRecipient;
        feeRate         = _feeRate;
        minPolicyFlags  = _minPolicyFlags;

        emit VerifierUpdated(_verifier, _minPolicyFlags);
        emit FeeConfigUpdated(_feeRecipient, _feeRate);
    }

    // ─── User entrypoints ─────────────────────────────────────────

    /// @notice Burn (or vault) tokens and emit a Warp 2.0 message
    ///         that the Lux validator set will sign.
    /// @return messageHash The canonical envelope ID. Identical to
    ///         the value the validator set will sign and the value
    ///         the destination chain checks against `usedMessages`.
    function burn(BurnRequest calldata r)
        external
        nonReentrant
        whenNotPaused
        returns (bytes32 messageHash)
    {
        if (!allowedTokens[r.token])              revert TokenNotAllowed(r.token);
        if (r.amount == 0)                        revert InvalidAmount();
        if (r.recipient == address(0))            revert InvalidRecipient();
        if (r.destChainId == 0 || uint256(r.destChainId) == block.chainid) {
            revert InvalidChainId();
        }

        uint256 nonce = burnNonce++;

        // The hash MUST mirror the Warp 2.0 EnvelopeV2.ID() construction
        // documented in `github.com/luxfi/warp/envelope.go`. See
        // WARP2_BRIDGE.md §3.1 for the canonical UnsignedMessage layout.
        messageHash = keccak256(abi.encode(
            uint64(block.chainid),
            r.destChainId,
            r.token,
            r.amount,
            r.recipient,
            r.vault,
            nonce
        ));

        if (r.vault) {
            IERC20(r.token).safeTransferFrom(msg.sender, address(this), r.amount);
        } else {
            IBridgeToken(r.token).bridgeBurn(msg.sender, r.amount);
        }

        emit BridgeBurnedV2(
            messageHash,
            r.token,
            msg.sender,
            r.amount,
            r.destChainId,
            r.recipient,
            r.vault,
            nonce
        );
    }

    /// @notice Claim a cross-chain mint or vault release authorised
    ///         by a Warp 2.0 envelope.
    /// @dev    The envelope is verified by `verifier.verify()` (which
    ///         dispatches to BLS / ML-DSA / Pulsar precompiles per
    ///         the configured lane policy), then bound to `claim` by
    ///         hashing `claim` and checking equality with
    ///         `env.messageHash`. Replay protection uses the envelope
    ///         ID, identical across Warp 1.x and 2.0.
    function claim(
        IWarp2Verifier.Envelope calldata env,
        ClaimData calldata c
    )
        external
        nonReentrant
        whenNotPaused
    {
        // 1. Lane policy: the verifier's flags must meet the asset's
        //    minimum (or the global minimum when no override is set).
        uint8 want = assetMinPolicyFlags[c.token];
        if (want == 0) want = minPolicyFlags;
        uint8 got = verifier.policyFlags();
        if ((got & want) != want) revert InvalidPolicy(want, got);

        // 2. Envelope verification: BLS aggregate + (optional) ML-DSA
        //    cert set + (optional) Pulsar Pulse, all over messageHash.
        if (!verifier.verify(env)) revert EnvelopeRejected();

        // 3. Bind envelope to this claim — prevents an envelope for
        //    one transfer being replayed to authorise a different
        //    mint.
        if (env.destChainId != uint64(block.chainid)) revert InvalidChainId();
        if (env.sourceChainId != c.sourceChainId)     revert EnvelopeBindingMismatch();
        bytes32 expected = keccak256(abi.encode(
            c.sourceChainId,
            c.destChainId,
            c.token,
            c.amount,
            c.recipient,
            c.vault,
            c.nonce
        ));
        if (expected != env.messageHash) revert EnvelopeBindingMismatch();

        // 4. Replay protection.
        if (usedMessages[env.messageHash]) revert MessageAlreadyUsed(env.messageHash);
        usedMessages[env.messageHash] = true;

        // 5. Validation of mint preconditions.
        if (!allowedTokens[c.token])    revert TokenNotAllowed(c.token);
        if (c.amount == 0)              revert InvalidAmount();
        if (c.recipient == address(0))  revert InvalidRecipient();

        // 6. Fee + release.
        uint256 fee = (c.amount * feeRate) / FEE_DENOMINATOR;
        uint256 net = c.amount - fee;

        if (c.vault) {
            if (fee > 0) IERC20(c.token).safeTransfer(feeRecipient, fee);
            IERC20(c.token).safeTransfer(c.recipient, net);
        } else {
            IBridgeToken bt = IBridgeToken(c.token);
            if (fee > 0) bt.bridgeMint(feeRecipient, fee);
            bt.bridgeMint(c.recipient, net);
        }

        emit BridgeMintedV2(env.messageHash, c.token, c.recipient, net, fee, env.epoch);
    }

    // ─── Admin ────────────────────────────────────────────────────

    function setVerifier(address _verifier, uint8 _minPolicyFlags)
        external onlyRole(ADMIN_ROLE)
    {
        if (_verifier == address(0)) revert InvalidVerifier();
        verifier = IWarp2Verifier(_verifier);
        minPolicyFlags = _minPolicyFlags;
        emit VerifierUpdated(_verifier, _minPolicyFlags);
    }

    function setTokenAllowed(address token, bool allowed) external onlyRole(ADMIN_ROLE) {
        allowedTokens[token] = allowed;
        emit TokenAllowlistUpdated(token, allowed);
    }

    function setAssetPolicyFlags(address token, uint8 flags) external onlyRole(ADMIN_ROLE) {
        assetMinPolicyFlags[token] = flags;
        emit AssetPolicyUpdated(token, flags);
    }

    function setFeeConfig(address _feeRecipient, uint256 _feeRate)
        external onlyRole(ADMIN_ROLE)
    {
        if (_feeRecipient == address(0)) revert InvalidFeeRecipient();
        if (_feeRate > MAX_FEE_RATE)     revert InvalidFeeRate();
        feeRecipient = _feeRecipient;
        feeRate      = _feeRate;
        emit FeeConfigUpdated(_feeRecipient, _feeRate);
    }

    function pause()   external onlyRole(PAUSER_ROLE) { _pause();   }
    function unpause() external onlyRole(PAUSER_ROLE) { _unpause(); }
}
