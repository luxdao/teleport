// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/access/AccessControl.sol";
import "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import "@openzeppelin/contracts/utils/Pausable.sol";
import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import "./IBridgeToken.sol";
import "./interfaces/IWarp2Verifier.sol";
import "./interfaces/IVerifier.sol";
import "@luxdao/p3q-evm/src/IP3QVerifier.sol";
import "@luxdao/pq-profile-ids/src/OnlyStrictPQ.sol";
import "@luxdao/pq-profile-ids/src/IPolicyId.sol";
import "./StrictPQProfileGate.sol";
import "./lib/WarpZapDigest.sol";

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
contract BridgeV2 is AccessControl, ReentrancyGuard, Pausable, OnlyStrictPQ {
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
    ///         (see `EnvelopeV2.ID()` in lux.network/warp/envelope.go).
    mapping(bytes32 => bool) public usedMessages;

    /// @notice This chain's Warp ZAP source identity, set once at deploy.
    ///         The digest D binds the source as (networkId, sourceChainId);
    ///         `burn` uses these (this chain is the source). They MUST match
    ///         the values the Lux validator set signs, or no claim verifies.
    uint32  public immutable networkId;
    bytes32 public immutable sourceChainId;

    /// @notice Token whitelist.
    mapping(address => bool) public allowedTokens;

    /// @notice Per-asset minimum policy flag override. Address(0) =
    ///         use minPolicyFlags. Higher = stricter.
    mapping(address => uint8) public assetMinPolicyFlags;

    // ─── Strict-PQ profile gate ───────────────────────────────────
    /// @notice Active end-to-end profile for this bridge instance.
    ///         One of `StrictPQProfileGate.PROFILE_CLASSICAL_COMPAT`
    ///         or `StrictPQProfileGate.PROFILE_QUASAR_STRICT_PQ`.
    ///         Read by `claim` / `claimWithProof` before doing any
    ///         verifier work — the verifier does its job, the gate
    ///         decides admissibility (decomplected).
    bytes32 public activeProfile;

    /// @notice ZK-proof slot verifier whose `policyId()` is checked
    ///         against `activeProfile` by `StrictPQProfileGate`.
    ///         Distinct from `verifier` (the Warp 2.0 envelope
    ///         verifier): a deployment may run classical Beam+ML-DSA
    ///         envelope verification AND additionally plug a STARK
    ///         proof verifier into this slot for the strict-PQ path.
    IVerifier public activeVerifier;

    /// @notice P3Q verifier for `claimWithProof`. Default is the
    ///         audit-gated stub which rejects every proof. Real
    ///         verifier ships post-`lux.network/p3q` audit.
    IP3QVerifier public p3qVerifier;

    /// @notice EXTCODEHASH allow-list for verifier contracts installed
    ///         into the strict-PQ slots. Defence-in-depth on top of the
    ///         `policyId()` allow-list (Section C residual, Red round 5):
    ///         a spoofed verifier with `policyId() == POLICY_STARK_FRI_SHA3_PQ`
    ///         but `verify()` returning `true` for any input would still
    ///         pass the policy-id check. The code-hash gate refuses to
    ///         install ANY verifier whose deployed bytecode hash is not
    ///         pre-allowed by `DEFAULT_ADMIN_ROLE` (multi-sig + timelock).
    ///
    ///         Role split:
    ///           - `DEFAULT_ADMIN_ROLE` (multi-sig + timelock): can add /
    ///             remove code hashes via `setAllowedVerifierCodeHash`.
    ///           - `ADMIN_ROLE` (operations key): can call
    ///             `setActiveProfile` / `setP3QVerifier`, but every
    ///             install under strict-PQ MUST refer to a pre-allowed
    ///             code hash. A compromised `ADMIN_ROLE` cannot install
    ///             a "true-returning" verifier — only swap among
    ///             already-vetted ones.
    mapping(bytes32 => bool) public allowedVerifierCodeHashes;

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
    event ProfileUpdated(bytes32 indexed profile, address indexed verifier);
    event P3QVerifierUpdated(address indexed verifier);
    event VerifierCodeHashAllowed(bytes32 indexed codeHash, bool allowed);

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
    error P3QProofRejected();
    error P3QVerifierUnset();
    error VerifierCodeHashNotAllowlisted(bytes32 codeHash);

    constructor(
        address _admin,
        address _verifier,
        address _feeRecipient,
        uint256 _feeRate,
        uint8   _minPolicyFlags,
        uint32  _networkId,
        bytes32 _sourceChainId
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
        networkId       = _networkId;
        sourceChainId   = _sourceChainId;

        // Default profile is classical-compat — no PQ gate fires.
        // Admin can switch to strict-PQ once a STARK verifier is wired.
        activeProfile   = StrictPQProfileGate.PROFILE_CLASSICAL_COMPAT;

        emit VerifierUpdated(_verifier, _minPolicyFlags);
        emit FeeConfigUpdated(_feeRecipient, _feeRate);
        emit ProfileUpdated(activeProfile, address(0));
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

        // D — the canonical Warp ZAP digest, byte-identical to the value the
        // Lux validator set signs (WarpZapDigest mirrors lux.network/warp
        // ComputeMessageHash; proven against the sol_compatible fixtures). This
        // chain is the SOURCE, so its ZAP identity (networkId, sourceChainId) is
        // bound; vaultIsZero is the negation of `vault` (burn-and-mint == 0x01).
        messageHash = WarpZapDigest.computeD(
            networkId,
            sourceChainId,
            r.destChainId,
            r.token,
            r.amount,
            r.recipient,
            !r.vault,
            uint64(nonce)
        );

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
        onlyStrictPQ(activeProfile, IPolicyId(address(activeVerifier)))
    {
        // Profile gate runs via the `onlyStrictPQ` modifier (from
        // @luxdao/pq-profile-ids/src/OnlyStrictPQ.sol) — single reusable
        // place for the BN254/BLS family refusal. Verifier behaviour
        // and admissibility policy stay decomplected.
        _processClaim(env, c);
    }

    /// @notice Claim authorised by a Warp 2.0 envelope AND a P3Q
    ///         post-quantum proof bound to the envelope hash.
    /// @dev    Strict-PQ flow:
    ///           1. Profile gate refuses non-PQ verifiers in the slot.
    ///           2. P3Q verifier checks `proof` against the envelope
    ///              hash. Until `lux.network/p3q` ships its post-audit
    ///              bodies, the default verifier is `P3QVerifierStub`
    ///              which always rejects (`AuditGatedReject` event).
    ///           3. Existing envelope-binding + mint logic runs.
    function claimWithProof(
        IWarp2Verifier.Envelope calldata env,
        ClaimData calldata c,
        bytes calldata proof
    )
        external
        nonReentrant
        whenNotPaused
    {
        if (address(p3qVerifier) == address(0)) revert P3QVerifierUnset();

        // 0. Profile gate fires FIRST — if the P3Q verifier carries a
        //    non-PQ policy under strict-PQ, refuse before even
        //    attempting verification. Uses the same canonical helper
        //    as the `onlyStrictPQ` modifier on `claim` so both paths
        //    refuse identically.
        _refuseUnderStrictPQ(activeProfile, IPolicyId(address(p3qVerifier)));

        // 1. P3Q proof check. Stub returns false; real verifier
        //    checks STARK / FRI over SHA-3.
        if (!p3qVerifier.verify(proof, env.messageHash)) {
            revert P3QProofRejected();
        }

        _processClaim(env, c);
    }

    function _processClaim(
        IWarp2Verifier.Envelope calldata env,
        ClaimData calldata c
    ) internal {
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
        // Recompute D from the envelope's source identity (networkId,
        // sourceChainId32) + this claim's transfer fields; it MUST equal the
        // signed messageHash. D binds the source chain cryptographically, so the
        // old separate sourceChainId equality check is subsumed. vaultIsZero is
        // the negation of `vault`.
        bytes32 expected = WarpZapDigest.computeD(
            env.sourceNetworkId,
            env.sourceChainId32,
            env.destChainId,
            c.token,
            c.amount,
            c.recipient,
            !c.vault,
            uint64(c.nonce)
        );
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

    /// @notice Set the active end-to-end profile and the ZK-proof slot
    ///         verifier that StrictPQProfileGate guards.
    /// @dev    Under classical-compat: any verifier (or `address(0)` to
    ///         leave the slot empty) is admissible. The gate is a no-op
    ///         in that profile.
    /// @dev    Under strict-PQ: the verifier MUST be a real contract
    ///         AND its `policyId()` MUST be in the canonical PQ
    ///         allow-list (STARK/FRI/SHA-3 PQ or ML-DSA-65 FIPS-204).
    ///         A spoofed verifier returning an unknown bytes32 is
    ///         refused at install time — admin cannot accidentally (or
    ///         maliciously) point the slot at a non-PQ backend, and
    ///         `address(0)` is refused so the slot can never silently
    ///         become a no-op while strict-PQ is active.
    function setActiveProfile(bytes32 _profile, address _verifier)
        external onlyRole(ADMIN_ROLE)
    {
        if (
            _profile != StrictPQProfileGate.PROFILE_CLASSICAL_COMPAT &&
            _profile != StrictPQProfileGate.PROFILE_QUASAR_STRICT_PQ
        ) {
            revert StrictPQProfileGate.UnknownProfile(_profile);
        }
        if (_profile == StrictPQProfileGate.PROFILE_QUASAR_STRICT_PQ) {
            if (_verifier == address(0)) {
                revert StrictPQProfileGate.VerifierUnsetUnderStrictPQ(_profile);
            }
            bytes32 policy = IPolicyId(_verifier).policyId();
            if (
                policy != StrictPQProfileGate.POLICY_STARK_FRI_SHA3_PQ &&
                policy != StrictPQProfileGate.POLICY_MLDSA65_FIPS204
            ) {
                revert StrictPQProfileGate.VerifierRefusedUnderStrictPQ(_profile, policy);
            }
            // Defence-in-depth: EXTCODEHASH allow-list. Section C
            // residual (Red round 5) — a spoofed verifier whose
            // `policyId()` returns POLICY_STARK_FRI_SHA3_PQ but whose
            // `verify()` returns true for any input would still pass
            // the policy-id check above. The code-hash gate refuses
            // install unless DEFAULT_ADMIN_ROLE (multi-sig + timelock)
            // has pre-allowed this exact bytecode.
            bytes32 ch;
            assembly { ch := extcodehash(_verifier) }
            if (!allowedVerifierCodeHashes[ch]) {
                revert VerifierCodeHashNotAllowlisted(ch);
            }
        }
        activeProfile  = _profile;
        activeVerifier = IVerifier(_verifier);
        emit ProfileUpdated(_profile, _verifier);
    }

    /// @notice Set the P3Q verifier used by `claimWithProof`.
    /// @dev    `address(0)` is permitted and disables `claimWithProof`
    ///         (subsequent calls revert with `P3QVerifierUnset`). When
    ///         a non-zero verifier is installed, its `policyId()` MUST
    ///         be `POLICY_STARK_FRI_SHA3_PQ` — this slot is specifically
    ///         for STARK/FRI proofs, NOT a general PQ verifier slot.
    ///         ML-DSA-65 belongs in the envelope cert set, not here. A
    ///         spoofed-policy verifier is refused at install time.
    function setP3QVerifier(address _p3qVerifier) external onlyRole(ADMIN_ROLE) {
        if (_p3qVerifier != address(0)) {
            bytes32 policy = IP3QVerifier(_p3qVerifier).policyId();
            if (policy != StrictPQProfileGate.POLICY_STARK_FRI_SHA3_PQ) {
                revert StrictPQProfileGate.VerifierRefusedUnderStrictPQ(
                    StrictPQProfileGate.PROFILE_QUASAR_STRICT_PQ,
                    policy
                );
            }
            // Same EXTCODEHASH allow-list as setActiveProfile. A
            // spoofed P3Q verifier whose `policyId()` returns
            // POLICY_STARK_FRI_SHA3_PQ but whose `verify()` returns
            // true for any input cannot be installed without
            // DEFAULT_ADMIN_ROLE first allow-listing its code hash.
            bytes32 ch;
            assembly { ch := extcodehash(_p3qVerifier) }
            if (!allowedVerifierCodeHashes[ch]) {
                revert VerifierCodeHashNotAllowlisted(ch);
            }
        }
        p3qVerifier = IP3QVerifier(_p3qVerifier);
        emit P3QVerifierUpdated(_p3qVerifier);
    }

    /// @notice Allow / disallow a verifier-contract bytecode hash for
    ///         strict-PQ install. Restricted to `DEFAULT_ADMIN_ROLE`
    ///         (multi-sig + timelock) — distinct from `ADMIN_ROLE`
    ///         which can only swap among already-allowed code hashes.
    /// @dev    Section C residual fix (Red round 5). Compromising the
    ///         operations key (`ADMIN_ROLE`) no longer means installing
    ///         a "true-returning" verifier — only the timelocked
    ///         governance role can extend the allow-list. Gas cost:
    ///         ~5k for the SSTORE plus one event.
    function setAllowedVerifierCodeHash(bytes32 codeHash, bool allowed)
        external onlyRole(DEFAULT_ADMIN_ROLE)
    {
        allowedVerifierCodeHashes[codeHash] = allowed;
        emit VerifierCodeHashAllowed(codeHash, allowed);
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
