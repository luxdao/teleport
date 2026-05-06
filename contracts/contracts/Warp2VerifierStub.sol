// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "./interfaces/IWarp2Verifier.sol";

/// @title Warp2VerifierStub
/// @notice Reference / development stub of `IWarp2Verifier`. NOT
///         FOR PRODUCTION USE.
/// @dev    Production verification of Warp 2.0 envelopes (BLS
///         aggregate over BLS12-381, ML-DSA-65 per FIPS 204, Pulsar
///         lattice threshold over the Pulsar / Ringtail kernel) is
///         performed by Lux EVM precompiles:
///
///           - BLS12-381 verify     → LP-2311 / EIP-2537
///           - ML-DSA-65 verify     → LP-2517 (Lux post-quantum
///                                     signature precompile,
///                                     FIPS 204)
///           - Pulsar Pulse verify  → LP-2312 (Pulsar threshold
///                                     verifier precompile, calls
///                                     into `github.com/luxfi/pulsar`
///                                     kernel)
///
///         On non-Lux destination chains the same envelope is
///         verified by a Solidity-only verifier of the Beam lane plus
///         a Z-Chain Groth16 rollup of the ML-DSA cert set (see
///         LP-105 §"HorizonCertificate"); that path uses the BN254
///         pairing precompile (0x08, EIP-1108).
///
///         This stub exposes the IWarp2Verifier surface so that
///         BridgeV2 deployments and unit tests can be exercised
///         end-to-end without the full precompile suite. It accepts
///         envelopes whose `messageHash` has been registered via
///         `setExpected(messageHash, true)` by an admin. It is
///         deliberately trust-bearing and MUST be replaced before
///         any production deployment.
contract Warp2VerifierStub is IWarp2Verifier {
    address public immutable admin;
    uint8   public immutable flags;

    /// @dev allow-list of pre-registered message hashes.
    mapping(bytes32 => bool) public expected;

    event Registered(bytes32 indexed messageHash, bool ok);

    error NotAdmin();
    error InvalidEnvelope();

    constructor(address _admin, uint8 _flags) {
        admin = _admin;
        flags = _flags;
    }

    /// @notice Register a `messageHash` as a valid envelope target.
    ///         Stub-only; in production the verifier performs full
    ///         cryptographic verification.
    function setExpected(bytes32 messageHash, bool ok) external {
        if (msg.sender != admin) revert NotAdmin();
        expected[messageHash] = ok;
        emit Registered(messageHash, ok);
    }

    /// @inheritdoc IWarp2Verifier
    function verify(Envelope calldata env) external view returns (bool) {
        // Production verifier (precompile dispatch, NOT in stub):
        //
        //   require(_verifyBeam(env), "beam");                  // 0x0f BLS pairing
        //   if (env.mldsaCertSet.length > 0)
        //       require(_verifyCertSet(env), "cert-set");       // LP-2517 precompile
        //   if (env.pulseSignature.length > 0)
        //       require(_verifyPulse(env), "pulse");            // LP-2312 precompile
        //
        // The bytes layouts are documented in WARP2_BRIDGE.md §3
        // and `github.com/luxfi/warp/envelope.go`.

        // Stub: accept iff the messageHash has been pre-registered
        // and the envelope is structurally non-trivial.
        if (env.messageHash == bytes32(0)) return false;
        if (env.blsAggregate.length == 0)  return false;
        return expected[env.messageHash];
    }

    /// @inheritdoc IWarp2Verifier
    function policyFlags() external view returns (uint8) {
        return flags;
    }
}
