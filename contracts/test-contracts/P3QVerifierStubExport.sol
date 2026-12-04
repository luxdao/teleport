// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Re-export so Hardhat compiles the upstream stub for tests/deploys.
//
// The canonical audit-gated `P3QVerifierStub` lives in
// `@luxdao/p3q-evm`. Solidity has no first-class "re-export" — we get
// the same effect by `import`ing the upstream artifact from a file
// that lives under Hardhat's `sources` path. This ensures
// `hre.ethers.getContractFactory("P3QVerifierStub")` resolves to the
// upstream contract without duplicating any verifier logic locally.
//
// Test-only path because the production deploy script wires the same
// upstream artifact directly (via `@luxdao/p3q-evm`); this file exists
// solely to thread Hardhat's compilation discovery.
import "@luxdao/p3q-evm/src/P3QVerifierStub.sol";
