# Teleport Bridge - AI Assistant Documentation

## Overview

Lux Teleport Protocol is a secure cross-chain bridge using Multi-Party Compute (MPC) nodes for oracle operations and threshold signatures. This implementation includes comprehensive security fixes addressing signature mismatch, replay attacks, malleability, parameter spoofing, and oracle over-trust vulnerabilities.

## Canonical Implementation

The canonical bridge implementation lives in:
- **Contracts**: `~/work/lux/standard/contracts/bridge/`
- **Reference**: `~/work/lux/teleport/contracts/contracts/`

All production deployments (~/work/lux/bridge) should import from the standard repo.

## Security Architecture

### Protocol Security

1. **EIP-712 Typed Data Signing**: All signatures use structured EIP-712 format instead of string concatenation, preventing malleability and encoding mismatches.

2. **Destination Binding**: The `bridgeBurn()` function commits destination data (toChainId, recipient, vault, nonce) into the on-chain event. Oracle nodes derive all claim fields from logs, never from request parameters.

3. **ClaimId-Based Replay Protection**: Claims are tracked by `claimId = keccak256(abi.encode(...all claim fields...))` instead of signature bytes, preventing ECDSA malleability exploits.

4. **Token Whitelisting**: Only admin-approved tokens can be bridged, preventing malicious token contract attacks.

5. **Role Separation**: Distinct ADMIN_ROLE, ORACLE_ROLE, and PAUSER_ROLE with proper access control.

---

## Trustless Bridge Roadmap

### Current: MPC Oracle Bridge (v1.1.0)

The current implementation uses MPC (Multi-Party Compute) oracles:
- 2-of-3 threshold signatures
- Oracle nodes watch for burn events
- Sign claims for minting on destination chain
- **Trust assumption**: Majority of MPC nodes are honest

### Future: Trustless Light Client Bridge

For Ethereum ↔ Lux trustless bridging without MPC oracles:

#### 1. Light Client Verification

Deploy light clients on each chain to verify the other chain's consensus:

**On Lux (verify Ethereum):**
```solidity
contract EthereumLightClient {
    // Verify Ethereum beacon chain sync committee signatures
    // Update finalized headers every ~27 hours
    function verifyHeader(BeaconBlockHeader header, bytes[] signatures) external;
    function verifyStorageProof(bytes32 stateRoot, address account, bytes32 slot, bytes proof) external;
}
```

**On Ethereum (verify Lux):**
```solidity
contract LuxLightClient {
    // Verify Lux validator BLS signatures (Quasar consensus)
    // Verify P-Chain validator set changes
    function verifyHeader(LuxBlockHeader header, bytes signature) external;
    function verifyReceiptProof(bytes32 receiptRoot, bytes proof) external;
}
```

#### 2. Storage/Receipt Proofs

Instead of oracle signatures, users submit Merkle proofs:

```solidity
function claimWithProof(
    bytes32 burnTxHash,
    bytes calldata receiptProof,     // Merkle proof of receipt inclusion
    bytes calldata headerProof,       // Proof header is finalized
    ClaimData calldata claim
) external {
    // 1. Verify header is finalized via light client
    require(lightClient.isFinalized(claim.sourceBlockHash));
    
    // 2. Verify receipt proof against receipts root
    bytes32 receiptRoot = lightClient.getReceiptsRoot(claim.sourceBlockHash);
    require(verifyReceiptProof(receiptRoot, receiptProof, claim.burnTxHash));
    
    // 3. Extract and verify burn event from receipt
    BurnEvent memory burn = decodeBurnEvent(receiptProof);
    require(burn.toChainId == block.chainid);
    require(burn.recipient == msg.sender);
    
    // 4. Mint tokens
    token.bridgeMint(burn.recipient, burn.amount);
}
```

#### 3. ZK State Proofs

For faster finality and lower gas costs, use ZK proofs. The verifier
plugged into `IVerifier` is profile-dependent: for off-chain bridges
to a classical L1 EVM (Ethereum mainnet, etc.) a Groth16 or PLONK
verifier is the cheap-gas option and is acceptable because the
relying party is itself classical; for **Lux Z-Chain anchor verification
under `LUX_STRICT_E2E_PQ`** the verifier MUST be a STARK backend
(`ProofPolicySTARKFRISHA3PQ`) — Groth16 / PLONK / KZG are refused in
that slot regardless of operator flag.

The Solidity surface for this is `contracts/StrictPQProfileGate.sol`,
a one-function library (`refuseUnderStrictPQ`) that mirrors
`contract.RefuseUnderStrictPQ` in `~/work/lux/node/quasar/contract`.
Verifiers declare their backend via `IVerifier.policyId()` and the
gate decides whether the verifier is allowed in the active profile
slot. Verification logic and policy enforcement stay decomplected:
the verifier does its job, the gate decides admissibility.

**ZK-SNARK Verification (classical-compat bridge to L1 EVM):**
```solidity
contract ZKBridge {
    IVerifier public verifier;  // Groth16 or Plonk verifier (classical-compat only;
                                // refused in the Z-Chain proof slot under strict-PQ)
    
    function claimWithZKProof(
        bytes calldata proof,        // ZK proof of state transition
        bytes32 publicInputHash,     // Hash of claim data
        ClaimData calldata claim
    ) external {
        // Verify succinct proof of:
        // 1. Source chain finality
        // 2. Burn event inclusion
        // 3. Correct claim derivation
        require(verifier.verify(proof, publicInputHash));
        
        token.bridgeMint(claim.recipient, claim.amount);
    }
}
```

**Benefits:**
- Constant verification cost (~200-400k gas)
- No trust assumptions (cryptographic security)
- Fast finality (no waiting for light client updates)

#### 4. Range Proofs for Privacy

For private bridging (amounts hidden):

```solidity
contract PrivateBridge {
    // Pedersen commitments for amounts
    function bridgeBurnPrivate(
        address token,
        bytes32 amountCommitment,    // Pedersen commitment
        bytes calldata rangeProof,   // Bulletproof that amount > 0 and < 2^64
        uint256 toChainId,
        address recipient
    ) external {
        require(verifyRangeProof(amountCommitment, rangeProof));
        // Burn committed amount (ZK balance check)
    }
}
```

### Implementation Priority

| Phase | Feature | Trust Model | Timeline |
|-------|---------|-------------|----------|
| 1.1.0 ✅ | MPC Oracles (secure) | 2-of-3 honest | Current |
| 1.2.0 | Light Client | Cryptographic | Q2 2025 |
| 1.3.0 | Receipt Proofs | Trustless | Q2 2025 |
| 1.4.0 | ZK Proofs | Trustless + Fast | Q3 2025 |
| 1.5.0 | Range Proofs | Private + Trustless | Q4 2025 |

### Research Areas

1. **Ethereum Beacon Chain Light Client**
   - Sync committee verification (512 validators)
   - ~27 hour finality for updates
   - See: EIP-4788, Lodestar

2. **Lux Consensus Verification**
   - BLS multi-signatures from validators
   - P-Chain for validator set changes
   - Quasar consensus proofs

3. **ZK Circuits**
   - Ethereum block header verification in circuit
   - MPT (Merkle Patricia Trie) proof verification
   - Receipt decoding and event extraction

4. **Cross-Chain Standards**
   - ERC-7683: Cross Chain Intents
   - ERC-7786: Cross-Chain Messages
   - IBC (Cosmos) style proofs

---

## Package Structure

```
teleport/
├── contracts/           # Solidity smart contracts
│   └── contracts/
│       ├── Bridge.sol         # Main bridge (EIP-712, role-based)
│       ├── ERC20B.sol         # Bridgeable token
│       └── IBridgeToken.sol   # Token interface
├── api/                 # Bridge API service
│   └── src/
│       └── bridge.ts          # POST endpoints, event parsing
├── mpc/                 # MPC signing service
│   └── src/
│       └── teleporter.ts      # Secure MPC signing
├── app/                 # Frontend UI
└── multi-party-ecdsa/   # MPC library
```

## Smart Contracts

### Bridge.sol

The main bridge contract with security features:

- **EIP-712 Domain**: `TeleportBridge` version `1`
- **CLAIM_TYPEHASH**: For typed claim verification
- **Roles**:
  - `ADMIN_ROLE`: Token whitelist, oracle management, fee config
  - `ORACLE_ROLE`: Granted to MPC signers
  - `PAUSER_ROLE`: Emergency pause capability

**Key Functions:**

```solidity
// Burn tokens with committed destination (all data in event)
function bridgeBurn(
    address token,
    uint256 amount,
    uint256 toChainId,
    address recipient,
    bool vault
) external returns (bytes32 burnId);

// Mint tokens with EIP-712 signature verification
function bridgeMint(
    ClaimData calldata claim,
    bytes calldata signature
) external returns (bytes32 claimId);
```

**BridgeBurned Event:**

```solidity
event BridgeBurned(
    bytes32 indexed burnId,
    address indexed token,
    address indexed sender,
    uint256 amount,
    uint256 toChainId,
    address recipient,
    bool vault,
    uint256 nonce
);
```

### ERC20B.sol

Bridgeable token with role-based access:

- `BRIDGE_ROLE`: Only bridge contracts can mint/burn
- `Pausable`: Emergency token freeze
- Proper event emissions

## API Service (api/src/bridge.ts)

TypeScript service with security improvements:

### Endpoints

- `POST /api/signature` - Request claim signature
- `GET /api/claim/:claimId` - Get claim status
- `GET /health` - Health check

### Security Features

1. **POST Only**: Sensitive data in request body, not URL
2. **Event Parsing**: All claim fields derived from on-chain logs
3. **Rate Limiting**: 100 requests per 15 minutes per IP
4. **Helmet**: Security headers
5. **Input Validation**: Strict hex format validation

### Request/Response

```typescript
// Request
interface SignatureRequest {
  burnTxHash: string;   // 0x-prefixed 32-byte hex
  fromChainId: number;  // Source chain ID
  logIndex: number;     // Event log index
}

// Response
interface SignatureResponse {
  claimId: string;
  burnTxHash: string;
  logIndex: number;
  token: string;
  amount: string;
  toChainId: number;
  recipient: string;
  vault: boolean;
  nonce: number;
  deadline: number;
  signature: string;
}
```

## MPC Service (mpc/src/teleporter.ts)

Secure MPC signing with:

1. **spawn()** instead of exec() - No shell injection
2. **Strict hex validation**: `/^[0-9a-f]{64}$/i`
3. **Bounded retries**: Exponential backoff, max 3 attempts
4. **Process management**: Timeout and cleanup
5. **Graceful shutdown**: SIGTERM handling

### Pluggable threshold-signer bus (mpc/src/signers/)

`MPC_SCHEME` env var selects the signer; default `ecdsa` is byte-identical
to the legacy GG18 path. Each scheme exposes `policyId()` for the
`StrictPQProfileGate` to consult.

| MPC_SCHEME       | policyId                          | Implementation                          |
|------------------|-----------------------------------|-----------------------------------------|
| `ecdsa`          | `ECDSA-SECP256K1-GG18`            | spawn(gg18_sign_client) — existing flow |
| `cggmp21`        | `ECDSA-SECP256K1-CGGMP21`         | Stub — TODO pick @pier-wallet/mpc-ecdsa-wasm or @leo-003/cggmp-wasm |
| `frost`          | `SCHNORR-SECP256K1-FROST-RFC9591` | `@noble/curves` `secp256k1_FROST` (real) |
| `pulsar`         | `PULSAR-M-LWE-FIPS204T`           | JSON-RPC client → luxfi/pulsar daemon   |
| `corona`         | `CORONA-R-LWE-RINGTAIL`           | JSON-RPC client → luxfi/corona daemon   |
| `double-lattice` | `DOUBLE-LATTICE-PULSAR+CORONA`    | Composition: u32_be(len)‖pulsar‖corona  |

Adding a scheme = one file in `mpc/src/signers/` + one case in the
registry (`signers/index.ts`). All schemes implement the same
`ThresholdSigner` interface (`sign`, `verify`, `keygenInit/Round/Finish`).

Daemon RPC surface required for `pulsar` / `corona`:

```
pulsar.keygen { threshold, participants } -> { publicKey, shares: [hex] }
pulsar.sign   { messageHex, pubKeyHex }   -> { signatureHex }
pulsar.verify { messageHex, signatureHex, pubKeyHex } -> { ok }
```
(same shape under the `corona.*` namespace). Neither daemon currently
exposes this surface — `pulsar/ref/go/cmd/genkat` and
`corona/cmd/*_oracle/` are vector generators, not long-running services.
Follow-up: ship `pulsard` / `coronad` with the above JSON-RPC methods.

## Configuration

### api/settings.json

```json
{
  "RPC": { "<chainId>": "<rpc_url>" },
  "Bridges": { "<chainName>": "<address>" },
  "AllowedTokens": { "<token>": { "<chain>": "<address>" } },
  "NetNames": { "<chainId>": "<chainName>" },
  "DB": "<mongodb_password>",
  "SigningManagers": { "0": "<url>" },
  "KeyStore": { "0": "<filename>" },
  "MaxRetries": 3,
  "RetryDelayMs": 2000
}
```

### mpc/settings.json

```json
{
  "RPC": { "<chainId>": "<rpc_url>" },
  "Teleporter": { "<chainName>": "<address>" },
  "NetNames": { "<chainId>": "<chainName>" },
  "DB": "<mongodb_password>",
  "SigningManagers": { "0": "<url>" },
  "MPCPeers": { "0": "<host>, <ip>" },
  "KeyStore": { "0": "<filename>" },
  "SMTimeout": "1"
}
```

## Development

### Prerequisites

- Node.js 18+
- MongoDB
- Hardhat (for contracts)

### Build

```bash
# Contracts
cd contracts && pnpm install && pnpm build

# API
cd api && pnpm install && pnpm build

# MPC
cd mpc && pnpm install && pnpm build
```

### Test

```bash
# Contracts
cd contracts && pnpm test

# API
cd api && pnpm test

# MPC
cd mpc && pnpm test
```

## Security Checklist

### Contract Security

- [x] EIP-712 typed data signatures
- [x] ClaimId-based replay protection
- [x] Token whitelisting
- [x] Role separation (ADMIN, ORACLE, PAUSER)
- [x] ReentrancyGuard on external functions
- [x] Pausable for emergencies
- [x] SafeERC20 for token transfers
- [x] Fee rate caps (max 10%)
- [x] Zero address validation

### API/MPC Security

- [x] POST endpoints for sensitive operations
- [x] Derive all claim fields from chain logs
- [x] Strict hex validation
- [x] spawn() instead of exec()
- [x] Rate limiting
- [x] Helmet security headers
- [x] Bounded retries with backoff
- [x] Graceful shutdown

## Test Results

All 36 tests passing:

```
  Lux Teleport Bridge
    Deployment
      ✔ Should set the correct admin
      ✔ Should initialize with correct domain separator
    Token Allowlist
      ✔ Should allow admin to add tokens
      ✔ Should prevent non-admin from adding tokens
    Bridge Burn
      ✔ Should burn tokens and emit event with destination data
      ✔ Should reject burn for non-allowed tokens
      ✔ Should reject burn with zero amount
    Bridge Mint with EIP-712 Signatures
      ✔ Should mint tokens with valid oracle signature
      ✔ Should reject replay of same claim
      ✔ Should reject expired claims
      ✔ Should reject invalid oracle signature
    Pausability
      ✔ Should allow pauser to pause
      ✔ Should reject burns when paused
    Oracle Management
      ✔ Should allow admin to activate/deactivate oracles
    Fee Configuration
      ✔ Should allow admin to update fees
      ✔ Should reject fee rate above maximum
      ✔ Should correctly deduct fees on mint
    Adversarial Tests
      ✔ Should reject burn to same chain
      ✔ Should reject burn to chain 0
      ✔ Should reject burn to zero recipient
      ✔ Should reject mint to zero recipient
      ✔ Should reject mint when paused
      ✔ Should reject signature from deactivated oracle
      ✔ Should reject emergency withdraw from non-admin
      ✔ Should reject setting zero address as oracle
      ✔ Should reject mint with zero amount
      ✔ Should reject mint for non-allowed token
      ✔ Should handle signature with manipulated s-value (malleability)

  ERC20B (Bridgeable Token)
    Deployment
      ✔ Should set correct name and symbol
      ✔ Should grant admin role to deployer
    Bridge Operations
      ✔ Should allow bridge to mint
      ✔ Should allow bridge to burn
      ✔ Should reject mint from non-bridge
      ✔ Should reject burn from non-bridge
    Pausability
      ✔ Should allow admin to pause
      ✔ Should reject transfers when paused

  36 passing (546ms)
```

## Migration from v1

1. Deploy new Bridge.sol with EIP-712 support
2. Configure token whitelist
3. Add oracle addresses with ORACLE_ROLE
4. Update API to POST endpoints (/api/signature)
5. Update frontend to call bridgeBurn with destination params
6. Update claim flow to use new signature format

## EVM Precompiles for ZK Operations

### BN254/alt_bn128 (EIP-1108) - Ready ✅

Essential for Groth16 SNARK verification. Lux EVM chains have these active from genesis:

| Address | Precompile | Gas (EIP-1108) | Status |
|---------|-----------|----------------|--------|
| 0x06 | ECADD | 150 | Active |
| 0x07 | ECMUL | 6,000 | Active |
| 0x08 | ECPAIRING | 45,000 + 34,000/pair | Active |

**Verification:**
- `github.com/luxfi/geth/core/vm/contracts.go` contains full implementation
- `params.Bn256AddGasIstanbul = 150` (EIP-1108 repricing)
- Fork config: `berlinBlock: 0` means EIP-1108 pricing is active
- Both evm and coreth import from `github.com/luxfi/geth/core/vm`

### BLS12-381 (EIP-2537) - Ready for Prague ✅

For BLS signature verification and future Quasar consensus proofs:

| Address | Precompile | Gas |
|---------|-----------|-----|
| 0x0b | G1Add | 375 |
| 0x0c | G1MultiExp | 12,000 |
| 0x0d | G2Add | 600 |
| 0x0e | G2MultiExp | 22,500 |
| 0x0f | Pairing | 37,700 + 32,600/pair |
| 0x10 | MapG1 | 5,500 |
| 0x11 | MapG2 | 23,800 |

Available in `PrecompiledContractsPrague`. Enable by setting `pragueTime` in chain config.

### Usage for Trustless Bridge

The BN254 / BLS12-381 EVM precompiles are kept available so Lux EVM
chains can verify classical proofs and BLS signatures cheaply when
bridging to an external classical L1 EVM. Under `LUX_STRICT_E2E_PQ`
these precompiles are NOT used in the Z-Chain proof slot — that slot
is gated to `ProofPolicySTARKFRISHA3PQ` (STARK / FRI / SHA-3) and
classical pairings / BLS aggregates are refused at the profile gate.
The examples below describe the classical-compat path.

**Z-Chain Groth16 Verification (classical-compat bridge to L1 EVM only;
NOT canonical under strict-PQ):**
```solidity
// Verify Groth16 proof using BN254 pairing
function verifyProof(
    uint256[2] memory a,
    uint256[2][2] memory b,
    uint256[2] memory c,
    uint256[] memory input
) public view returns (bool) {
    // Uses 0x08 ECPAIRING precompile
    // Gas: 45,000 + 34,000 * numPairs
}
```

**Quasar Consensus Verification (classical-compat profile only;
refused under strict-PQ):**
```solidity
// Verify BLS aggregate signature using BLS12-381
function verifyQuasarSignature(
    bytes memory signature,
    bytes32 message,
    bytes[] memory publicKeys
) public view returns (bool) {
    // Uses 0x0f BLS12-381 pairing precompile
    // Requires Prague upgrade
    // NOT canonical under LUX_STRICT_E2E_PQ — strict-PQ chains use
    // Pulsar / Pulsar-M threshold signatures (luxfi/pulsar,
    // luxfi/pulsar-m) instead of BLS aggregates for finality.
}
```

## Dependencies

Contracts use latest stable versions:
- Hardhat 2.22.19
- OpenZeppelin Contracts 5.2.0
- ethers 6.13.5
- TypeScript 5.7.3

---

## Privacy Layer (v1.2.0)

### Overview

The privacy layer extends Teleport with fully private bridging using:
- **FHE (Fully Homomorphic Encryption)** for encrypted amounts
- **Bulletproof Range Proofs** for withdrawal verification
- **UTXO-style Notes** for X-Chain integration
- **Z-Chain Private AMM** for shielded swaps

### Architecture

```
┌─────────────────┐     ┌──────────────────┐     ┌─────────────────┐
│   X-Chain       │────▶│   ZNote          │────▶│   Z-Chain AMM   │
│   (UTXO)        │     │   (Notes)        │     │   (FHE Swaps)   │
└─────────────────┘     └──────────────────┘     └─────────────────┘
                              │                         │
                              ▼                         ▼
                        ┌──────────────────┐     ┌─────────────────┐
                        │  PrivateBridge   │────▶│   Dark Pools    │
                        │  (Bulletproofs)  │     │   (Hidden)      │
                        └──────────────────┘     └─────────────────┘
```

### Privacy Contracts

#### PrivateBridge.sol

Main private bridge with FHE deposits and range proof withdrawals:

```solidity
// Deposit with FHE-encrypted amount
function deposit(
    bytes32 commitment,       // Pedersen commitment: C = vG + rH
    bytes calldata encryptedAmount  // FHE-encrypted amount
) external payable returns (uint256 leafIndex);

// Withdraw with Bulletproof range proof
function withdraw(
    WithdrawalProof calldata proof
) external returns (bool);

// Dark pool swap (hidden order matching)
function darkPoolSwap(
    bytes32 inputNullifier,
    bytes32 outputCommitment,
    address tokenIn,
    address tokenOut,
    bytes calldata swapProof
) external returns (bool);
```

**Features:**
- Merkle tree (depth 20) for commitment tracking
- Nullifier-based double-spend prevention
- FHE public key for amount encryption
- Cross-chain private deposits

#### ZNote.sol

UTXO-style notes for X-Chain integration:

```solidity
struct Note {
    bytes32 commitment;      // Pedersen commitment
    bytes32 nullifierHash;   // For spending
    bytes32 assetId;         // X-Chain asset ID
    uint256 leafIndex;
    uint64 timestamp;
}

// Import X-Chain UTXO as shielded note
function importFromXChain(
    XChainUTXO calldata utxo,
    bytes calldata encryptedAmount,
    bytes32 noteCommitment,
    bytes calldata warpProof
) external returns (uint256 noteIndex);

// Export note back to X-Chain
function exportToXChain(
    bytes32 nullifier,
    bytes32 merkleRoot,
    bytes32[] calldata merkleProof,
    bytes calldata spendProof,
    bytes32 destinationAddress,
    uint256 amount
) external returns (bytes32 exportId);

// Swap via Z-Chain AMM
function zChainSwap(
    bytes32 inputNullifier,
    bytes32 outputCommitment,
    bytes32 assetIn,
    bytes32 assetOut,
    bytes calldata swapProof
) external returns (bool);
```

#### ZChainAMM.sol

Private AMM using FHE for encrypted reserves and trades:

```solidity
struct EncryptedReserve {
    bytes encryptedReserve0;   // FHE-encrypted
    bytes encryptedReserve1;   // FHE-encrypted
    bytes encryptedK;          // Encrypted k = x*y
}

struct PrivatePool {
    bytes32 poolId;
    bytes32 asset0;
    bytes32 asset1;
    EncryptedReserve reserves;
    uint24 fee;               // Fee in basis points
    bool initialized;
}

// Create private pool
function createPool(
    bytes32 asset0,
    bytes32 asset1,
    uint24 fee,
    bytes calldata initialReserve0,
    bytes calldata initialReserve1
) external returns (bytes32 poolId);

// Execute private swap
function privateSwap(
    bytes32 poolId,
    bytes32 inputNullifier,
    bytes32 outputCommitment,
    bytes calldata encryptedAmountIn,
    bytes calldata encryptedMinOut,
    bytes calldata swapProof
) external returns (bool);

// Get encrypted quote (only decipherable by requester)
function getEncryptedQuote(
    bytes32 poolId,
    bytes calldata encryptedAmountIn,
    bool zeroForOne
) external view returns (bytes memory encryptedAmountOut);
```

**FHE Operations:**
- `_fheAdd()`: Encrypted addition
- `_fheSub()`: Encrypted subtraction
- `_fheMul()`: Encrypted multiplication
- `_fheDiv()`: Encrypted division
- `_fheSqrt()`: Encrypted square root (for constant product)

#### BulletproofVerifier.sol

Bulletproof range proof verification using BN254 precompiles:

```solidity
struct BulletproofProof {
    uint256[2] A;           // Vector commitment
    uint256[2] S;           // Blinding commitment
    uint256[2] T1;          // Polynomial commitment
    uint256[2] T2;          // Polynomial commitment
    uint256 tauX;           // Blinding factor
    uint256 mu;             // Blinding factor
    uint256 t;              // Inner product result
    uint256[2][] L;         // Left vector (log2(n))
    uint256[2][] R;         // Right vector (log2(n))
    uint256 a;              // Final scalar
    uint256 b;              // Final scalar
}

// Verify value is in [0, 2^n)
function verify(
    BulletproofProof calldata proof,
    uint256[2] memory V,    // Pedersen commitment
    uint256 n               // Bit range (e.g., 64)
) external view returns (bool);
```

**Precompile Usage:**
- 0x06 (ECADD): Elliptic curve addition
- 0x07 (ECMUL): Elliptic curve scalar multiplication
- Uses BN254 curve for efficient verification

### Security Model

| Component | Privacy | Trust Model |
|-----------|---------|-------------|
| Deposits | Hidden amounts (FHE) | FHE key holder |
| Withdrawals | Hidden amounts (ZK) | Cryptographic |
| Transfers | Hidden sender/receiver | Nullifier privacy |
| Swaps | Hidden orders (FHE) | FHE + AMM formula |
| X-Chain | UTXO linkage hidden | Warp message proofs |

### Integration with TFHE

Uses `~/work/lux/tfhe` library:
- FheUint8-256 for encrypted integers
- TFHE precompiles on Z-Chain
- Homomorphic operations for AMM math

### Dark Pool Integration

Connects to `~/work/lux/dex` hidden order infrastructure:
- Shielded order matching
- MEV-resistant execution
- Cross-chain dark pool swaps

### Test Results

```
  Lux Privacy Bridge
    PrivateBridge
      ✔ Should accept a shielded deposit
      ✔ Should reject duplicate commitments
      ✔ Should update Merkle root after deposit
      ✔ Should accept a withdrawal with valid range proof
      ✔ Should reject double-spend (same nullifier)
      ✔ Should execute a dark pool swap
    ZNote (X-Chain Integration)
      ✔ Should import UTXO from X-Chain as note
      ✔ Should execute private note transfer
      ✔ Should swap notes via Z-Chain AMM
    ZChainAMM (Private AMM)
      ✔ Should create a private pool
      ✔ Should execute private swap
      ✔ Should add/remove liquidity
    BulletproofVerifier
      ✔ Should return generator points

  59 passing (3s)
  1 pending (BN254 precompile - requires Lux EVM)
```

### Deployment Order

1. Deploy `BulletproofVerifier` (standalone)
2. Deploy `PrivateBridge` with FHE public key
3. Deploy `ZNote` with Warp messenger address
4. Deploy `ZChainAMM` on Z-Chain subnet
5. Configure token/asset allowlists
6. Set destination bridges for cross-chain

---

## PrivateTeleport - Cross-Chain Privacy Bridge

### Overview

PrivateTeleport enables fully private cross-chain transfers by combining:
- **Warp Protocol**: Cross-chain messaging with BLS aggregated signatures
- **ZNote**: UTXO-style shielded notes with FHE-encrypted values
- **Z-Chain AMM**: Fully homomorphic private swap execution
- **Bulletproofs**: Range proofs for withdrawal verification

### Architecture

```
┌──────────────────────────────────────────────────────────────────────────┐
│                        PRIVATE TELEPORT FLOW                              │
├──────────────────────────────────────────────────────────────────────────┤
│                                                                           │
│  X-Chain (XVM)          Z-Chain (Privacy)          C-Chain (EVM)         │
│  ─────────────          ─────────────────          ──────────────        │
│                                                                           │
│  ┌─────────────┐        ┌──────────────┐          ┌──────────────┐       │
│  │   UTXO      │───────▶│    ZNote     │─────────▶│   Wrapped    │       │
│  │   Lock      │  Warp  │  (Shielded)  │  Export  │   Token      │       │
│  └─────────────┘        └──────────────┘          └──────────────┘       │
│         │                      │                         │                │
│         │                      ▼                         │                │
│         │               ┌──────────────┐                 │                │
│         │               │  ZChainAMM   │                 │                │
│         │               │  (FHE Swap)  │                 │                │
│         │               └──────────────┘                 │                │
│         │                      │                         │                │
│         ▼                      ▼                         ▼                │
│  ┌──────────────────────────────────────────────────────────────┐        │
│  │                    PRIVACY GUARANTEES                         │        │
│  │  • Amount: Hidden via FHE encryption + Pedersen commitments  │        │
│  │  • Sender: Hidden via nullifier indistinguishability         │        │
│  │  • Swap:   Hidden via homomorphic AMM computation            │        │
│  │  • MEV:    Protected via minimum shield blocks               │        │
│  └──────────────────────────────────────────────────────────────┘        │
│                                                                           │
└──────────────────────────────────────────────────────────────────────────┘
```

### Contract Addresses

| Contract | Address | Chain |
|----------|---------|-------|
| PrivateTeleport | `0x0...420` | Z-Chain |
| ZNote | `0x0...421` | Z-Chain |
| ZChainAMM | `0x0...422` | Z-Chain |
| PrivateBridge | `0x0...423` | Z-Chain |
| Warp Precompile | `0x0200...05` | All chains |

### API

#### initiateTeleport
```solidity
function initiateTeleport(
    bytes calldata warpMessage,    // Signed Warp message from X-Chain
    bytes32 commitment,            // Pedersen commitment to amount
    bytes32 encryptedAmount,       // FHE-encrypted amount
    address recipient,             // Destination address
    bytes32 destChain,             // Destination chain ID
    bytes32 destAsset,             // Destination asset (for swap)
    bool privateSwap               // Whether to swap via ZChainAMM
) external returns (bytes32 teleportId)
```

#### executePrivateSwap
```solidity
function executePrivateSwap(
    bytes32 teleportId,
    bytes32 poolId,                // Z-Chain AMM pool
    bytes32 minOutput,             // FHE-encrypted minimum output
    bytes calldata proof           // ZK proof of valid swap
) external
```

#### exportToDestination
```solidity
function exportToDestination(
    bytes32 teleportId,
    bytes calldata rangeProof,     // Bulletproof range proof
    bytes32 nullifier,             // Nullifier to spend note
    bytes32[] calldata merkleProof // Merkle proof of note
) external
```

### TypeScript Integration

```typescript
import { usePrivateTeleport } from '@luxfi/exchange/bridge'

function PrivateTeleportUI() {
  const { teleport, executeSwap, exportToDestination, currentState } = usePrivateTeleport()

  const handleTeleport = async () => {
    // 1. Initiate (amount is encrypted, commitment created)
    const teleportId = await teleport({
      sourceChain: LUX_CHAINS.xChain.chainId,
      destChain: LUX_CHAINS.cChain.chainId,
      sourceAsset: '0x...',
      amount: 1000000000000000000n, // 1 token
      recipient: '0x...',
      privateSwap: true,
      deadline: Math.floor(Date.now() / 1000) + 3600,
    })

    // 2. Optional: Private swap on Z-Chain
    await executeSwap(teleportId, '0x...poolId', 990000000000000000n)

    // 3. Export to destination (generates range proof)
    await exportToDestination(teleportId)
  }

  return <button onClick={handleTeleport}>Private Teleport</button>
}
```

### Privacy Guarantees

| Property | Mechanism | Assurance |
|----------|-----------|-----------|
| Amount Privacy | FHE + Pedersen | Information-theoretic |
| Sender Privacy | Nullifier unlinkability | Cryptographic |
| Receiver Privacy | Note encryption | FHE security |
| Swap Privacy | Homomorphic computation | FHE security |
| MEV Protection | Minimum shield blocks | Protocol enforced |
| Double-spend | Nullifier registry | Consensus |

### Security Considerations

1. **FHE Key Management**: The FHE public key is stored in ZNote; private key is distributed via threshold scheme
2. **Range Proofs**: Bulletproofs ensure amounts are valid without revealing values
3. **Nullifier Security**: Spending requires knowledge of commitment preimage + spending key
4. **MEV Protection**: `MIN_SHIELD_BLOCKS = 5` prevents same-block attacks
5. **Warp Verification**: All cross-chain messages verified via BLS aggregate signatures (67% quorum)

---

*Last Updated: 2026-01-01*
*Version: 1.3.0*
*New: PrivateTeleport integration with Warp atomic swaps*
*Test Status: 59/60 passing (1 pending)*
