# Teleport Bridge - AI Assistant Documentation

## Overview

Lux Teleport Protocol is a secure cross-chain bridge using Multi-Party Compute (MPC) nodes for oracle operations and threshold signatures. This v2 implementation includes comprehensive security fixes addressing signature mismatch, replay attacks, malleability, parameter spoofing, and oracle over-trust vulnerabilities.

## Security Architecture

### Protocol Security (v2)

1. **EIP-712 Typed Data Signing**: All signatures use structured EIP-712 format instead of string concatenation, preventing malleability and encoding mismatches.

2. **Destination Binding**: The `bridgeBurn()` function commits destination data (toChainId, recipient, vault, nonce) into the on-chain event. Oracle nodes derive all claim fields from logs, never from request parameters.

3. **ClaimId-Based Replay Protection**: Claims are tracked by `claimId = keccak256(abi.encode(...all claim fields...))` instead of signature bytes, preventing ECDSA malleability exploits.

4. **Token Whitelisting**: Only admin-approved tokens can be bridged, preventing malicious token contract attacks.

5. **Role Separation**: Distinct ADMIN_ROLE, ORACLE_ROLE, and PAUSER_ROLE with proper access control.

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

- **EIP-712 Domain**: `TeleportBridge` version `2`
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

- `POST /api/v2/signature` - Request claim signature
- `GET /api/v2/claim/:claimId` - Get claim status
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

All 24 tests passing:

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
4. Update API to v2 endpoints (POST /api/v2/signature)
5. Update frontend to call bridgeBurn with destination params
6. Update claim flow to use new signature format

## Dependencies

Contracts use latest stable versions:
- Hardhat 2.22.19
- OpenZeppelin Contracts 5.2.0
- ethers 6.13.5
- TypeScript 5.7.3

---

*Last Updated: 2025-12-27*
*Version: 1.1.0*
*Test Status: 36/36 passing*
