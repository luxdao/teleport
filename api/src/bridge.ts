/**
 * Teleport Bridge API
 * 
 * Secure cross-chain bridge oracle service using EIP-712 typed signatures.
 * This service validates burn events on source chains and produces MPC signatures
 * for claiming on destination chains.
 * 
 * Security improvements:
 * - POST endpoints instead of GET (no sensitive data in URLs)
 * - Derive all claim fields from on-chain logs (no trust of request params)
 * - EIP-712 typed data signing for malleability protection
 * - Rate limiting and request validation
 * - Secure command execution for MPC signing
 */

import express, { Request, Response, NextFunction } from 'express';
import cors from 'cors';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import { ethers } from 'ethers';
import { spawn } from 'child_process';
import path from 'path';
import fs from 'fs';
import mongoose, { Schema, Document } from 'mongoose';

// ============ Types ============

interface Settings {
  RPC: Record<string, string>;
  Bridges: Record<string, string>;
  AllowedTokens: Record<string, Record<string, string>>;
  NetNames: Record<string, string>;
  DB: string;
  SigningManagers: Record<string, string>;
  KeyStore: Record<string, string>;
  MaxRetries: number;
  RetryDelayMs: number;
}

interface BurnEvent {
  burnId: string;
  token: string;
  sender: string;
  amount: bigint;
  toChainId: bigint;
  recipient: string;
  vault: boolean;
  nonce: bigint;
}

interface SignatureRequest {
  burnTxHash: string;
  fromChainId: number;
  logIndex: number;
}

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

interface ClaimDocument extends Document {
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
  createdAt: Date;
}

// ============ Configuration ============

const loadSettings = (): Settings => {
  const data = fs.readFileSync(path.join(__dirname, '..', 'settings.json'), 'utf8');
  return JSON.parse(data);
};

const settings = loadSettings();

// Strict-PQ gate. When STRICT_PQ=1 the api is intended to sign with
// ML-DSA-65 via the pq/pqSigner module. Until a PQ MPC daemon ships,
// the gate is informational — the signWithMPC path remains ECDSA and
// we warn loudly if STRICT_PQ is set without a PQ signer plugged in.
// See ./pq/pqSigner.ts for the ML-DSA-65 signing path that strict-PQ
// deployments will route through; this guard intentionally does not
// remove the ECDSA path (decomplected — the new PQ path is alongside,
// not in place of).
import { isStrictPQ } from './pq/pqSigner';
if (isStrictPQ()) {
  console.warn(
    'pqSigner: STRICT_PQ=1 set but bridge.ts still uses ECDSA MPC. ' +
    'Wire pq/pqSigner.signEnvelope into the signing path before ' +
    'enabling strict-PQ in production.',
  );
}

// EIP-712 Domain
const EIP712_DOMAIN = {
  name: 'TeleportBridge',
  version: '2',
};

// Bridge ABI for parsing events
const BRIDGE_ABI = [
  'event BridgeBurned(bytes32 indexed burnId, address indexed token, address indexed sender, uint256 amount, uint256 toChainId, address recipient, bool vault, uint256 nonce)',
];

// Claim type hash for EIP-712
const CLAIM_TYPEHASH = ethers.keccak256(
  ethers.toUtf8Bytes(
    'Claim(bytes32 burnTxHash,uint256 logIndex,address token,uint256 amount,uint256 toChainId,address recipient,bool vault,uint256 nonce,uint256 deadline)'
  )
);

// ============ Database ============

const ClaimSchema = new Schema<ClaimDocument>({
  claimId: { type: String, required: true, unique: true, index: true },
  burnTxHash: { type: String, required: true, index: true },
  logIndex: { type: Number, required: true },
  token: { type: String, required: true },
  amount: { type: String, required: true },
  toChainId: { type: Number, required: true },
  recipient: { type: String, required: true },
  vault: { type: Boolean, required: true },
  nonce: { type: Number, required: true },
  deadline: { type: Number, required: true },
  signature: { type: String, required: true },
  createdAt: { type: Date, default: Date.now },
});

const ClaimModel = mongoose.model<ClaimDocument>('Claim', ClaimSchema);

// ============ Providers ============

const getProvider = (chainId: number): ethers.JsonRpcProvider => {
  const rpcUrl = settings.RPC[chainId.toString()];
  if (!rpcUrl) {
    throw new Error(`No RPC configured for chain ${chainId}`);
  }
  return new ethers.JsonRpcProvider(rpcUrl);
};

// ============ Event Parsing ============

const parseBurnEvent = async (
  txHash: string,
  logIndex: number,
  chainId: number
): Promise<BurnEvent> => {
  const provider = getProvider(chainId);
  const receipt = await provider.getTransactionReceipt(txHash);

  if (!receipt) {
    throw new Error('Transaction not found');
  }

  if (receipt.status !== 1) {
    throw new Error('Transaction failed');
  }

  const bridgeAddress = settings.Bridges[settings.NetNames[chainId.toString()]];
  if (!bridgeAddress) {
    throw new Error(`No bridge configured for chain ${chainId}`);
  }

  // Find the specific log
  const log = receipt.logs[logIndex];
  if (!log) {
    throw new Error(`Log index ${logIndex} not found`);
  }

  // Verify log is from the bridge contract
  if (log.address.toLowerCase() !== bridgeAddress.toLowerCase()) {
    throw new Error('Log not from bridge contract');
  }

  // Parse the event
  const iface = new ethers.Interface(BRIDGE_ABI);
  const burnEventTopic = iface.getEvent('BridgeBurned')?.topicHash;

  if (log.topics[0] !== burnEventTopic) {
    throw new Error('Not a BridgeBurned event');
  }

  const parsed = iface.parseLog({
    topics: log.topics as string[],
    data: log.data,
  });

  if (!parsed) {
    throw new Error('Failed to parse event');
  }

  return {
    burnId: parsed.args.burnId,
    token: parsed.args.token,
    sender: parsed.args.sender,
    amount: parsed.args.amount,
    toChainId: parsed.args.toChainId,
    recipient: parsed.args.recipient,
    vault: parsed.args.vault,
    nonce: parsed.args.nonce,
  };
};

// ============ EIP-712 Signing ============

const computeClaimId = (
  burnTxHash: string,
  logIndex: number,
  token: string,
  amount: bigint,
  toChainId: bigint,
  recipient: string,
  vault: boolean,
  nonce: bigint,
  deadline: number
): string => {
  return ethers.keccak256(
    ethers.AbiCoder.defaultAbiCoder().encode(
      ['bytes32', 'uint256', 'address', 'uint256', 'uint256', 'address', 'bool', 'uint256', 'uint256'],
      [burnTxHash, logIndex, token, amount, toChainId, recipient, vault, nonce, deadline]
    )
  );
};

const computeDigest = (
  toChainId: number,
  bridgeAddress: string,
  burnTxHash: string,
  logIndex: number,
  token: string,
  amount: bigint,
  recipient: string,
  vault: boolean,
  nonce: bigint,
  deadline: number
): string => {
  // Domain separator
  const domainSeparator = ethers.keccak256(
    ethers.AbiCoder.defaultAbiCoder().encode(
      ['bytes32', 'bytes32', 'bytes32', 'uint256', 'address'],
      [
        ethers.keccak256(ethers.toUtf8Bytes('EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)')),
        ethers.keccak256(ethers.toUtf8Bytes(EIP712_DOMAIN.name)),
        ethers.keccak256(ethers.toUtf8Bytes(EIP712_DOMAIN.version)),
        toChainId,
        bridgeAddress,
      ]
    )
  );

  // Struct hash
  const structHash = ethers.keccak256(
    ethers.AbiCoder.defaultAbiCoder().encode(
      ['bytes32', 'bytes32', 'uint256', 'address', 'uint256', 'uint256', 'address', 'bool', 'uint256', 'uint256'],
      [CLAIM_TYPEHASH, burnTxHash, logIndex, token, amount, toChainId, recipient, vault, nonce, deadline]
    )
  );

  // EIP-712 digest
  return ethers.keccak256(
    ethers.solidityPacked(['bytes2', 'bytes32', 'bytes32'], ['0x1901', domainSeparator, structHash])
  );
};

// ============ MPC Signing ============

const signWithMPC = async (digest: string, retries = 0): Promise<string> => {
  const maxRetries = settings.MaxRetries || 3;
  const retryDelay = settings.RetryDelayMs || 2000;

  // Validate digest is proper hex
  if (!/^0x[0-9a-f]{64}$/i.test(digest)) {
    throw new Error('Invalid digest format');
  }

  const keyStore = settings.KeyStore['0'];
  const signingManager = settings.SigningManagers['0'];

  // Use spawn instead of exec for security (no shell injection)
  return new Promise((resolve, reject) => {
    const msgHash = digest.slice(2); // Remove 0x prefix
    const binPath = path.join(__dirname, '..', 'gg18_sign_client');

    const proc = spawn(binPath, [signingManager, keyStore, msgHash], {
      timeout: 60000, // 60 second timeout
    });

    let stdout = '';
    let stderr = '';

    proc.stdout.on('data', (data) => {
      stdout += data.toString();
    });

    proc.stderr.on('data', (data) => {
      stderr += data.toString();
    });

    proc.on('close', async (code) => {
      if (code !== 0) {
        console.error('MPC signing failed:', stderr);

        // Retry on transient errors
        if (retries < maxRetries && stderr.includes('elements in xs are not pairwise distinct')) {
          await new Promise((r) => setTimeout(r, retryDelay));
          resolve(signWithMPC(digest, retries + 1));
          return;
        }

        reject(new Error(`MPC signing failed: ${stderr}`));
        return;
      }

      try {
        // Parse signature from output
        const sigParts = stdout.split('sig_json')[1]?.split(',');
        if (!sigParts || sigParts.length < 3) {
          throw new Error('Invalid signature output');
        }

        const r = sigParts[0].replace(': ', '').replace(/['"]/g, '').trim();
        const s = sigParts[1].replace(/['"]/g, '').trim();
        const v = Number(sigParts[2].replace(/['"]/g, '')) === 0 ? '1b' : '1c';

        let signature = `0x${r}${s}${v}`;

        // Pad if needed
        if (signature.length < 132) {
          throw new Error('Signature too short');
        }

        // Handle odd length
        if (signature.length % 2 !== 0) {
          signature = '0x0' + signature.slice(2);
        }

        resolve(signature);
      } catch (err) {
        reject(err);
      }
    });

    proc.on('error', (err) => {
      reject(err);
    });
  });
};

// ============ Express App ============

const app = express();

// Security middleware
app.use(helmet());
app.use(cors());
app.use(express.json());
app.set('trust proxy', true);

// Rate limiting
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 100, // 100 requests per window
  message: { error: 'Too many requests, please try again later' },
  standardHeaders: true,
  legacyHeaders: false,
});

app.use('/api', limiter);

// Health check
app.get('/health', (req: Request, res: Response) => {
  res.json({ status: 'ok' });
});

// Main signature endpoint - POST only
app.post('/api/v2/signature', async (req: Request, res: Response) => {
  try {
    const { burnTxHash, fromChainId, logIndex } = req.body as SignatureRequest;

    // Validate inputs
    if (!burnTxHash || !/^0x[0-9a-f]{64}$/i.test(burnTxHash)) {
      res.status(400).json({ error: 'Invalid burnTxHash' });
      return;
    }

    if (!fromChainId || typeof fromChainId !== 'number') {
      res.status(400).json({ error: 'Invalid fromChainId' });
      return;
    }

    if (typeof logIndex !== 'number' || logIndex < 0) {
      res.status(400).json({ error: 'Invalid logIndex' });
      return;
    }

    // Check if already processed
    const existingClaim = await ClaimModel.findOne({
      burnTxHash: burnTxHash.toLowerCase(),
      logIndex,
    });

    if (existingClaim) {
      res.json({
        claimId: existingClaim.claimId,
        burnTxHash: existingClaim.burnTxHash,
        logIndex: existingClaim.logIndex,
        token: existingClaim.token,
        amount: existingClaim.amount,
        toChainId: existingClaim.toChainId,
        recipient: existingClaim.recipient,
        vault: existingClaim.vault,
        nonce: existingClaim.nonce,
        deadline: existingClaim.deadline,
        signature: existingClaim.signature,
      } as SignatureResponse);
      return;
    }

    // Parse burn event from chain (derive all values from logs)
    const burnEvent = await parseBurnEvent(burnTxHash, logIndex, fromChainId);

    // Validate destination chain is configured
    const toChainId = Number(burnEvent.toChainId);
    const destBridge = settings.Bridges[settings.NetNames[toChainId.toString()]];
    if (!destBridge) {
      res.status(400).json({ error: 'Destination chain not supported' });
      return;
    }

    // Set deadline (24 hours from now)
    const deadline = Math.floor(Date.now() / 1000) + 86400;

    // Compute claimId
    const claimId = computeClaimId(
      burnTxHash,
      logIndex,
      burnEvent.token,
      burnEvent.amount,
      burnEvent.toChainId,
      burnEvent.recipient,
      burnEvent.vault,
      burnEvent.nonce,
      deadline
    );

    // Compute EIP-712 digest
    const digest = computeDigest(
      toChainId,
      destBridge,
      burnTxHash,
      logIndex,
      burnEvent.token,
      burnEvent.amount,
      burnEvent.recipient,
      burnEvent.vault,
      burnEvent.nonce,
      deadline
    );

    // Sign with MPC
    const signature = await signWithMPC(digest);

    // Save to database
    const claim = new ClaimModel({
      claimId,
      burnTxHash: burnTxHash.toLowerCase(),
      logIndex,
      token: burnEvent.token,
      amount: burnEvent.amount.toString(),
      toChainId,
      recipient: burnEvent.recipient,
      vault: burnEvent.vault,
      nonce: Number(burnEvent.nonce),
      deadline,
      signature,
    });

    await claim.save();

    // Return response
    const response: SignatureResponse = {
      claimId,
      burnTxHash: burnTxHash.toLowerCase(),
      logIndex,
      token: burnEvent.token,
      amount: burnEvent.amount.toString(),
      toChainId,
      recipient: burnEvent.recipient,
      vault: burnEvent.vault,
      nonce: Number(burnEvent.nonce),
      deadline,
      signature,
    };

    res.json(response);
  } catch (error) {
    console.error('Signature request failed:', error);
    res.status(500).json({
      error: error instanceof Error ? error.message : 'Internal server error',
    });
  }
});

// Get claim status
app.get('/api/v2/claim/:claimId', async (req: Request, res: Response) => {
  try {
    const { claimId } = req.params;

    if (!/^0x[0-9a-f]{64}$/i.test(claimId)) {
      res.status(400).json({ error: 'Invalid claimId' });
      return;
    }

    const claim = await ClaimModel.findOne({ claimId: claimId.toLowerCase() });

    if (!claim) {
      res.status(404).json({ error: 'Claim not found' });
      return;
    }

    res.json({
      claimId: claim.claimId,
      burnTxHash: claim.burnTxHash,
      logIndex: claim.logIndex,
      token: claim.token,
      amount: claim.amount,
      toChainId: claim.toChainId,
      recipient: claim.recipient,
      vault: claim.vault,
      nonce: claim.nonce,
      deadline: claim.deadline,
      signature: claim.signature,
    } as SignatureResponse);
  } catch (error) {
    console.error('Claim lookup failed:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// ============ Database Connection ============

const connectDB = async () => {
  try {
    const connStr = `mongodb://teleportUser:${settings.DB}@localhost:27017/TeleportBridge`;
    await mongoose.connect(connStr);
    console.log('Connected to MongoDB');
  } catch (error) {
    console.error('MongoDB connection failed:', error);
    process.exit(1);
  }
};

// ============ Start Server ============

const PORT = process.env.PORT || 6000;

connectDB().then(() => {
  app.listen(PORT, () => {
    console.log(`Teleport Bridge API running on port ${PORT}`);
  });
});

export default app;
