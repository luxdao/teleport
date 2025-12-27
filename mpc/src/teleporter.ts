#!/usr/bin/env node
/**
 * Teleport MPC Node
 * 
 * Multi-Party Compute (MPC) node for the Teleport Bridge.
 * Validates burn events and produces threshold signatures for cross-chain claims.
 * 
 * Security improvements:
 * - spawn() instead of exec() for command execution (no shell injection)
 * - Strict hex validation for all hashes
 * - POST endpoints instead of GET
 * - Derive all values from on-chain logs
 * - EIP-712 typed data signing
 * - Bounded retries with exponential backoff
 * - Proper process management
 */

import express, { Request, Response } from 'express';
import cors from 'cors';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import { ethers } from 'ethers';
import { spawn, ChildProcess } from 'child_process';
import path from 'path';
import fs from 'fs';
import mongoose, { Schema, Document } from 'mongoose';

// ============ Types ============

interface Settings {
  RPC: Record<string, string>;
  Teleporter: Record<string, string>;
  AllowedTokens: Record<string, Record<string, string>>;
  NetNames: Record<string, string>;
  DB: string;
  SigningManagers: Record<string, string>;
  MPCPeers: Record<string, string>;
  KeyStore: Record<string, string>;
  SMTimeout: string;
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

interface SignRequest {
  burnTxHash: string;
  fromChainId: number;
  logIndex: number;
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

// ============ Constants ============

const MAX_RETRIES = 3;
const RETRY_BASE_DELAY_MS = 1000;
const MPC_TIMEOUT_MS = 60000;
const HEX_REGEX = /^[0-9a-f]{64}$/i;
const BYTES32_REGEX = /^0x[0-9a-f]{64}$/i;

// ============ Configuration ============

const loadSettings = (): Settings => {
  const settingsPath = path.join(__dirname, '..', 'settings.json');
  const data = fs.readFileSync(settingsPath, 'utf8');
  return JSON.parse(data);
};

const settings = loadSettings();

// Get local IP for peer exclusion
const getLocalIP = (): string => {
  const { networkInterfaces } = require('os');
  const nets = networkInterfaces();
  for (const name of Object.keys(nets)) {
    for (const net of nets[name]) {
      if (net.family === 'IPv4' && !net.internal) {
        return net.address;
      }
    }
  }
  return '127.0.0.1';
};

const localIP = getLocalIP();

// Parse MPC peers excluding self
const getMPCPeers = (): string[] => {
  const peers: string[] = [];
  for (const key in settings.MPCPeers) {
    const peerData = settings.MPCPeers[key].split(',');
    const peerIP = peerData[1]?.trim().split(':')[0];
    if (peerIP && peerIP !== localIP) {
      peers.push(peerData[0].trim());
    }
  }
  return peers;
};

const mpcPeers = getMPCPeers();
const keyStore = settings.KeyStore['0'];
const signingManager = settings.SigningManagers['0'];
const smTimeoutMs = (Number(settings.SMTimeout) || 1) * 1000 * 60;

// ============ EIP-712 ============

const EIP712_DOMAIN = {
  name: 'TeleportBridge',
  version: '2',
};

const CLAIM_TYPEHASH = ethers.keccak256(
  ethers.toUtf8Bytes(
    'Claim(bytes32 burnTxHash,uint256 logIndex,address token,uint256 amount,uint256 toChainId,address recipient,bool vault,uint256 nonce,uint256 deadline)'
  )
);

const BRIDGE_ABI = [
  'event BridgeBurned(bytes32 indexed burnId, address indexed token, address indexed sender, uint256 amount, uint256 toChainId, address recipient, bool vault, uint256 nonce)',
];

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

ClaimSchema.index({ burnTxHash: 1, logIndex: 1 }, { unique: true });

const ClaimModel = mongoose.model<ClaimDocument>('Claim', ClaimSchema);

// ============ Providers ============

const providerCache = new Map<number, ethers.JsonRpcProvider>();

const getProvider = (chainId: number): ethers.JsonRpcProvider => {
  if (providerCache.has(chainId)) {
    return providerCache.get(chainId)!;
  }

  const rpcUrl = settings.RPC[chainId.toString()];
  if (!rpcUrl) {
    throw new Error(`No RPC configured for chain ${chainId}`);
  }

  const provider = new ethers.JsonRpcProvider(rpcUrl);
  providerCache.set(chainId, provider);
  return provider;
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

  const chainName = settings.NetNames[chainId.toString()];
  if (!chainName) {
    throw new Error(`Unknown chain ${chainId}`);
  }

  const bridgeAddress = settings.Teleporter[chainName];
  if (!bridgeAddress) {
    throw new Error(`No bridge configured for ${chainName}`);
  }

  const log = receipt.logs[logIndex];
  if (!log) {
    throw new Error(`Log index ${logIndex} not found`);
  }

  if (log.address.toLowerCase() !== bridgeAddress.toLowerCase()) {
    throw new Error('Log not from bridge contract');
  }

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

// ============ Digest Computation ============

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

  const structHash = ethers.keccak256(
    ethers.AbiCoder.defaultAbiCoder().encode(
      ['bytes32', 'bytes32', 'uint256', 'address', 'uint256', 'uint256', 'address', 'bool', 'uint256', 'uint256'],
      [CLAIM_TYPEHASH, burnTxHash, logIndex, token, amount, toChainId, recipient, vault, nonce, deadline]
    )
  );

  return ethers.keccak256(
    ethers.solidityPacked(['bytes2', 'bytes32', 'bytes32'], ['0x1901', domainSeparator, structHash])
  );
};

// ============ MPC Signing ============

// Active signing processes (for timeout management)
const activeProcesses = new Map<string, ChildProcess>();

/**
 * Validate message hash is strict hex (no injection possible)
 */
const validateMsgHash = (msgHash: string): boolean => {
  return HEX_REGEX.test(msgHash);
};

/**
 * Sign with MPC using spawn (secure - no shell)
 */
const signWithMPC = async (digest: string, attempt = 0): Promise<string> => {
  // Remove 0x prefix and validate
  const msgHash = digest.slice(2);
  if (!validateMsgHash(msgHash)) {
    throw new Error('Invalid message hash format');
  }

  const binPath = path.join(__dirname, '..', 'gg18_sign_client');

  return new Promise((resolve, reject) => {
    const processId = `${msgHash}_${attempt}`;

    // Spawn process with arguments (no shell injection possible)
    const proc = spawn(binPath, [signingManager, keyStore, msgHash], {
      timeout: MPC_TIMEOUT_MS,
      cwd: path.join(__dirname, '..'),
    });

    activeProcesses.set(processId, proc);

    let stdout = '';
    let stderr = '';
    let completed = false;

    const cleanup = () => {
      activeProcesses.delete(processId);
      completed = true;
    };

    const timeoutId = setTimeout(() => {
      if (!completed) {
        proc.kill('SIGKILL');
        cleanup();
        reject(new Error('MPC signing timeout'));
      }
    }, MPC_TIMEOUT_MS);

    proc.stdout.on('data', (data) => {
      stdout += data.toString();
    });

    proc.stderr.on('data', (data) => {
      stderr += data.toString();
    });

    proc.on('close', async (code) => {
      clearTimeout(timeoutId);
      cleanup();

      if (code !== 0) {
        console.error(`MPC signing failed (attempt ${attempt + 1}):`, stderr);

        // Retry with exponential backoff on transient errors
        if (attempt < MAX_RETRIES && stderr.includes('elements in xs are not pairwise distinct')) {
          const delay = RETRY_BASE_DELAY_MS * Math.pow(2, attempt);
          await new Promise((r) => setTimeout(r, delay));
          try {
            const result = await signWithMPC(digest, attempt + 1);
            resolve(result);
          } catch (err) {
            reject(err);
          }
          return;
        }

        reject(new Error(`MPC signing failed after ${attempt + 1} attempts: ${stderr}`));
        return;
      }

      try {
        const sigParts = stdout.split('sig_json')[1]?.split(',');
        if (!sigParts || sigParts.length < 3) {
          throw new Error('Invalid signature output format');
        }

        const r = sigParts[0].replace(': ', '').replace(/['"]/g, '').trim();
        const s = sigParts[1].replace(/['"]/g, '').trim();
        const v = Number(sigParts[2].replace(/['"]/g, '')) === 0 ? '1b' : '1c';

        let signature = `0x${r}${s}${v}`;

        if (signature.length < 132) {
          throw new Error('Signature too short');
        }

        if (signature.length % 2 !== 0) {
          signature = '0x0' + signature.slice(2);
        }

        resolve(signature);
      } catch (err) {
        reject(err);
      }
    });

    proc.on('error', (err) => {
      clearTimeout(timeoutId);
      cleanup();
      reject(err);
    });
  });
};

// ============ Express App ============

const app = express();

app.use(helmet());
app.use(cors());
app.use(express.json());
app.set('trust proxy', true);

// Rate limiting
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 100,
  message: { error: 'Too many requests' },
  standardHeaders: true,
  legacyHeaders: false,
});

app.use('/api', limiter);

// Health check
app.get('/health', (req: Request, res: Response) => {
  res.json({
    status: 'ok',
    activeProcesses: activeProcesses.size,
    peers: mpcPeers.length,
  });
});

// Main signature endpoint (POST only)
app.post('/api/v2/sign', async (req: Request, res: Response) => {
  try {
    const { burnTxHash, fromChainId, logIndex } = req.body as SignRequest;

    // Validate inputs
    if (!burnTxHash || !BYTES32_REGEX.test(burnTxHash)) {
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

    // Check cache
    const existing = await ClaimModel.findOne({
      burnTxHash: burnTxHash.toLowerCase(),
      logIndex,
    });

    if (existing) {
      res.json({
        claimId: existing.claimId,
        burnTxHash: existing.burnTxHash,
        logIndex: existing.logIndex,
        token: existing.token,
        amount: existing.amount,
        toChainId: existing.toChainId,
        recipient: existing.recipient,
        vault: existing.vault,
        nonce: existing.nonce,
        deadline: existing.deadline,
        signature: existing.signature,
      });
      return;
    }

    // Parse burn event (derive all values from chain)
    const burnEvent = await parseBurnEvent(burnTxHash, logIndex, fromChainId);

    // Validate destination chain
    const toChainId = Number(burnEvent.toChainId);
    const destChainName = settings.NetNames[toChainId.toString()];
    if (!destChainName) {
      res.status(400).json({ error: 'Destination chain not supported' });
      return;
    }

    const destBridge = settings.Teleporter[destChainName];
    if (!destBridge) {
      res.status(400).json({ error: 'No bridge on destination chain' });
      return;
    }

    // Set deadline (24 hours)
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

    res.json({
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
  } catch (error) {
    console.error('Sign request failed:', error);
    res.status(500).json({
      error: error instanceof Error ? error.message : 'Internal server error',
    });
  }
});

// ============ Startup ============

const connectDB = async () => {
  try {
    const connStr = `mongodb://teleportUserMPC:${settings.DB}@localhost:27017/TeleportMPC`;
    await mongoose.connect(connStr);
    console.log('Connected to MongoDB');
  } catch (error) {
    console.error('MongoDB connection failed:', error);
    process.exit(1);
  }
};

const PORT = process.env.PORT || 6000;

connectDB().then(() => {
  app.listen(PORT, () => {
    console.log(`>> Teleporter MPC Running on port ${PORT}`);
    console.log(`>> Local IP: ${localIP}`);
    console.log(`>> MPC Peers: ${mpcPeers.join(', ') || 'none'}`);
  });
});

// Graceful shutdown
process.on('SIGTERM', () => {
  console.log('Shutting down...');
  for (const [id, proc] of activeProcesses) {
    proc.kill('SIGTERM');
  }
  mongoose.connection.close();
  process.exit(0);
});

export default app;
