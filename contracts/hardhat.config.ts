import { HardhatUserConfig } from "hardhat/config";
import "@nomicfoundation/hardhat-toolbox";
import "@nomicfoundation/hardhat-verify";
import dotenv from 'dotenv';

dotenv.config();

const PRIVATE_KEY: string = process.env.PRIVATE_KEY || "0x0000000000000000000000000000000000000000000000000000000000000001";
const SEPOLIA_RPC: string = process.env.SEPOLIA_RPC || "";
const BASE_RPC: string = process.env.BASE_RPC || "";
const BSC_TESTNET_RPC: string = process.env.BSC_TESTNET_RPC || "";

const config: HardhatUserConfig = {
  solidity: {
    compilers: [
      {
        version: "0.8.20",
        settings: {
          optimizer: {
            enabled: true,
            runs: 200
          }
        }
      },
      {
        version: "0.8.24",
        settings: {
          optimizer: {
            enabled: true,
            runs: 200
          },
          evmVersion: "cancun"
        }
      }
    ]
  },
  paths: {
    sources: "./contracts",
    tests: "./test",
    cache: "./cache",
    artifacts: "./artifacts",
    // Exclude complex FHE contracts that require full refactoring
  },
  networks: {
    hardhat: {
      chainId: 31337
    },
    ...(SEPOLIA_RPC && {
      sepolia: {
        url: SEPOLIA_RPC,
        accounts: [PRIVATE_KEY],
      }
    }),
    ...(BSC_TESTNET_RPC && {
      bsc_testnet: {
        url: BSC_TESTNET_RPC,
        accounts: [PRIVATE_KEY]
      }
    }),
    ...(BASE_RPC && {
      base: {
        url: BASE_RPC,
        accounts: [PRIVATE_KEY]
      }
    }),
    // Lux networks
    lux_mainnet: {
      url: process.env.LUX_MAINNET_RPC || "https://api.lux.network/ext/bc/C/rpc",
      chainId: 96369,
      accounts: PRIVATE_KEY !== "0x0000000000000000000000000000000000000000000000000000000000000001" ? [PRIVATE_KEY] : []
    },
    lux_testnet: {
      url: process.env.LUX_TESTNET_RPC || "https://api.lux-test.network/ext/bc/C/rpc",
      chainId: 96368,
      accounts: PRIVATE_KEY !== "0x0000000000000000000000000000000000000000000000000000000000000001" ? [PRIVATE_KEY] : []
    }
  },
  etherscan: {
    apiKey: {
      sepolia: process.env.ETHERSCAN_API_KEY || "",
      bsc: process.env.BSCSCAN_API_KEY || ""
    }
  },
  sourcify: {
    enabled: true,
  },
  typechain: {
    outDir: "typechain-types",
    target: "ethers-v6",
    dontOverrideCompile: true, // Skip typechain during compile - run separately if needed
    discriminateTypes: true,
  },
};

export default config;
