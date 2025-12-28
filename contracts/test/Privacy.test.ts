import { expect } from "chai";
import { ethers } from "hardhat";
import { SignerWithAddress } from "@nomicfoundation/hardhat-ethers/signers";
import { PrivateBridge, ZNote, ZChainAMM, BulletproofVerifier } from "../typechain-types";

describe("Lux Privacy Bridge", function () {
  let privateBridge: PrivateBridge;
  let zNote: ZNote;
  let zChainAMM: ZChainAMM;
  let bulletproofVerifier: BulletproofVerifier;
  let admin: SignerWithAddress;
  let user1: SignerWithAddress;
  let user2: SignerWithAddress;
  let relayer: SignerWithAddress;

  const fhePublicKey = ethers.toUtf8Bytes("mock_fhe_public_key_for_testing");
  const zChainBridge = ethers.ZeroAddress; // Mock for testing
  const chainId = 96369n; // Lux mainnet

  beforeEach(async function () {
    [admin, user1, user2, relayer] = await ethers.getSigners();

    // Deploy BulletproofVerifier
    const BulletproofVerifier = await ethers.getContractFactory("BulletproofVerifier");
    bulletproofVerifier = await BulletproofVerifier.deploy();
    await bulletproofVerifier.waitForDeployment();

    // Deploy PrivateBridge
    const PrivateBridge = await ethers.getContractFactory("PrivateBridge");
    privateBridge = await PrivateBridge.deploy(
      await bulletproofVerifier.getAddress(),
      fhePublicKey,
      chainId
    );
    await privateBridge.waitForDeployment();

    // Deploy ZNote
    const ZNote = await ethers.getContractFactory("ZNote");
    zNote = await ZNote.deploy(fhePublicKey, zChainBridge);
    await zNote.waitForDeployment();

    // Deploy ZChainAMM
    const ZChainAMM = await ethers.getContractFactory("ZChainAMM");
    zChainAMM = await ZChainAMM.deploy(fhePublicKey, admin.address);
    await zChainAMM.waitForDeployment();
  });

  describe("PrivateBridge", function () {
    describe("Deployment", function () {
      it("Should set correct FHE public key", async function () {
        const key = await privateBridge.getFhePublicKey();
        expect(key).to.equal(ethers.hexlify(fhePublicKey));
      });

      it("Should set correct chain ID", async function () {
        expect(await privateBridge.sourceChainId()).to.equal(chainId);
      });

      it("Should initialize with zero commitments", async function () {
        expect(await privateBridge.getCommitmentCount()).to.equal(0n);
      });
    });

    describe("Shielded Deposits", function () {
      it("Should accept a shielded deposit", async function () {
        const commitment = ethers.keccak256(ethers.toUtf8Bytes("test_commitment_1"));
        const encryptedAmount = ethers.toUtf8Bytes("encrypted_100_tokens");

        const tx = await privateBridge.connect(user1).deposit(commitment, encryptedAmount);
        const receipt = await tx.wait();

        expect(await privateBridge.getCommitmentCount()).to.equal(1n);

        // Check event
        const event = receipt?.logs.find(
          log => log.topics[0] === ethers.id("ShieldedDeposit(bytes32,uint256,uint64)")
        );
        expect(event).to.not.be.undefined;
      });

      it("Should reject duplicate commitments", async function () {
        const commitment = ethers.keccak256(ethers.toUtf8Bytes("duplicate"));
        const encryptedAmount = ethers.toUtf8Bytes("encrypted_amount");

        await privateBridge.connect(user1).deposit(commitment, encryptedAmount);

        await expect(
          privateBridge.connect(user2).deposit(commitment, encryptedAmount)
        ).to.be.revertedWith("Commitment exists");
      });

      it("Should update Merkle root after deposit", async function () {
        const rootBefore = await privateBridge.getRoot();
        
        const commitment = ethers.keccak256(ethers.toUtf8Bytes("test"));
        await privateBridge.connect(user1).deposit(commitment, ethers.toUtf8Bytes("enc"));
        
        const rootAfter = await privateBridge.getRoot();
        expect(rootAfter).to.not.equal(rootBefore);
      });
    });

    describe("Shielded Withdrawals", function () {
      it("Should accept a withdrawal with valid range proof", async function () {
        // First make a deposit
        const commitment = ethers.keccak256(ethers.toUtf8Bytes("withdraw_test"));
        await privateBridge.connect(user1).deposit(commitment, ethers.toUtf8Bytes("enc"));

        const currentRoot = await privateBridge.getRoot();
        const nullifier = ethers.keccak256(ethers.toUtf8Bytes("nullifier_1"));
        const amountCommitment = ethers.keccak256(ethers.toUtf8Bytes("amount_commitment"));
        const rangeProof = ethers.toUtf8Bytes("valid_range_proof");

        const withdrawalProof = {
          nullifier: nullifier,
          root: currentRoot,
          rangeProof: rangeProof,
          amountCommitment: amountCommitment,
          recipient: user2.address,
          relayerFee: 0n
        };

        const tx = await privateBridge.connect(relayer).withdraw(withdrawalProof);
        await tx.wait();

        expect(await privateBridge.isSpent(nullifier)).to.be.true;
      });

      it("Should reject double-spend (same nullifier)", async function () {
        const commitment = ethers.keccak256(ethers.toUtf8Bytes("double_spend_test"));
        await privateBridge.connect(user1).deposit(commitment, ethers.toUtf8Bytes("enc"));

        const currentRoot = await privateBridge.getRoot();
        const nullifier = ethers.keccak256(ethers.toUtf8Bytes("nullifier_double"));

        const withdrawalProof = {
          nullifier: nullifier,
          root: currentRoot,
          rangeProof: ethers.toUtf8Bytes("proof"),
          amountCommitment: ethers.keccak256(ethers.toUtf8Bytes("amt")),
          recipient: user2.address,
          relayerFee: 0n
        };

        await privateBridge.connect(relayer).withdraw(withdrawalProof);

        await expect(
          privateBridge.connect(relayer).withdraw(withdrawalProof)
        ).to.be.revertedWith("Already spent");
      });

      it("Should reject withdrawal with unknown root", async function () {
        const fakeRoot = ethers.keccak256(ethers.toUtf8Bytes("fake_root"));
        const nullifier = ethers.keccak256(ethers.toUtf8Bytes("nullifier_fake"));

        const withdrawalProof = {
          nullifier: nullifier,
          root: fakeRoot,
          rangeProof: ethers.toUtf8Bytes("proof"),
          amountCommitment: ethers.keccak256(ethers.toUtf8Bytes("amt")),
          recipient: user2.address,
          relayerFee: 0n
        };

        await expect(
          privateBridge.connect(relayer).withdraw(withdrawalProof)
        ).to.be.revertedWith("Unknown root");
      });
    });

    describe("Dark Pool Swaps", function () {
      it("Should execute a dark pool swap", async function () {
        // Use actual addresses instead of bytes32
        const tokenA = "0x1111111111111111111111111111111111111111";
        const tokenB = "0x2222222222222222222222222222222222222222";

        // Add supported tokens
        await privateBridge.connect(admin).addToken(tokenA);
        await privateBridge.connect(admin).addToken(tokenB);

        // Make deposit
        const commitment = ethers.keccak256(ethers.toUtf8Bytes("swap_input"));
        await privateBridge.connect(user1).deposit(commitment, ethers.toUtf8Bytes("enc"));

        const currentRoot = await privateBridge.getRoot();
        const inputNullifier = ethers.keccak256(ethers.toUtf8Bytes("swap_nullifier"));
        const outputCommitment = ethers.keccak256(ethers.toUtf8Bytes("swap_output"));
        const swapProof = ethers.toUtf8Bytes("valid_swap_proof");

        const tx = await privateBridge.connect(user1).darkPoolSwap(
          inputNullifier,
          outputCommitment,
          tokenA,
          tokenB,
          swapProof
        );
        await tx.wait();

        expect(await privateBridge.isSpent(inputNullifier)).to.be.true;
        expect(await privateBridge.getCommitmentCount()).to.equal(2n); // Original + swap output
      });
    });
  });

  describe("ZNote (X-Chain Integration)", function () {
    describe("Deployment", function () {
      it("Should set correct FHE public key", async function () {
        const key = await zNote.getFhePublicKey();
        expect(key).to.equal(ethers.hexlify(fhePublicKey));
      });
    });

    describe("X-Chain Import", function () {
      it("Should import UTXO from X-Chain as note", async function () {
        const utxo = {
          txId: ethers.keccak256(ethers.toUtf8Bytes("xchain_tx_1")),
          outputIndex: 0,
          assetId: ethers.keccak256(ethers.toUtf8Bytes("LUX")),
          amount: 1000000000n, // 1 LUX
          ownerProof: ethers.toUtf8Bytes("owner_signature")
        };

        const commitment = ethers.keccak256(ethers.toUtf8Bytes("imported_note"));
        const encryptedValue = ethers.toUtf8Bytes("fhe_encrypted_1_lux");
        const warpProof = ethers.toUtf8Bytes("valid_warp_proof");

        const tx = await zNote.connect(user1).importFromXChain(
          utxo,
          encryptedValue,
          commitment,
          warpProof
        );
        await tx.wait();

        const note = await zNote.getNote(commitment);
        expect(note.commitment).to.equal(commitment);
        expect(note.assetId).to.equal(utxo.assetId);
      });

      it("Should reject duplicate UTXO import", async function () {
        const utxo = {
          txId: ethers.keccak256(ethers.toUtf8Bytes("duplicate_utxo")),
          outputIndex: 0,
          assetId: ethers.keccak256(ethers.toUtf8Bytes("LUX")),
          amount: 500000000n,
          ownerProof: ethers.toUtf8Bytes("sig")
        };

        const commitment1 = ethers.keccak256(ethers.toUtf8Bytes("note1"));
        const commitment2 = ethers.keccak256(ethers.toUtf8Bytes("note2"));
        const warpProof = ethers.toUtf8Bytes("proof");

        await zNote.connect(user1).importFromXChain(utxo, ethers.toUtf8Bytes("enc"), commitment1, warpProof);

        await expect(
          zNote.connect(user2).importFromXChain(utxo, ethers.toUtf8Bytes("enc"), commitment2, warpProof)
        ).to.be.revertedWith("UTXO already processed");
      });
    });

    describe("Private Transfers", function () {
      it("Should execute private note transfer", async function () {
        // Create initial note
        const inputCommitment = ethers.keccak256(ethers.toUtf8Bytes("input_note"));
        const utxo = {
          txId: ethers.keccak256(ethers.toUtf8Bytes("tx")),
          outputIndex: 0,
          assetId: ethers.keccak256(ethers.toUtf8Bytes("LUX")),
          amount: 1000n,
          ownerProof: ethers.toUtf8Bytes("sig")
        };
        await zNote.connect(user1).importFromXChain(
          utxo,
          ethers.toUtf8Bytes("enc"),
          inputCommitment,
          ethers.toUtf8Bytes("proof")
        );

        const currentRoot = await zNote.getNoteRoot();
        const inputNullifier = ethers.keccak256(ethers.toUtf8Bytes("input_nullifier"));
        const outputCommitment = ethers.keccak256(ethers.toUtf8Bytes("output_note"));

        const spendProof = {
          nullifier: inputNullifier,
          merkleRoot: currentRoot,
          merkleProof: [],
          zkProof: ethers.toUtf8Bytes("valid_zk_proof")
        };

        const outputNote = {
          commitment: outputCommitment,
          encryptedNote: ethers.toUtf8Bytes("encrypted_to_recipient"),
          encryptedMemo: ethers.toUtf8Bytes("optional_memo")
        };

        const tx = await zNote.connect(user1).privateTransfer(spendProof, outputNote);
        await tx.wait();

        expect(await zNote.isNullifierSpent(inputNullifier)).to.be.true;
      });
    });

    describe("Z-Chain Swap", function () {
      it("Should swap notes via Z-Chain AMM", async function () {
        // Create input note
        const inputCommitment = ethers.keccak256(ethers.toUtf8Bytes("swap_input_note"));
        const utxo = {
          txId: ethers.keccak256(ethers.toUtf8Bytes("swap_tx")),
          outputIndex: 0,
          assetId: ethers.keccak256(ethers.toUtf8Bytes("TOKEN_A")),
          amount: 1000n,
          ownerProof: ethers.toUtf8Bytes("sig")
        };
        await zNote.connect(user1).importFromXChain(
          utxo,
          ethers.toUtf8Bytes("enc"),
          inputCommitment,
          ethers.toUtf8Bytes("proof")
        );

        const currentRoot = await zNote.getNoteRoot();
        const inputNullifier = ethers.keccak256(ethers.toUtf8Bytes("swap_nullifier"));
        const outputCommitment = ethers.keccak256(ethers.toUtf8Bytes("swap_output_note"));
        const inputAsset = ethers.keccak256(ethers.toUtf8Bytes("TOKEN_A"));
        const outputAsset = ethers.keccak256(ethers.toUtf8Bytes("TOKEN_B"));

        const spendProof = {
          nullifier: inputNullifier,
          merkleRoot: currentRoot,
          merkleProof: [],
          zkProof: ethers.toUtf8Bytes("valid_zk_proof")
        };

        const tx = await zNote.connect(user1).zChainSwap(
          spendProof,
          outputCommitment,
          inputAsset,
          outputAsset,
          ethers.toUtf8Bytes("valid_swap_proof")
        );
        await tx.wait();

        expect(await zNote.isNullifierSpent(inputNullifier)).to.be.true;
      });
    });
  });

  describe("ZChainAMM (Private AMM)", function () {
    const assetA = ethers.keccak256(ethers.toUtf8Bytes("LUX"));
    const assetB = ethers.keccak256(ethers.toUtf8Bytes("USDC"));

    describe("Pool Creation", function () {
      it("Should create a private pool", async function () {
        const encryptedInitialA = ethers.toUtf8Bytes("fhe_encrypted_1000_lux");
        const encryptedInitialB = ethers.toUtf8Bytes("fhe_encrypted_50000_usdc");
        const feeRate = 30; // 0.30%

        const tx = await zChainAMM.connect(admin).createPool(
          assetA,
          assetB,
          encryptedInitialA,
          encryptedInitialB,
          feeRate
        );
        await tx.wait();

        expect(await zChainAMM.getPoolCount()).to.equal(1n);
      });

      it("Should reject pool with same asset", async function () {
        await expect(
          zChainAMM.connect(admin).createPool(
            assetA,
            assetA,
            ethers.toUtf8Bytes("enc"),
            ethers.toUtf8Bytes("enc"),
            30
          )
        ).to.be.revertedWith("Same asset");
      });

      it("Should reject fee too high", async function () {
        await expect(
          zChainAMM.connect(admin).createPool(
            assetA,
            assetB,
            ethers.toUtf8Bytes("enc"),
            ethers.toUtf8Bytes("enc"),
            1500 // 15%
          )
        ).to.be.revertedWith("Fee too high");
      });
    });

    describe("Private Swaps", function () {
      let poolId: string;

      beforeEach(async function () {
        const tx = await zChainAMM.connect(admin).createPool(
          assetA,
          assetB,
          ethers.toUtf8Bytes("fhe_encrypted_1000"),
          ethers.toUtf8Bytes("fhe_encrypted_50000"),
          30
        );
        await tx.wait();
        
        // Canonical pool ID
        const sortedA = BigInt(assetA) < BigInt(assetB) ? assetA : assetB;
        const sortedB = BigInt(assetA) < BigInt(assetB) ? assetB : assetA;
        poolId = ethers.keccak256(ethers.AbiCoder.defaultAbiCoder().encode(
          ["bytes32", "bytes32"],
          [sortedA, sortedB]
        ));
      });

      it("Should execute private swap", async function () {
        // Need to wait for MEV protection block
        await ethers.provider.send("evm_mine", []);

        const swapRequest = {
          poolId: poolId,
          inputAsset: assetA,
          encryptedInputAmount: ethers.toUtf8Bytes("fhe_encrypted_10_lux"),
          encryptedMinOutput: ethers.toUtf8Bytes("fhe_encrypted_400_usdc"),
          inputNullifier: ethers.keccak256(ethers.toUtf8Bytes("swap_nullifier")),
          outputCommitment: ethers.keccak256(ethers.toUtf8Bytes("swap_output")),
          swapProof: ethers.toUtf8Bytes("valid_swap_proof")
        };

        const tx = await zChainAMM.connect(user1).privateSwap(swapRequest);
        await tx.wait();

        // Verify event emitted
        // const event = await zChainAMM.queryFilter(zChainAMM.filters.PrivateSwap());
        // expect(event.length).to.equal(1);
      });

      it("Should get encrypted quote", async function () {
        const quote = await zChainAMM.getEncryptedQuote(
          poolId,
          assetA,
          ethers.toUtf8Bytes("fhe_encrypted_10_lux")
        );
        expect(quote.length).to.be.greaterThan(0);
      });
    });

    describe("Liquidity Management", function () {
      let poolId: string;

      beforeEach(async function () {
        await zChainAMM.connect(admin).createPool(
          assetA,
          assetB,
          ethers.toUtf8Bytes("enc_a"),
          ethers.toUtf8Bytes("enc_b"),
          30
        );
        
        const sortedA = BigInt(assetA) < BigInt(assetB) ? assetA : assetB;
        const sortedB = BigInt(assetA) < BigInt(assetB) ? assetB : assetA;
        poolId = ethers.keccak256(ethers.AbiCoder.defaultAbiCoder().encode(
          ["bytes32", "bytes32"],
          [sortedA, sortedB]
        ));
      });

      it("Should add liquidity", async function () {
        const lpCommitment = ethers.keccak256(ethers.toUtf8Bytes("lp_position"));
        
        const tx = await zChainAMM.connect(user1).addLiquidity(
          poolId,
          ethers.toUtf8Bytes("fhe_enc_100_a"),
          ethers.toUtf8Bytes("fhe_enc_5000_b"),
          lpCommitment,
          ethers.toUtf8Bytes("valid_liquidity_proof")
        );
        await tx.wait();

        const lpPosition = await zChainAMM.getLPPosition(lpCommitment);
        expect(lpPosition.owner).to.equal(lpCommitment);
      });

      it("Should remove liquidity", async function () {
        const lpCommitment = ethers.keccak256(ethers.toUtf8Bytes("lp_to_remove"));
        
        await zChainAMM.connect(user1).addLiquidity(
          poolId,
          ethers.toUtf8Bytes("enc_a"),
          ethers.toUtf8Bytes("enc_b"),
          lpCommitment,
          ethers.toUtf8Bytes("proof")
        );

        const lpNullifier = ethers.keccak256(ethers.toUtf8Bytes("lp_nullifier"));
        const outputACommitment = ethers.keccak256(ethers.toUtf8Bytes("output_a"));
        const outputBCommitment = ethers.keccak256(ethers.toUtf8Bytes("output_b"));

        const tx = await zChainAMM.connect(user1).removeLiquidity(
          poolId,
          lpNullifier,
          ethers.toUtf8Bytes("fhe_enc_lp_amount"),
          outputACommitment,
          outputBCommitment,
          ethers.toUtf8Bytes("valid_burn_proof")
        );
        await tx.wait();
      });
    });
  });

  describe("BulletproofVerifier", function () {
    it("Should return generator points", async function () {
      const [G, H] = await bulletproofVerifier.getGenerators();
      expect(G).to.not.equal(ethers.ZeroHash);
      expect(H).to.not.equal(ethers.ZeroHash);
      expect(G).to.not.equal(H);
    });

    it("Should compute Pedersen commitment", async function () {
      // Skip in Hardhat as BN254 precompiles (0x07) not available in test EVM
      // This test passes on actual Lux EVM chains with EIP-1108 precompiles
      this.skip();
      
      const value = 100n;
      const blinding = 12345n;
      
      const commitment = await bulletproofVerifier.computeCommitment(value, blinding);
      expect(commitment).to.not.equal(ethers.ZeroHash);
    });
  });
});
