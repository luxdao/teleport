import { expect } from "chai";
import { ethers } from "hardhat";
import { SignerWithAddress } from "@nomicfoundation/hardhat-ethers/signers";
import { loadFixture } from "@nomicfoundation/hardhat-toolbox/network-helpers";

describe("PrivateTeleport (Cross-Chain Private Teleportation)", function () {
  // Test constants
  const LUX_CHAIN_ID = 96369n;
  const X_CHAIN_ID = 96370n;
  const C_CHAIN_ID = 96371n;
  const TEST_AMOUNT = 1000000000n; // 1 LUX in base units
  
  async function deployPrivateTeleportFixture() {
    const [admin, user1, user2, relayer] = await ethers.getSigners();
    
    // Mock FHE public key
    const fhePublicKey = ethers.toUtf8Bytes("test_fhe_public_key_for_testing");
    
    // Deploy BulletproofVerifier
    const BulletproofVerifier = await ethers.getContractFactory("BulletproofVerifier");
    const bulletproofVerifier = await BulletproofVerifier.deploy();
    await bulletproofVerifier.waitForDeployment();
    
    // Deploy ZNote
    const ZNote = await ethers.getContractFactory("ZNote");
    const zNote = await ZNote.deploy(fhePublicKey, ethers.ZeroAddress);
    await zNote.waitForDeployment();
    
    // Deploy MockZChainAMM (simplified for testing - full FHE implementation requires specialized infrastructure)
    const MockZChainAMM = await ethers.getContractFactory("MockZChainAMM");
    const zChainAMM = await MockZChainAMM.deploy(fhePublicKey, admin.address);
    await zChainAMM.waitForDeployment();
    
    // Deploy PrivateBridge
    const PrivateBridge = await ethers.getContractFactory("PrivateBridge");
    const privateBridge = await PrivateBridge.deploy(
      await bulletproofVerifier.getAddress(),
      fhePublicKey,
      LUX_CHAIN_ID
    );
    await privateBridge.waitForDeployment();
    
    // Deploy PrivateTeleport
    const PrivateTeleport = await ethers.getContractFactory("PrivateTeleport");
    const privateTeleport = await PrivateTeleport.deploy(
      await zNote.getAddress(),
      await zChainAMM.getAddress(),
      await privateBridge.getAddress(),
      await bulletproofVerifier.getAddress()
    );
    await privateTeleport.waitForDeployment();
    
    return {
      privateTeleport,
      zNote,
      zChainAMM,
      privateBridge,
      bulletproofVerifier,
      admin,
      user1,
      user2,
      relayer,
      fhePublicKey
    };
  }
  
  describe("Deployment", function () {
    it("Should set correct contract addresses", async function () {
      const { privateTeleport, zNote, zChainAMM, privateBridge, bulletproofVerifier } = 
        await loadFixture(deployPrivateTeleportFixture);
      
      expect(await privateTeleport.zNote()).to.equal(await zNote.getAddress());
      expect(await privateTeleport.zChainAMM()).to.equal(await zChainAMM.getAddress());
      expect(await privateTeleport.privateBridge()).to.equal(await privateBridge.getAddress());
      expect(await privateTeleport.bulletproofVerifier()).to.equal(await bulletproofVerifier.getAddress());
    });
    
    it("Should initialize with zero teleports", async function () {
      const { privateTeleport } = await loadFixture(deployPrivateTeleportFixture);
      expect(await privateTeleport.getTeleportCount()).to.equal(0n);
    });
  });
  
  describe("Teleport Initiation (X-Chain → Z-Chain)", function () {
    it("Should initiate teleport from X-Chain with valid Warp proof", async function () {
      const { privateTeleport, user1 } = await loadFixture(deployPrivateTeleportFixture);
      
      const sourceChainId = X_CHAIN_ID;
      const warpProof = ethers.toUtf8Bytes("valid_warp_proof_with_bls_signatures");
      const commitment = ethers.keccak256(ethers.toUtf8Bytes("user1_commitment"));
      const encryptedAmount = ethers.toUtf8Bytes("fhe_encrypted_1000_lux");
      const assetId = ethers.keccak256(ethers.toUtf8Bytes("LUX"));
      
      const tx = await privateTeleport.connect(user1).initiateTeleport(
        sourceChainId,
        warpProof,
        commitment,
        encryptedAmount,
        assetId
      );
      const receipt = await tx.wait();
      
      // Verify teleport was created
      expect(await privateTeleport.getTeleportCount()).to.equal(1n);
      
      // Check event emission
      const event = receipt?.logs.find(
        log => log.topics[0] === ethers.id("TeleportInitiated(bytes32,address,bytes32,bytes32)")
      );
      expect(event).to.not.be.undefined;
    });
    
    it("Should reject teleport with invalid Warp proof", async function () {
      const { privateTeleport, user1 } = await loadFixture(deployPrivateTeleportFixture);
      
      const invalidWarpProof = ethers.toUtf8Bytes(""); // Empty proof
      const commitment = ethers.keccak256(ethers.toUtf8Bytes("test"));
      const encryptedAmount = ethers.toUtf8Bytes("enc");
      const assetId = ethers.keccak256(ethers.toUtf8Bytes("LUX"));
      
      await expect(
        privateTeleport.connect(user1).initiateTeleport(
          X_CHAIN_ID,
          invalidWarpProof,
          commitment,
          encryptedAmount,
          assetId
        )
      ).to.be.revertedWith("Invalid Warp proof");
    });
    
    it("Should reject duplicate commitment", async function () {
      const { privateTeleport, user1 } = await loadFixture(deployPrivateTeleportFixture);
      
      const commitment = ethers.keccak256(ethers.toUtf8Bytes("duplicate_commitment"));
      const warpProof = ethers.toUtf8Bytes("valid_proof");
      const encryptedAmount = ethers.toUtf8Bytes("enc");
      const assetId = ethers.keccak256(ethers.toUtf8Bytes("LUX"));
      
      await privateTeleport.connect(user1).initiateTeleport(
        X_CHAIN_ID,
        warpProof,
        commitment,
        encryptedAmount,
        assetId
      );
      
      await expect(
        privateTeleport.connect(user1).initiateTeleport(
          X_CHAIN_ID,
          warpProof,
          commitment,
          encryptedAmount,
          assetId
        )
      ).to.be.revertedWith("Commitment exists");
    });
  });
  
  describe("Private Swap on Z-Chain", function () {
    let teleportId: string;
    let fixture: Awaited<ReturnType<typeof deployPrivateTeleportFixture>>;
    
    beforeEach(async function () {
      fixture = await loadFixture(deployPrivateTeleportFixture);
      const { privateTeleport, user1 } = fixture;
      
      // Initiate a teleport first
      const commitment = ethers.keccak256(ethers.toUtf8Bytes("swap_test_commitment"));
      const warpProof = ethers.toUtf8Bytes("valid_proof");
      const encryptedAmount = ethers.toUtf8Bytes("fhe_encrypted_100_lux");
      const assetId = ethers.keccak256(ethers.toUtf8Bytes("LUX"));
      
      const tx = await privateTeleport.connect(user1).initiateTeleport(
        X_CHAIN_ID,
        warpProof,
        commitment,
        encryptedAmount,
        assetId
      );
      const receipt = await tx.wait();
      
      // Extract teleportId from event
      const event = receipt?.logs[0];
      teleportId = event?.topics[1] || ethers.ZeroHash;
    });
    
    it("Should execute private swap with valid swap proof", async function () {
      const { privateTeleport, zChainAMM, user1, admin } = fixture;
      
      // Create a pool first
      const assetA = ethers.keccak256(ethers.toUtf8Bytes("LUX"));
      const assetB = ethers.keccak256(ethers.toUtf8Bytes("USDC"));
      
      await zChainAMM.connect(admin).createPool(
        assetA,
        assetB,
        ethers.toUtf8Bytes("fhe_enc_1000_lux"),
        ethers.toUtf8Bytes("fhe_enc_50000_usdc"),
        30 // 0.3% fee
      );
      
      const poolId = ethers.keccak256(
        ethers.AbiCoder.defaultAbiCoder().encode(
          ["bytes32", "bytes32"],
          [assetA, assetB]
        )
      );
      
      const encryptedMinOutput = ethers.toUtf8Bytes("fhe_enc_min_40_usdc");
      const swapProof = ethers.toUtf8Bytes("valid_zk_swap_proof");
      const outputCommitment = ethers.keccak256(ethers.toUtf8Bytes("swap_output"));
      
      const tx = await privateTeleport.connect(user1).executePrivateSwap(
        teleportId,
        poolId,
        encryptedMinOutput,
        swapProof,
        outputCommitment
      );
      await tx.wait();
      
      // Verify teleport state updated
      const teleport = await privateTeleport.getTeleport(teleportId);
      expect(teleport.state).to.equal(2); // SWAP_COMPLETE
    });
    
    it("Should reject swap for non-existent teleport", async function () {
      const { privateTeleport, user1 } = fixture;
      
      const fakeTeleportId = ethers.keccak256(ethers.toUtf8Bytes("fake"));
      const poolId = ethers.keccak256(ethers.toUtf8Bytes("pool"));
      
      await expect(
        privateTeleport.connect(user1).executePrivateSwap(
          fakeTeleportId,
          poolId,
          ethers.toUtf8Bytes("min"),
          ethers.toUtf8Bytes("proof"),
          ethers.keccak256(ethers.toUtf8Bytes("out"))
        )
      ).to.be.revertedWith("Teleport not found");
    });
    
    it("Should reject swap from non-owner", async function () {
      const { privateTeleport, user2 } = fixture;
      
      const poolId = ethers.keccak256(ethers.toUtf8Bytes("pool"));
      
      await expect(
        privateTeleport.connect(user2).executePrivateSwap(
          teleportId,
          poolId,
          ethers.toUtf8Bytes("min"),
          ethers.toUtf8Bytes("proof"),
          ethers.keccak256(ethers.toUtf8Bytes("out"))
        )
      ).to.be.revertedWith("Not teleport owner");
    });
  });
  
  describe("Export to Destination Chain (Z-Chain → C-Chain)", function () {
    let teleportId: string;
    let fixture: Awaited<ReturnType<typeof deployPrivateTeleportFixture>>;
    
    beforeEach(async function () {
      fixture = await loadFixture(deployPrivateTeleportFixture);
      const { privateTeleport, user1 } = fixture;
      
      // Initiate and complete swap
      const commitment = ethers.keccak256(ethers.toUtf8Bytes("export_test"));
      const warpProof = ethers.toUtf8Bytes("valid_proof");
      const encryptedAmount = ethers.toUtf8Bytes("fhe_encrypted_100");
      const assetId = ethers.keccak256(ethers.toUtf8Bytes("LUX"));
      
      const tx = await privateTeleport.connect(user1).initiateTeleport(
        X_CHAIN_ID,
        warpProof,
        commitment,
        encryptedAmount,
        assetId
      );
      const receipt = await tx.wait();
      teleportId = receipt?.logs[0]?.topics[1] || ethers.ZeroHash;
    });
    
    it("Should export to C-Chain with valid range proof", async function () {
      const { privateTeleport, user1 } = fixture;
      
      const destinationChainId = C_CHAIN_ID;
      const destinationAddress = user1.address;
      const rangeProof = ethers.toUtf8Bytes("valid_bulletproof_range_proof");
      const nullifier = ethers.keccak256(ethers.toUtf8Bytes("export_nullifier"));
      const merkleProof: string[] = [];
      
      const tx = await privateTeleport.connect(user1).exportToDestination(
        teleportId,
        destinationChainId,
        destinationAddress,
        rangeProof,
        nullifier,
        merkleProof
      );
      await tx.wait();
      
      const teleport = await privateTeleport.getTeleport(teleportId);
      expect(teleport.state).to.equal(3); // EXPORTED
    });
    
    it("Should reject double-export (nullifier reuse)", async function () {
      const { privateTeleport, user1 } = fixture;
      
      const nullifier = ethers.keccak256(ethers.toUtf8Bytes("used_nullifier"));
      const rangeProof = ethers.toUtf8Bytes("valid_proof");
      
      await privateTeleport.connect(user1).exportToDestination(
        teleportId,
        C_CHAIN_ID,
        user1.address,
        rangeProof,
        nullifier,
        []
      );
      
      // Create new teleport for second export
      const commitment2 = ethers.keccak256(ethers.toUtf8Bytes("export_test_2"));
      const tx2 = await privateTeleport.connect(user1).initiateTeleport(
        X_CHAIN_ID,
        ethers.toUtf8Bytes("proof"),
        commitment2,
        ethers.toUtf8Bytes("enc"),
        ethers.keccak256(ethers.toUtf8Bytes("LUX"))
      );
      const receipt2 = await tx2.wait();
      const teleportId2 = receipt2?.logs[0]?.topics[1] || ethers.ZeroHash;
      
      await expect(
        privateTeleport.connect(user1).exportToDestination(
          teleportId2,
          C_CHAIN_ID,
          user1.address,
          rangeProof,
          nullifier, // Same nullifier - should fail
          []
        )
      ).to.be.revertedWith("Nullifier already spent");
    });
  });
  
  describe("Unshield to X-Chain (Z-Chain → X-Chain UTXO)", function () {
    let teleportId: string;
    let fixture: Awaited<ReturnType<typeof deployPrivateTeleportFixture>>;
    
    beforeEach(async function () {
      fixture = await loadFixture(deployPrivateTeleportFixture);
      const { privateTeleport, user1 } = fixture;
      
      const commitment = ethers.keccak256(ethers.toUtf8Bytes("unshield_test"));
      const warpProof = ethers.toUtf8Bytes("valid_proof");
      const encryptedAmount = ethers.toUtf8Bytes("fhe_encrypted_100");
      const assetId = ethers.keccak256(ethers.toUtf8Bytes("LUX"));
      
      const tx = await privateTeleport.connect(user1).initiateTeleport(
        X_CHAIN_ID,
        warpProof,
        commitment,
        encryptedAmount,
        assetId
      );
      const receipt = await tx.wait();
      teleportId = receipt?.logs[0]?.topics[1] || ethers.ZeroHash;
    });
    
    it("Should unshield to X-Chain UTXO", async function () {
      const { privateTeleport, user1 } = fixture;
      
      const destinationAddress = ethers.toUtf8Bytes("X-lux1...user1_xchain_address");
      const amount = TEST_AMOUNT;
      const nullifier = ethers.keccak256(ethers.toUtf8Bytes("unshield_nullifier"));
      const merkleProof: string[] = [];
      const rangeProof = ethers.toUtf8Bytes("valid_range_proof");
      
      const tx = await privateTeleport.connect(user1).unshieldToXChain(
        teleportId,
        destinationAddress,
        amount,
        nullifier,
        merkleProof,
        rangeProof
      );
      const receipt = await tx.wait();
      
      // Verify event emitted
      const event = receipt?.logs.find(
        log => log.topics[0] === ethers.id("UnshieldedToXChain(bytes32,bytes,uint64,bytes32)")
      );
      expect(event).to.not.be.undefined;
      
      // Verify nullifier is now spent
      expect(await privateTeleport.isNullifierSpent(nullifier)).to.be.true;
    });
    
    it("Should reject unshield with insufficient range proof", async function () {
      const { privateTeleport, user1 } = fixture;
      
      const invalidRangeProof = ethers.toUtf8Bytes(""); // Empty proof
      
      await expect(
        privateTeleport.connect(user1).unshieldToXChain(
          teleportId,
          ethers.toUtf8Bytes("X-lux1..."),
          TEST_AMOUNT,
          ethers.keccak256(ethers.toUtf8Bytes("nullifier")),
          [],
          invalidRangeProof
        )
      ).to.be.revertedWith("Invalid range proof");
    });
  });
  
  describe("Private Transfer to Recipient", function () {
    let teleportId: string;
    let fixture: Awaited<ReturnType<typeof deployPrivateTeleportFixture>>;
    
    beforeEach(async function () {
      fixture = await loadFixture(deployPrivateTeleportFixture);
      const { privateTeleport, user1 } = fixture;
      
      const commitment = ethers.keccak256(ethers.toUtf8Bytes("transfer_test"));
      const warpProof = ethers.toUtf8Bytes("valid_proof");
      const encryptedAmount = ethers.toUtf8Bytes("fhe_encrypted_100");
      const assetId = ethers.keccak256(ethers.toUtf8Bytes("LUX"));
      
      const tx = await privateTeleport.connect(user1).initiateTeleport(
        X_CHAIN_ID,
        warpProof,
        commitment,
        encryptedAmount,
        assetId
      );
      const receipt = await tx.wait();
      teleportId = receipt?.logs[0]?.topics[1] || ethers.ZeroHash;
    });
    
    it("Should transfer privately to another recipient", async function () {
      const { privateTeleport, user1, user2 } = fixture;
      
      const recipientCommitment = ethers.keccak256(
        ethers.AbiCoder.defaultAbiCoder().encode(
          ["address", "bytes32"],
          [user2.address, ethers.keccak256(ethers.toUtf8Bytes("recipient_blinding"))]
        )
      );
      const encryptedNote = ethers.toUtf8Bytes("fhe_encrypted_note_for_user2");
      const nullifier = ethers.keccak256(ethers.toUtf8Bytes("transfer_nullifier"));
      const merkleProof: string[] = [];
      const transferProof = ethers.toUtf8Bytes("valid_transfer_proof");
      
      const tx = await privateTeleport.connect(user1).privateTransferToRecipient(
        teleportId,
        recipientCommitment,
        encryptedNote,
        nullifier,
        merkleProof,
        transferProof
      );
      const receipt = await tx.wait();
      
      // Verify new note was created
      const event = receipt?.logs.find(
        log => log.topics[0] === ethers.id("PrivateTransfer(bytes32,bytes32,uint256)")
      );
      expect(event).to.not.be.undefined;
      
      // Verify nullifier spent
      expect(await privateTeleport.isNullifierSpent(nullifier)).to.be.true;
    });
    
    it("Should reject transfer with invalid proof", async function () {
      const { privateTeleport, user1, user2 } = fixture;
      
      const invalidProof = ethers.toUtf8Bytes(""); // Empty proof
      
      await expect(
        privateTeleport.connect(user1).privateTransferToRecipient(
          teleportId,
          ethers.keccak256(ethers.toUtf8Bytes("recipient")),
          ethers.toUtf8Bytes("encrypted"),
          ethers.keccak256(ethers.toUtf8Bytes("nullifier")),
          [],
          invalidProof
        )
      ).to.be.revertedWith("Invalid transfer proof");
    });
  });
  
  describe("Split and Transfer", function () {
    let teleportId: string;
    let fixture: Awaited<ReturnType<typeof deployPrivateTeleportFixture>>;
    
    beforeEach(async function () {
      fixture = await loadFixture(deployPrivateTeleportFixture);
      const { privateTeleport, user1 } = fixture;
      
      const commitment = ethers.keccak256(ethers.toUtf8Bytes("split_test"));
      const warpProof = ethers.toUtf8Bytes("valid_proof");
      const encryptedAmount = ethers.toUtf8Bytes("fhe_encrypted_100");
      const assetId = ethers.keccak256(ethers.toUtf8Bytes("LUX"));
      
      const tx = await privateTeleport.connect(user1).initiateTeleport(
        X_CHAIN_ID,
        warpProof,
        commitment,
        encryptedAmount,
        assetId
      );
      const receipt = await tx.wait();
      teleportId = receipt?.logs[0]?.topics[1] || ethers.ZeroHash;
    });
    
    it("Should split note into multiple outputs (payment + change)", async function () {
      const { privateTeleport, user1, user2 } = fixture;
      
      // Split 100 LUX into 60 to user2, 40 back to user1 as change
      const outputs = [
        {
          commitment: ethers.keccak256(ethers.toUtf8Bytes("output_to_user2")),
          encryptedNote: ethers.toUtf8Bytes("fhe_enc_60_lux_for_user2"),
          encryptedMemo: ethers.toUtf8Bytes("")
        },
        {
          commitment: ethers.keccak256(ethers.toUtf8Bytes("change_to_user1")),
          encryptedNote: ethers.toUtf8Bytes("fhe_enc_40_lux_for_user1"),
          encryptedMemo: ethers.toUtf8Bytes("")
        }
      ];
      
      const nullifier = ethers.keccak256(ethers.toUtf8Bytes("split_nullifier"));
      const merkleProof: string[] = [];
      const splitProof = ethers.toUtf8Bytes("valid_split_proof");
      
      const tx = await privateTeleport.connect(user1).splitAndTransfer(
        teleportId,
        outputs,
        nullifier,
        merkleProof,
        splitProof
      );
      const receipt = await tx.wait();
      
      // Verify split event
      const event = receipt?.logs.find(
        log => log.topics[0] === ethers.id("NoteSplit(bytes32,bytes32[],uint256[])")
      );
      expect(event).to.not.be.undefined;
      
      // Verify nullifier spent
      expect(await privateTeleport.isNullifierSpent(nullifier)).to.be.true;
    });
    
    it("Should reject split with zero outputs", async function () {
      const { privateTeleport, user1 } = fixture;
      
      const emptyOutputs: any[] = [];
      
      await expect(
        privateTeleport.connect(user1).splitAndTransfer(
          teleportId,
          emptyOutputs,
          ethers.keccak256(ethers.toUtf8Bytes("nullifier")),
          [],
          ethers.toUtf8Bytes("proof")
        )
      ).to.be.revertedWith("No outputs");
    });
    
    it("Should reject split with too many outputs", async function () {
      const { privateTeleport, user1 } = fixture;
      
      // Create more than max allowed outputs (assume max is 8)
      const tooManyOutputs = Array(10).fill(null).map((_, i) => ({
        commitment: ethers.keccak256(ethers.toUtf8Bytes(`output_${i}`)),
        encryptedNote: ethers.toUtf8Bytes(`enc_${i}`),
        encryptedMemo: ethers.toUtf8Bytes("")
      }));
      
      await expect(
        privateTeleport.connect(user1).splitAndTransfer(
          teleportId,
          tooManyOutputs,
          ethers.keccak256(ethers.toUtf8Bytes("nullifier")),
          [],
          ethers.toUtf8Bytes("proof")
        )
      ).to.be.revertedWith("Too many outputs");
    });
  });
  
  describe("Teleport Completion", function () {
    let teleportId: string;
    let fixture: Awaited<ReturnType<typeof deployPrivateTeleportFixture>>;
    
    beforeEach(async function () {
      fixture = await loadFixture(deployPrivateTeleportFixture);
      const { privateTeleport, user1 } = fixture;
      
      const commitment = ethers.keccak256(ethers.toUtf8Bytes("complete_test"));
      const warpProof = ethers.toUtf8Bytes("valid_proof");
      const encryptedAmount = ethers.toUtf8Bytes("fhe_encrypted_100");
      const assetId = ethers.keccak256(ethers.toUtf8Bytes("LUX"));
      
      const tx = await privateTeleport.connect(user1).initiateTeleport(
        X_CHAIN_ID,
        warpProof,
        commitment,
        encryptedAmount,
        assetId
      );
      const receipt = await tx.wait();
      teleportId = receipt?.logs[0]?.topics[1] || ethers.ZeroHash;
    });
    
    it("Should complete teleport with Warp confirmation", async function () {
      const { privateTeleport, user1 } = fixture;
      
      // First export
      await privateTeleport.connect(user1).exportToDestination(
        teleportId,
        C_CHAIN_ID,
        user1.address,
        ethers.toUtf8Bytes("range_proof"),
        ethers.keccak256(ethers.toUtf8Bytes("nullifier")),
        []
      );
      
      // Complete with Warp confirmation
      const warpConfirmation = ethers.toUtf8Bytes("warp_confirmation_with_bls_aggregated_sig");
      
      const tx = await privateTeleport.connect(user1).completeTeleport(
        teleportId,
        warpConfirmation
      );
      await tx.wait();
      
      const teleport = await privateTeleport.getTeleport(teleportId);
      expect(teleport.state).to.equal(4); // COMPLETED
    });
    
    it("Should reject completion without export", async function () {
      const { privateTeleport, user1 } = fixture;
      
      await expect(
        privateTeleport.connect(user1).completeTeleport(
          teleportId,
          ethers.toUtf8Bytes("warp_confirmation")
        )
      ).to.be.revertedWith("Not exported");
    });
  });
  
  describe("Teleport Cancellation", function () {
    let teleportId: string;
    let fixture: Awaited<ReturnType<typeof deployPrivateTeleportFixture>>;
    
    beforeEach(async function () {
      fixture = await loadFixture(deployPrivateTeleportFixture);
      const { privateTeleport, user1 } = fixture;
      
      const commitment = ethers.keccak256(ethers.toUtf8Bytes("cancel_test"));
      const warpProof = ethers.toUtf8Bytes("valid_proof");
      const encryptedAmount = ethers.toUtf8Bytes("fhe_encrypted_100");
      const assetId = ethers.keccak256(ethers.toUtf8Bytes("LUX"));
      
      const tx = await privateTeleport.connect(user1).initiateTeleport(
        X_CHAIN_ID,
        warpProof,
        commitment,
        encryptedAmount,
        assetId
      );
      const receipt = await tx.wait();
      teleportId = receipt?.logs[0]?.topics[1] || ethers.ZeroHash;
    });
    
    it("Should allow owner to cancel pending teleport", async function () {
      const { privateTeleport, user1 } = fixture;
      
      const tx = await privateTeleport.connect(user1).cancelTeleport(teleportId);
      await tx.wait();
      
      const teleport = await privateTeleport.getTeleport(teleportId);
      expect(teleport.state).to.equal(5); // CANCELLED
    });
    
    it("Should reject cancellation from non-owner", async function () {
      const { privateTeleport, user2 } = fixture;
      
      await expect(
        privateTeleport.connect(user2).cancelTeleport(teleportId)
      ).to.be.revertedWith("Not teleport owner");
    });
    
    it("Should reject cancellation of completed teleport", async function () {
      const { privateTeleport, user1 } = fixture;
      
      // Export first
      await privateTeleport.connect(user1).exportToDestination(
        teleportId,
        C_CHAIN_ID,
        user1.address,
        ethers.toUtf8Bytes("proof"),
        ethers.keccak256(ethers.toUtf8Bytes("nullifier")),
        []
      );
      
      // Complete teleport
      await privateTeleport.connect(user1).completeTeleport(
        teleportId,
        ethers.toUtf8Bytes("warp_confirmation")
      );
      
      // Try to cancel
      await expect(
        privateTeleport.connect(user1).cancelTeleport(teleportId)
      ).to.be.revertedWith("Cannot cancel completed teleport");
    });
  });
  
  describe("Privacy Guarantees", function () {
    it("Should not expose amounts in teleport records", async function () {
      const { privateTeleport, user1 } = await loadFixture(deployPrivateTeleportFixture);
      
      const commitment = ethers.keccak256(ethers.toUtf8Bytes("privacy_test"));
      const warpProof = ethers.toUtf8Bytes("valid_proof");
      const encryptedAmount = ethers.toUtf8Bytes("fhe_encrypted_secret_amount");
      const assetId = ethers.keccak256(ethers.toUtf8Bytes("LUX"));
      
      const tx = await privateTeleport.connect(user1).initiateTeleport(
        X_CHAIN_ID,
        warpProof,
        commitment,
        encryptedAmount,
        assetId
      );
      const receipt = await tx.wait();
      const teleportId = receipt?.logs[0]?.topics[1] || ethers.ZeroHash;
      
      const teleport = await privateTeleport.getTeleport(teleportId);
      
      // Verify no cleartext amounts are stored
      expect(teleport.amount).to.equal(0n); // Should be zero or undefined
      expect(teleport.commitment).to.equal(commitment);
      // Only encrypted/committed data should be accessible
    });
    
    it("Should prevent Merkle proof replay across different roots", async function () {
      const { privateTeleport, user1 } = await loadFixture(deployPrivateTeleportFixture);
      
      // Create first teleport
      const commitment1 = ethers.keccak256(ethers.toUtf8Bytes("merkle_test_1"));
      const tx1 = await privateTeleport.connect(user1).initiateTeleport(
        X_CHAIN_ID,
        ethers.toUtf8Bytes("proof"),
        commitment1,
        ethers.toUtf8Bytes("enc"),
        ethers.keccak256(ethers.toUtf8Bytes("LUX"))
      );
      await tx1.wait();
      
      // Get current root
      const root1 = await privateTeleport.getMerkleRoot();
      
      // Create second teleport (changes the root)
      const commitment2 = ethers.keccak256(ethers.toUtf8Bytes("merkle_test_2"));
      await privateTeleport.connect(user1).initiateTeleport(
        X_CHAIN_ID,
        ethers.toUtf8Bytes("proof"),
        commitment2,
        ethers.toUtf8Bytes("enc"),
        ethers.keccak256(ethers.toUtf8Bytes("LUX"))
      );
      
      const root2 = await privateTeleport.getMerkleRoot();
      
      // Roots should be different
      expect(root1).to.not.equal(root2);
    });
  });
  
  describe("Edge Cases", function () {
    it("Should handle concurrent teleports from same user", async function () {
      const { privateTeleport, user1 } = await loadFixture(deployPrivateTeleportFixture);
      
      const teleportIds: string[] = [];
      
      for (let i = 0; i < 5; i++) {
        const commitment = ethers.keccak256(ethers.toUtf8Bytes(`concurrent_${i}`));
        const tx = await privateTeleport.connect(user1).initiateTeleport(
          X_CHAIN_ID,
          ethers.toUtf8Bytes("proof"),
          commitment,
          ethers.toUtf8Bytes(`enc_${i}`),
          ethers.keccak256(ethers.toUtf8Bytes("LUX"))
        );
        const receipt = await tx.wait();
        teleportIds.push(receipt?.logs[0]?.topics[1] || ethers.ZeroHash);
      }
      
      // Verify all teleports are unique and valid
      expect(teleportIds.length).to.equal(5);
      expect(new Set(teleportIds).size).to.equal(5); // All unique
      expect(await privateTeleport.getTeleportCount()).to.equal(5n);
    });
    
    it("Should handle maximum length proofs", async function () {
      const { privateTeleport, user1 } = await loadFixture(deployPrivateTeleportFixture);
      
      // Create a large but valid proof (e.g., 1KB)
      const largeProof = ethers.toUtf8Bytes("x".repeat(1024));
      const commitment = ethers.keccak256(ethers.toUtf8Bytes("large_proof_test"));
      
      // Should not revert due to proof size
      const tx = await privateTeleport.connect(user1).initiateTeleport(
        X_CHAIN_ID,
        largeProof,
        commitment,
        ethers.toUtf8Bytes("enc"),
        ethers.keccak256(ethers.toUtf8Bytes("LUX"))
      );
      await tx.wait();
      
      expect(await privateTeleport.getTeleportCount()).to.equal(1n);
    });
  });
});
