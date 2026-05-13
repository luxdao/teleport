import { loadFixture } from "@nomicfoundation/hardhat-toolbox/network-helpers";
import { expect } from "chai";
import hre, { ethers } from "hardhat";

/**
 * BridgeV2 — strict-PQ profile gate wiring + P3Q proof slot.
 *
 * Three wirings under test:
 *   1. `claim` calls `StrictPQProfileGate.refuseUnderStrictPQ` when an
 *      `activeVerifier` is configured.
 *   2. `claimWithProof` calls the gate then the P3Q verifier.
 *   3. The default `P3QVerifierStub` always rejects (audit gate).
 *
 * The verifier verifies; the gate decides admissibility. Decomplected.
 */

const PROFILE_CLASSICAL = ethers.id("PROFILE_CLASSICAL_COMPAT");
const PROFILE_STRICT_PQ = ethers.id("PROFILE_QUASAR_STRICT_PQ");

const POLICY_GROTH16_BN254 = ethers.id("ProofPolicyGroth16BN254");
const POLICY_STARK_FRI_SHA3 = ethers.id("ProofPolicySTARKFRISHA3PQ");

async function deployFixture() {
  const [admin, user] = await hre.ethers.getSigners();

  // Stub Warp 2.0 verifier — accepts envelopes registered with setExpected.
  const Warp2Stub = await hre.ethers.getContractFactory("Warp2VerifierStub");
  const warp2 = await Warp2Stub.deploy(admin.address, 0x01); // bit0=requireBeam
  await warp2.waitForDeployment();

  const BridgeV2 = await hre.ethers.getContractFactory("BridgeV2");
  const bridge = await BridgeV2.deploy(
    admin.address,
    await warp2.getAddress(),
    admin.address, // feeRecipient
    0n,            // feeRate
    0x01           // minPolicyFlags
  );
  await bridge.waitForDeployment();

  // Token
  const LuxBTC = await hre.ethers.getContractFactory("LuxBTC");
  const token = await LuxBTC.deploy(admin.address);
  await token.waitForDeployment();

  const BRIDGE_ROLE = await token.BRIDGE_ROLE();
  await token.connect(admin).grantRole(BRIDGE_ROLE, await bridge.getAddress());
  await bridge.connect(admin).setTokenAllowed(await token.getAddress(), true);

  // P3Q stub — always rejects.
  const P3QStub = await hre.ethers.getContractFactory("P3QVerifierStub");
  const p3qStub = await P3QStub.deploy();
  await p3qStub.waitForDeployment();

  // Mock IVerifier for the ZK-claim slot exercises.
  const Mock = await hre.ethers.getContractFactory("MockVerifier");
  const mockGroth16 = await Mock.deploy(POLICY_GROTH16_BN254);
  await mockGroth16.waitForDeployment();
  const mockStark = await Mock.deploy(POLICY_STARK_FRI_SHA3);
  await mockStark.waitForDeployment();

  // Build a valid envelope + claim.
  const network = await hre.ethers.provider.getNetwork();
  const destChainId = Number(network.chainId);
  const sourceChainId = 96369;
  const amount = ethers.parseEther("1");
  const nonce = 0n;

  const c = {
    sourceChainId: BigInt(sourceChainId),
    destChainId: BigInt(destChainId),
    token: await token.getAddress(),
    amount,
    recipient: user.address,
    vault: false,
    nonce,
  };

  const messageHash = ethers.keccak256(
    ethers.AbiCoder.defaultAbiCoder().encode(
      ["uint64", "uint64", "address", "uint256", "address", "bool", "uint256"],
      [
        c.sourceChainId,
        c.destChainId,
        c.token,
        c.amount,
        c.recipient,
        c.vault,
        c.nonce,
      ]
    )
  );

  const env = {
    messageHash,
    sourceChainId: c.sourceChainId,
    destChainId: c.destChainId,
    blsAggregate: "0x" + "ab".repeat(50), // non-empty
    mldsaCertSet: "0x",
    pulseSignature: "0x",
    epoch: 1n,
  };

  await warp2.connect(admin).setExpected(messageHash, true);

  return {
    admin,
    user,
    bridge,
    token,
    warp2,
    p3qStub,
    mockGroth16,
    mockStark,
    env,
    c,
  };
}

describe("BridgeV2 — strict-PQ profile gate wiring", function () {
  it("(a) claim succeeds under classical-compat with any verifier in slot", async () => {
    const { admin, bridge, mockGroth16, env, c } = await loadFixture(deployFixture);

    // Default profile is classical-compat. Plug a Groth16 verifier into the
    // ZK-claim slot — the gate must NOT fire under classical-compat.
    await bridge.connect(admin).setActiveProfile(
      PROFILE_CLASSICAL,
      await mockGroth16.getAddress()
    );

    await expect(bridge.claim(env, c)).to.emit(bridge, "BridgeMintedV2");
  });

  it("(b) claim reverts under strict-PQ when verifier policyId = GROTH16_BN254", async () => {
    const { admin, bridge, mockGroth16, env, c } = await loadFixture(deployFixture);

    await bridge.connect(admin).setActiveProfile(
      PROFILE_STRICT_PQ,
      await mockGroth16.getAddress()
    );

    await expect(bridge.claim(env, c))
      .to.be.revertedWithCustomError(bridge, "VerifierRefusedUnderStrictPQ")
      .withArgs(PROFILE_STRICT_PQ, POLICY_GROTH16_BN254);
  });

  it("(c) claim succeeds under strict-PQ when verifier policyId = STARK_FRI_SHA3", async () => {
    const { admin, bridge, mockStark, env, c } = await loadFixture(deployFixture);

    await bridge.connect(admin).setActiveProfile(
      PROFILE_STRICT_PQ,
      await mockStark.getAddress()
    );

    await expect(bridge.claim(env, c)).to.emit(bridge, "BridgeMintedV2");
  });

  it("setActiveProfile rejects unknown profile id", async () => {
    const { admin, bridge, mockStark } = await loadFixture(deployFixture);
    const bogus = ethers.id("PROFILE_BOGUS");
    await expect(
      bridge.connect(admin).setActiveProfile(bogus, await mockStark.getAddress())
    )
      .to.be.revertedWithCustomError(bridge, "UnknownProfile")
      .withArgs(bogus);
  });
});

describe("BridgeV2 — claimWithProof / P3Q audit gate", function () {
  it("reverts when no P3Q verifier is configured", async () => {
    const { bridge, env, c } = await loadFixture(deployFixture);
    await expect(bridge.claimWithProof(env, c, "0x"))
      .to.be.revertedWithCustomError(bridge, "P3QVerifierUnset");
  });

  it("(d) claimWithProof reverts because P3QVerifierStub always rejects", async () => {
    const { admin, bridge, p3qStub, env, c } = await loadFixture(deployFixture);

    await bridge.connect(admin).setP3QVerifier(await p3qStub.getAddress());

    // The stub also emits AuditGatedReject before returning false. The
    // bridge then reverts with P3QProofRejected.
    await expect(bridge.claimWithProof(env, c, "0x"))
      .to.be.revertedWithCustomError(bridge, "P3QProofRejected");
  });

  it("(e) claimWithProof — gate refuses non-PQ verifier under strict-PQ BEFORE stub check", async () => {
    const { admin, bridge, env, c } = await loadFixture(deployFixture);

    // Mock IP3QVerifier that carries a non-PQ policyId. We can't use
    // P3QVerifierStub (its policyId is STARK_FRI_SHA3), so we build a
    // tiny mock contract here via an IP3QVerifier-shaped fixture using
    // MockVerifier under the hood — but MockVerifier has view `verify`
    // (IVerifier shape) not IP3QVerifier shape. So instead we wire an
    // adapter: deploy a NonPQP3QStub that quacks like IP3QVerifier and
    // returns POLICY_GROTH16_BN254. This is what `BridgeV2.p3qVerifier`
    // will hold.
    const NonPQ = await hre.ethers.getContractFactory("NonPQP3QStub");
    const nonpq = await NonPQ.deploy();
    await nonpq.waitForDeployment();

    await bridge.connect(admin).setP3QVerifier(await nonpq.getAddress());
    await bridge
      .connect(admin)
      .setActiveProfile(PROFILE_STRICT_PQ, await nonpq.getAddress());

    await expect(bridge.claimWithProof(env, c, "0x"))
      .to.be.revertedWithCustomError(bridge, "VerifierRefusedUnderStrictPQ")
      .withArgs(PROFILE_STRICT_PQ, POLICY_GROTH16_BN254);
  });
});
