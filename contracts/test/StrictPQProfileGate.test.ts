import { expect } from "chai";
import hre, { ethers } from "hardhat";

describe("StrictPQProfileGate", function () {
  async function deploy() {
    const Harness = await hre.ethers.getContractFactory(
      "StrictPQProfileGateHarness"
    );
    const harness = await Harness.deploy();
    await harness.waitForDeployment();

    const Mock = await hre.ethers.getContractFactory("MockVerifier");

    async function mock(policyName: string) {
      const policyId = ethers.id(policyName);
      const v = await Mock.deploy(policyId);
      await v.waitForDeployment();
      return v;
    }

    const groth16 = await mock("ProofPolicyGroth16BN254");
    const plonk = await mock("ProofPolicyPLONKBN254");
    const kzg = await mock("ProofPolicyKZGBLS12381");
    const stark = await mock("ProofPolicySTARKFRISHA3PQ");
    const mldsa = await mock("ProofPolicyMLDSA65FIPS204");

    return { harness, groth16, plonk, kzg, stark, mldsa };
  }

  it("allows all backends under classical-compat profile", async () => {
    const { harness, groth16, plonk, kzg, stark, mldsa } = await deploy();
    const p = await harness.profileClassical();
    for (const v of [groth16, plonk, kzg, stark, mldsa]) {
      await expect(harness.check(p, await v.getAddress())).to.not.be.reverted;
    }
  });

  it("refuses BN254/BLS12-381 backends under strict-PQ profile", async () => {
    const { harness, groth16, plonk, kzg } = await deploy();
    const p = await harness.profileStrictPQ();

    await expect(harness.check(p, await groth16.getAddress()))
      .to.be.revertedWithCustomError(harness, "VerifierRefusedUnderStrictPQ")
      .withArgs(p, await harness.policyGroth16BN254());

    await expect(harness.check(p, await plonk.getAddress()))
      .to.be.revertedWithCustomError(harness, "VerifierRefusedUnderStrictPQ")
      .withArgs(p, await harness.policyPLONKBN254());

    await expect(harness.check(p, await kzg.getAddress()))
      .to.be.revertedWithCustomError(harness, "VerifierRefusedUnderStrictPQ")
      .withArgs(p, await harness.policyKZGBLS12381());
  });

  it("allows PQ backends under strict-PQ profile", async () => {
    const { harness, stark, mldsa } = await deploy();
    const p = await harness.profileStrictPQ();
    await expect(harness.check(p, await stark.getAddress())).to.not.be.reverted;
    await expect(harness.check(p, await mldsa.getAddress())).to.not.be.reverted;
  });

  it("reverts on unknown profile", async () => {
    const { harness, stark } = await deploy();
    const unknown = ethers.id("PROFILE_NONSENSE");
    await expect(harness.check(unknown, await stark.getAddress()))
      .to.be.revertedWithCustomError(harness, "UnknownProfile")
      .withArgs(unknown);
  });
});
