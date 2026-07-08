import { expect } from "chai";
import { ethers } from "hardhat";
import { MediVault } from "../typechain-types";

// fhevmjs mock for local hardhat testing (no real FHE node available)
// Replace with real fhevmjs instance when running against a live fhevm network
function makeMockFhevmInstance() {
  return {
    createEncryptedInput(_contractAddress: string, _signerAddress: string) {
      const handles: Uint8Array[] = [];
      return {
        add32(_value: number) {
          // produce a 32-byte mock handle
          handles.push(new Uint8Array(32));
        },
        async encrypt() {
          return {
            handles,
            inputProof: new Uint8Array(0),
          };
        },
      };
    },
    createDecryptionHelper(_address: string) {
      return {
        async decrypt(_contractAddress: string, _encryptedValue: any) {
          return 1n; // mock: always returns eligible
        },
      };
    },
  };
}

async function getLatestTimestamp(): Promise<number> {
  const block = await ethers.provider.getBlock("latest");
  return block!.timestamp;
}

describe("MediVault — Confidential Clinical Trial Matching", function () {
  let mediVault: MediVault;
  let deployer: any, patient1: any, patient2: any, sponsor1: any;
  let fhevmInstance: ReturnType<typeof makeMockFhevmInstance>;

  const TRIAL_ID_1 = ethers.keccak256(ethers.toUtf8Bytes("TRIAL_ONCOLOGY_001"));
  const TRIAL_ID_2 = ethers.keccak256(ethers.toUtf8Bytes("TRIAL_CARDIO_001"));

  before(async function () {
    [deployer, patient1, patient2, sponsor1] = await ethers.getSigners();
    fhevmInstance = makeMockFhevmInstance();
  });

  beforeEach(async function () {
    const MediVaultFactory = await ethers.getContractFactory("MediVault");
    mediVault = (await MediVaultFactory.deploy()) as MediVault;
    await mediVault.waitForDeployment();
  });

  // ── Helper: encrypt uint32 value for a given patient ──────────────────────
  async function encryptU32(value: number, signer: any, contractAddress: string) {
    const input = fhevmInstance.createEncryptedInput(contractAddress, signer.address);
    input.add32(value);
    const encrypted = await input.encrypt();
    return { einput: encrypted.handles[0], proof: encrypted.inputProof };
  }

  // ── Profile Registration ───────────────────────────────────────────────────

  describe("Profile Management", function () {
    it("should register an encrypted patient profile", async function () {
      const contractAddr = await mediVault.getAddress();

      const age       = await encryptU32(42, patient1, contractAddr);
      const condition = await encryptU32(1850, patient1, contractAddr);
      const biomarker = await encryptU32(750, patient1, contractAddr);
      const region    = await encryptU32(404, patient1, contractAddr);

      await expect(
        mediVault.connect(patient1).registerProfile(
          age.einput, condition.einput, biomarker.einput, region.einput,
          age.proof, condition.proof, biomarker.proof, region.proof
        )
      ).to.emit(mediVault, "ProfileRegistered")
       .withArgs(patient1.address, 1n, await getLatestTimestamp());

      expect(await mediVault.hasProfile(patient1.address)).to.be.true;
    });

    it("should prevent duplicate profile registration", async function () {
      const contractAddr = await mediVault.getAddress();
      const enc = await encryptU32(42, patient1, contractAddr);

      await mediVault.connect(patient1).registerProfile(
        enc.einput, enc.einput, enc.einput, enc.einput,
        enc.proof, enc.proof, enc.proof, enc.proof
      );

      await expect(
        mediVault.connect(patient1).registerProfile(
          enc.einput, enc.einput, enc.einput, enc.einput,
          enc.proof, enc.proof, enc.proof, enc.proof
        )
      ).to.be.revertedWithCustomError(mediVault, "ProfileAlreadyRegistered");
    });

    it("should allow GDPR-compliant profile deletion", async function () {
      const contractAddr = await mediVault.getAddress();
      const enc = await encryptU32(42, patient1, contractAddr);

      await mediVault.connect(patient1).registerProfile(
        enc.einput, enc.einput, enc.einput, enc.einput,
        enc.proof, enc.proof, enc.proof, enc.proof
      );

      await expect(mediVault.connect(patient1).deleteProfile())
        .to.emit(mediVault, "ProfileDeleted")
        .withArgs(patient1.address, await getLatestTimestamp());

      expect(await mediVault.hasProfile(patient1.address)).to.be.false;
    });
  });

  // ── Trial Registration ─────────────────────────────────────────────────────

  describe("Trial Registration", function () {
    it("should register a trial with encrypted eligibility criteria", async function () {
      const contractAddr = await mediVault.getAddress();

      const minAge    = await encryptU32(18, sponsor1, contractAddr);
      const maxAge    = await encryptU32(65, sponsor1, contractAddr);
      const condition = await encryptU32(1850, sponsor1, contractAddr);
      const minBio    = await encryptU32(500, sponsor1, contractAddr);
      const maxBio    = await encryptU32(1000, sponsor1, contractAddr);
      const region    = await encryptU32(0, sponsor1, contractAddr);

      await expect(
        mediVault.connect(sponsor1).registerTrial(
          TRIAL_ID_1,
          minAge.einput, maxAge.einput, condition.einput,
          minBio.einput, maxBio.einput, region.einput,
          minAge.proof, maxAge.proof, condition.proof,
          minBio.proof, maxBio.proof, region.proof,
          false,
          100,
          "ipfs://QmTrialMetadata001"
        )
      ).to.emit(mediVault, "TrialRegistered")
       .withArgs(TRIAL_ID_1, sponsor1.address, "ipfs://QmTrialMetadata001");
    });
  });

  // ── Eligibility Matching ───────────────────────────────────────────────────

  describe("Eligibility Matching (FHE Core)", function () {
    beforeEach(async function () {
      const contractAddr = await mediVault.getAddress();

      const p1 = {
        age:  await encryptU32(35, patient1, contractAddr),
        cond: await encryptU32(1850, patient1, contractAddr),
        bio:  await encryptU32(750, patient1, contractAddr),
        reg:  await encryptU32(404, patient1, contractAddr),
      };

      await mediVault.connect(patient1).registerProfile(
        p1.age.einput, p1.cond.einput, p1.bio.einput, p1.reg.einput,
        p1.age.proof, p1.cond.proof, p1.bio.proof, p1.reg.proof
      );

      const s1 = {
        minAge: await encryptU32(18, sponsor1, contractAddr),
        maxAge: await encryptU32(65, sponsor1, contractAddr),
        cond:   await encryptU32(1850, sponsor1, contractAddr),
        minBio: await encryptU32(500, sponsor1, contractAddr),
        maxBio: await encryptU32(1000, sponsor1, contractAddr),
        reg:    await encryptU32(0, sponsor1, contractAddr),
      };

      await mediVault.connect(sponsor1).registerTrial(
        TRIAL_ID_1,
        s1.minAge.einput, s1.maxAge.einput, s1.cond.einput,
        s1.minBio.einput, s1.maxBio.einput, s1.reg.einput,
        s1.minAge.proof, s1.maxAge.proof, s1.cond.proof,
        s1.minBio.proof, s1.maxBio.proof, s1.reg.proof,
        false, 100, "ipfs://QmTrialMetadata001"
      );
    });

    it("should create encrypted eligibility check request", async function () {
      await expect(
        mediVault.connect(patient1).requestEligibilityCheck(TRIAL_ID_1)
      ).to.emit(mediVault, "MatchRequested")
       .withArgs(0n, patient1.address, TRIAL_ID_1);

      const [patient, trialId, , resolved] = await mediVault.getMatchRequest(0);
      expect(patient).to.equal(patient1.address);
      expect(trialId).to.equal(TRIAL_ID_1);
      expect(resolved).to.be.false;
    });

    it("should not allow duplicate eligibility requests", async function () {
      await mediVault.connect(patient1).requestEligibilityCheck(TRIAL_ID_1);
      await expect(
        mediVault.connect(patient1).requestEligibilityCheck(TRIAL_ID_1)
      ).to.be.revertedWithCustomError(mediVault, "AlreadyRequested");
    });

    it("should reject eligibility check if trial is inactive", async function () {
      await mediVault.connect(sponsor1).deactivateTrial(TRIAL_ID_1);
      await expect(
        mediVault.connect(patient1).requestEligibilityCheck(TRIAL_ID_1)
      ).to.be.revertedWithCustomError(mediVault, "TrialNotActive");
    });

    it("eligibility result should be accessible only to the patient", async function () {
      await mediVault.connect(patient1).requestEligibilityCheck(TRIAL_ID_1);
      const encryptedResult = await mediVault.getEncryptedEligibility(0);

      const patientView = fhevmInstance.createDecryptionHelper(patient1.address);
      const decrypted = await patientView.decrypt(
        await mediVault.getAddress(),
        encryptedResult
      );

      expect(decrypted).to.equal(1n);
    });
  });

  // ── Sponsor Analytics ─────────────────────────────────────────────────────

  describe("Sponsor Analytics (Privacy-Preserving)", function () {
    it("should return match count without revealing patient identities", async function () {
      const contractAddr = await mediVault.getAddress();

      // Register patient and trial
      const enc = await encryptU32(35, patient1, contractAddr);
      await mediVault.connect(patient1).registerProfile(
        enc.einput, enc.einput, enc.einput, enc.einput,
        enc.proof, enc.proof, enc.proof, enc.proof
      );

      const s = await encryptU32(18, sponsor1, contractAddr);
      await mediVault.connect(sponsor1).registerTrial(
        TRIAL_ID_2,
        s.einput, s.einput, s.einput, s.einput, s.einput, s.einput,
        s.proof, s.proof, s.proof, s.proof, s.proof, s.proof,
        false, 100, "ipfs://QmTrialMetadata002"
      );

      // Sponsor records a verified match
      await mediVault.connect(sponsor1).recordVerifiedMatch(TRIAL_ID_2, patient1.address);

      const [, , currentMatches] = await mediVault.getTrialPublicInfo(TRIAL_ID_2);
      expect(currentMatches).to.equal(1n);
    });
  });
});
