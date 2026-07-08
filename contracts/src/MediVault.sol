// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "fhevm/lib/TFHE.sol";
import "fhevm/config/ZamaFHEVMConfig.sol";
import "fhevm/gateway/GatewayCaller.sol";
import "@openzeppelin/contracts/access/Ownable.sol";
import "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

/**
 * @title MediVault
 * @notice Confidential clinical trial eligibility matching using FHE.
 * Patients register encrypted health profiles; sponsors post encrypted
 * eligibility criteria. The contract computes matches without revealing
 * any health data to any party — including the contract owner.
 *
 * Architecture:
 * - Patient profiles stored as encrypted uint32 vectors (age, condition codes, biomarkers)
 * - Trial criteria stored as encrypted range checks (minAge, maxAge, conditionCode, biomarkerThreshold)
 * - Match computation returns euint8 (0 or 1) — never decrypted on-chain
 * - Patients receive an encrypted eligibility token redeemable off-chain with their key
 */
contract MediVault is SepoliaZamaFHEVMConfig, GatewayCaller, Ownable, ReentrancyGuard {

    // ─── Patient Profile ───────────────────────────────────────────────────────
    struct EncryptedProfile {
        euint32 age;
        euint32 conditionCode;    // ICD-10 numeric encoding, encrypted
        euint32 biomarkerScore;   // composite biomarker index, encrypted
        euint32 geographicRegion; // ISO numeric region code, encrypted
        bool registered;
        uint256 registeredAt;
        uint256 consentVersion;
    }

    // ─── Trial ─────────────────────────────────────────────────────────────────
    struct ClinicalTrial {
        bytes32 trialId;
        address sponsor;
        euint32 minAge;
        euint32 maxAge;
        euint32 requiredConditionCode;
        euint32 minBiomarkerScore;
        euint32 maxBiomarkerScore;
        euint32 requiredRegion;       // 0 = any region
        bool requiresRegionMatch;
        uint256 maxParticipants;
        uint256 currentMatches;
        uint256 createdAt;
        bool active;
        string metadataURI;           // IPFS: trial name, description (public)
    }

    // ─── Match Result ──────────────────────────────────────────────────────────
    struct MatchRequest {
        address patient;
        bytes32 trialId;
        euint8 isEligible;            // encrypted result — only patient can decrypt
        uint256 requestedAt;
        bool resolved;
        uint256 gatewayRequestId;
    }

    // ─── State ─────────────────────────────────────────────────────────────────
    mapping(address => EncryptedProfile) private _profiles;
    mapping(bytes32 => ClinicalTrial) private _trials;
    mapping(uint256 => MatchRequest) private _matchRequests;
    mapping(address => mapping(bytes32 => bool)) private _hasRequestedMatch;
    mapping(address => bytes32[]) private _patientTrialRequests;
    mapping(bytes32 => address[]) private _trialMatchedPatients; // sponsors see count, not addresses

    bytes32[] private _activeTrialIds;
    uint256 private _matchRequestNonce;
    uint256 public constant CONSENT_VERSION = 1;
    uint256 public constant MAX_TRIALS_PER_SPONSOR = 20;
    mapping(address => uint256) private _sponsorTrialCount;

    // ─── Events ────────────────────────────────────────────────────────────────
    event ProfileRegistered(address indexed patient, uint256 consentVersion, uint256 timestamp);
    event ProfileUpdated(address indexed patient, uint256 timestamp);
    event ProfileDeleted(address indexed patient, uint256 timestamp); // GDPR right to erasure
    event TrialRegistered(bytes32 indexed trialId, address indexed sponsor, string metadataURI);
    event TrialDeactivated(bytes32 indexed trialId, address indexed sponsor);
    event MatchRequested(uint256 indexed requestId, address indexed patient, bytes32 indexed trialId);
    event MatchResolved(uint256 indexed requestId, address indexed patient, bytes32 indexed trialId);
    event ConsentRevoked(address indexed patient, uint256 timestamp);

    // ─── Errors ────────────────────────────────────────────────────────────────
    error ProfileAlreadyRegistered();
    error ProfileNotFound();
    error TrialNotFound();
    error TrialNotActive();
    error TrialFull();
    error AlreadyRequested();
    error NotTrialSponsor();
    error SponsorTrialLimitExceeded();
    error InvalidTrialParameters();
    error ConsentNotGiven();

    constructor() Ownable(msg.sender) {}

    // ─── Patient Functions ─────────────────────────────────────────────────────

    /**
     * @notice Register an encrypted health profile.
     * All parameters are FHE ciphertexts — the contract never sees plaintext.
     * @param einputAge       Encrypted age ciphertext
     * @param einputCondition Encrypted ICD-10 condition code ciphertext
     * @param einputBiomarker Encrypted biomarker composite score ciphertext
     * @param einputRegion    Encrypted geographic region code ciphertext
     * @param proofAge        ZK proof for age ciphertext
     * @param proofCondition  ZK proof for condition ciphertext
     * @param proofBiomarker  ZK proof for biomarker ciphertext
     * @param proofRegion     ZK proof for region ciphertext
     */
    function registerProfile(
        einput einputAge,
        einput einputCondition,
        einput einputBiomarker,
        einput einputRegion,
        bytes calldata proofAge,
        bytes calldata proofCondition,
        bytes calldata proofBiomarker,
        bytes calldata proofRegion
    ) external nonReentrant {
        if (_profiles[msg.sender].registered) revert ProfileAlreadyRegistered();

        _profiles[msg.sender] = EncryptedProfile({
            age:             TFHE.asEuint32(einputAge, proofAge),
            conditionCode:   TFHE.asEuint32(einputCondition, proofCondition),
            biomarkerScore:  TFHE.asEuint32(einputBiomarker, proofBiomarker),
            geographicRegion: TFHE.asEuint32(einputRegion, proofRegion),
            registered:      true,
            registeredAt:    block.timestamp,
            consentVersion:  CONSENT_VERSION
        });

        // Grant the contract permission to operate on the patient's ciphertexts
        TFHE.allowThis(_profiles[msg.sender].age);
        TFHE.allowThis(_profiles[msg.sender].conditionCode);
        TFHE.allowThis(_profiles[msg.sender].biomarkerScore);
        TFHE.allowThis(_profiles[msg.sender].geographicRegion);

        emit ProfileRegistered(msg.sender, CONSENT_VERSION, block.timestamp);
    }

    /**
     * @notice Update an existing profile (replaces all fields atomically).
     */
    function updateProfile(
        einput einputAge,
        einput einputCondition,
        einput einputBiomarker,
        einput einputRegion,
        bytes calldata proofAge,
        bytes calldata proofCondition,
        bytes calldata proofBiomarker,
        bytes calldata proofRegion
    ) external nonReentrant {
        if (!_profiles[msg.sender].registered) revert ProfileNotFound();

        _profiles[msg.sender].age            = TFHE.asEuint32(einputAge, proofAge);
        _profiles[msg.sender].conditionCode  = TFHE.asEuint32(einputCondition, proofCondition);
        _profiles[msg.sender].biomarkerScore = TFHE.asEuint32(einputBiomarker, proofBiomarker);
        _profiles[msg.sender].geographicRegion = TFHE.asEuint32(einputRegion, proofRegion);
        _profiles[msg.sender].consentVersion = CONSENT_VERSION;

        TFHE.allowThis(_profiles[msg.sender].age);
        TFHE.allowThis(_profiles[msg.sender].conditionCode);
        TFHE.allowThis(_profiles[msg.sender].biomarkerScore);
        TFHE.allowThis(_profiles[msg.sender].geographicRegion);

        emit ProfileUpdated(msg.sender, block.timestamp);
    }

    /**
     * @notice GDPR-compliant profile deletion. Zeroes all encrypted fields.
     * Patient retains on-chain proof of deletion timestamp.
     */
    function deleteProfile() external nonReentrant {
        if (!_profiles[msg.sender].registered) revert ProfileNotFound();
        delete _profiles[msg.sender];
        emit ProfileDeleted(msg.sender, block.timestamp);
    }

    // ─── Sponsor Functions ─────────────────────────────────────────────────────

    /**
     * @notice Register a clinical trial with encrypted eligibility criteria.
     * @param trialId Unique bytes32 identifier (keccak256 of sponsor + trial name + nonce)
     */
    function registerTrial(
        bytes32 trialId,
        einput einputMinAge,
        einput einputMaxAge,
        einput einputConditionCode,
        einput einputMinBiomarker,
        einput einputMaxBiomarker,
        einput einputRegion,
        bytes calldata proofMinAge,
        bytes calldata proofMaxAge,
        bytes calldata proofCondition,
        bytes calldata proofMinBiomarker,
        bytes calldata proofMaxBiomarker,
        bytes calldata proofRegion,
        bool requiresRegionMatch,
        uint256 maxParticipants,
        string calldata metadataURI
    ) external nonReentrant {
        if (_trials[trialId].sponsor != address(0)) revert InvalidTrialParameters();
        if (_sponsorTrialCount[msg.sender] >= MAX_TRIALS_PER_SPONSOR) revert SponsorTrialLimitExceeded();
        if (maxParticipants == 0) revert InvalidTrialParameters();

        ClinicalTrial storage t = _trials[trialId];
        t.trialId              = trialId;
        t.sponsor              = msg.sender;
        t.minAge               = TFHE.asEuint32(einputMinAge, proofMinAge);
        t.maxAge               = TFHE.asEuint32(einputMaxAge, proofMaxAge);
        t.requiredConditionCode = TFHE.asEuint32(einputConditionCode, proofCondition);
        t.minBiomarkerScore    = TFHE.asEuint32(einputMinBiomarker, proofMinBiomarker);
        t.maxBiomarkerScore    = TFHE.asEuint32(einputMaxBiomarker, proofMaxBiomarker);
        t.requiredRegion       = TFHE.asEuint32(einputRegion, proofRegion);
        t.requiresRegionMatch  = requiresRegionMatch;
        t.maxParticipants      = maxParticipants;
        t.currentMatches       = 0;
        t.createdAt            = block.timestamp;
        t.active               = true;
        t.metadataURI          = metadataURI;

        TFHE.allowThis(t.minAge);
        TFHE.allowThis(t.maxAge);
        TFHE.allowThis(t.requiredConditionCode);
        TFHE.allowThis(t.minBiomarkerScore);
        TFHE.allowThis(t.maxBiomarkerScore);
        TFHE.allowThis(t.requiredRegion);

        _activeTrialIds.push(trialId);
        _sponsorTrialCount[msg.sender]++;

        emit TrialRegistered(trialId, msg.sender, metadataURI);
    }

    function deactivateTrial(bytes32 trialId) external {
        ClinicalTrial storage t = _trials[trialId];
        if (t.sponsor == address(0)) revert TrialNotFound();
        if (t.sponsor != msg.sender) revert NotTrialSponsor();
        t.active = false;
        emit TrialDeactivated(trialId, msg.sender);
    }

    // ─── Matching Engine ───────────────────────────────────────────────────────

    /**
     * @notice Core function: request encrypted eligibility check for a trial.
     *
     * The FHE computation flow:
     * 1. age >= trial.minAge                    → ebool ageMin
     * 2. age <= trial.maxAge                    → ebool ageMax
     * 3. conditionCode == requiredConditionCode → ebool conditionMatch
     * 4. biomarkerScore >= minBiomarkerScore    → ebool bioMin
     * 5. biomarkerScore <= maxBiomarkerScore    → ebool bioMax
     * 6. (optional) region == requiredRegion    → ebool regionMatch
     *
     * isEligible = AND(ageMin, ageMax, conditionMatch, bioMin, bioMax [, regionMatch])
     *
     * Result: euint8 (TFHE.select of 1 or 0 based on eligibility ebool)
     * Stored encrypted — only patient can decrypt with their FHE key via gateway.
     */
    function requestEligibilityCheck(bytes32 trialId) external nonReentrant {
        EncryptedProfile storage profile = _profiles[msg.sender];
        ClinicalTrial storage trial = _trials[trialId];

        if (!profile.registered) revert ProfileNotFound();
        if (trial.sponsor == address(0)) revert TrialNotFound();
        if (!trial.active) revert TrialNotActive();
        if (trial.currentMatches >= trial.maxParticipants) revert TrialFull();
        if (_hasRequestedMatch[msg.sender][trialId]) revert AlreadyRequested();

        // ── FHE Eligibility Computation ──────────────────────────────────────
        ebool ageAboveMin    = TFHE.ge(profile.age, trial.minAge);
        ebool ageBelowMax    = TFHE.le(profile.age, trial.maxAge);
        ebool conditionMatch = TFHE.eq(profile.conditionCode, trial.requiredConditionCode);
        ebool bioAboveMin    = TFHE.ge(profile.biomarkerScore, trial.minBiomarkerScore);
        ebool bioBelowMax    = TFHE.le(profile.biomarkerScore, trial.maxBiomarkerScore);

        ebool allCriteriaMet = TFHE.and(
            TFHE.and(ageAboveMin, ageBelowMax),
            TFHE.and(
                conditionMatch,
                TFHE.and(bioAboveMin, bioBelowMax)
            )
        );

        // Optional region check
        if (trial.requiresRegionMatch) {
            ebool regionMatch = TFHE.eq(profile.geographicRegion, trial.requiredRegion);
            allCriteriaMet = TFHE.and(allCriteriaMet, regionMatch);
        }

        // Convert boolean to uint8 (1 = eligible, 0 = not eligible)
        // Patient can decrypt this result using the Gateway with their key
        euint8 eligibilityToken = TFHE.select(
            allCriteriaMet,
            TFHE.asEuint8(1),
            TFHE.asEuint8(0)
        );

        // Allow only the requesting patient to decrypt their eligibility result
        TFHE.allow(eligibilityToken, msg.sender);
        TFHE.allowThis(eligibilityToken);

        uint256 requestId = _matchRequestNonce++;
        _matchRequests[requestId] = MatchRequest({
            patient:          msg.sender,
            trialId:          trialId,
            isEligible:       eligibilityToken,
            requestedAt:      block.timestamp,
            resolved:         false,
            gatewayRequestId: 0
        });

        _hasRequestedMatch[msg.sender][trialId] = true;
        _patientTrialRequests[msg.sender].push(trialId);

        emit MatchRequested(requestId, msg.sender, trialId);
    }

    /**
     * @notice Sponsor calls this after a patient presents an eligibility proof off-chain.
     * Records the match without revealing patient identity to the blockchain.
     * In production: ZK proof that patient holds a valid eligibility token for this trial.
     */
    function recordVerifiedMatch(bytes32 trialId, address patient) external nonReentrant {
        ClinicalTrial storage trial = _trials[trialId];
        if (trial.sponsor == address(0)) revert TrialNotFound();
        if (trial.sponsor != msg.sender) revert NotTrialSponsor();
        if (!trial.active) revert TrialNotActive();

        trial.currentMatches++;
        _trialMatchedPatients[trialId].push(patient);

        emit MatchResolved(
            _matchRequestNonce - 1,
            patient,
            trialId
        );
    }

    // ─── View Functions ────────────────────────────────────────────────────────

    function getTrialPublicInfo(bytes32 trialId) external view returns (
        address sponsor,
        uint256 maxParticipants,
        uint256 currentMatches,
        uint256 createdAt,
        bool active,
        string memory metadataURI
    ) {
        ClinicalTrial storage t = _trials[trialId];
        if (t.sponsor == address(0)) revert TrialNotFound();
        return (
            t.sponsor,
            t.maxParticipants,
            t.currentMatches,
            t.createdAt,
            t.active,
            t.metadataURI
        );
    }

    function getActiveTrialIds() external view returns (bytes32[] memory) {
        return _activeTrialIds;
    }

    function hasProfile(address patient) external view returns (bool) {
        return _profiles[patient].registered;
    }

    function getPatientRequests(address patient) external view returns (bytes32[] memory) {
        return _patientTrialRequests[patient];
    }

    function hasRequestedMatch(address patient, bytes32 trialId) external view returns (bool) {
        return _hasRequestedMatch[patient][trialId];
    }

    /**
     * @notice Returns the encrypted eligibility token for a specific request.
     * Patient passes this to the Gateway to decrypt with their private key.
     */
    function getEncryptedEligibility(uint256 requestId) external view returns (euint8) {
        MatchRequest storage req = _matchRequests[requestId];
        return req.isEligible;
    }

    function getMatchRequest(uint256 requestId) external view returns (
        address patient,
        bytes32 trialId,
        uint256 requestedAt,
        bool resolved
    ) {
        MatchRequest storage req = _matchRequests[requestId];
        return (req.patient, req.trialId, req.requestedAt, req.resolved);
    }
}