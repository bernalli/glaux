// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {VoteOp, reserveVoteOp} from "../lib/Vote.sol";
import {CoreFrames} from "../lib/CoreFrames.sol";
import {Vm, VmSafe} from "forge-std/Vm.sol";
import {Expect} from "../lib/Expect.sol";
import {ECall, ESig, EUpdate, EPqSig, EHashOpening, GlauxEncoder, GlauxRef} from "../lib/GlauxEncoder.sol";
import {
    AccountSpec,
    Acct,
    SpendOp,
    ConfigOp,
    ChangeRequest,
    CurveRef,
    CurveModel,
    CurveOps,
    CurveFixture
} from "../spend/CurveFixture.sol";
import {CurveSigner} from "../spend/CurveSigner.sol";
import {
    ReserveRequest,
    ReserveOp,
    ReserveLayout,
    ReserveRef,
    ReserveVerdict,
    ReserveOps
} from "./InitReserveFixture.sol";
import {
    STATE_SLOT,
    PQ_ROOT_SLOT,
    MODULE_SLOT,
    MODULE_HASH_SLOT,
    NONCE_MAX,
    UPDATE_NONCE_MAX,
    SLH_SIG_LEN,
    LOCK,
    ANCHORED,
    ROTATED,
    KeyChanged,
    PqChanged
} from "../../src/lib/GlauxConstants.sol";

// INIT_RESERVE (op 4) is driven by `initReserve` and `initReserveRejected`, with the block builders of
// InitReserveFixture.sol and the binding SLH verifier double that the test installs at SLH_VERIFIER before the
// handler (a declared test double that accepts only the binding tag and proves no possession; see
// InitReserveFixture.sol). The handler account is injected, not born: the journaled birth on two worlds is in
// ConfigTransitions.t.sol (S-08), the birth itself in test/worlds.

// Faults of `ConfigHandler.initReserveRejected`: each mutates one field of a valid INIT_RESERVE block.
uint256 constant RESERVE_FAULT_OPENING = 0;
uint256 constant RESERVE_FAULT_CHANGED_POSITION = 1;
uint256 constant RESERVE_FAULT_NO_ADDITION = 2;
uint256 constant RESERVE_FAULT_DUPLICATE_ADDITION = 3;
uint256 constant RESERVE_FAULT_PROOF_MISSING = 4;
uint256 constant RESERVE_FAULT_FOREIGN_SIGNER = 5;
uint256 constant RESERVE_FAULT_OTHER_ACCOUNT = 6;
uint256 constant RESERVE_FAULT_PROOF_KEY = 7;
uint256 constant RESERVE_FAULT_PROOF_FORGED = 8;
uint256 constant RESERVE_FAULT_TRAILING = 9;
uint256 constant RESERVE_FAULTS = 10;

/// @dev The ERC-20 fixture of the test world (deployed and funded by the test before the handler) and the spender of
/// the account's allowance. The handler compares their state before and after every action (C.4).
address constant CONFIG_TOKEN = address(uint160(0xC001));
address constant CONFIG_SPENDER = address(uint160(0xB0B2));

/// @dev The functions of the ERC-20 fixture that the handler and its tests call.
interface IConfigToken {
    function approve(address spender, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function balanceOf(address holder) external view returns (uint256);
    function allowance(address owner, address spender) external view returns (uint256);
    function fixtureSetBalance(address holder, uint256 amount) external;
    function fixtureSetAllowance(address owner, address spender, uint256 amount) external;
}

// Faults of `ConfigHandler.spendRejected`: each mutates one field of a valid SEL_SPEND operation.
uint256 constant SPEND_FAULT_EXPIRED_ZERO = 0;
uint256 constant SPEND_FAULT_EXPIRED_PAST = 1;
uint256 constant SPEND_FAULT_COMMITMENT = 2;
uint256 constant SPEND_FAULT_TRAILING = 3;
uint256 constant SPEND_FAULT_STALE_NONCE = 4;
uint256 constant SPEND_FAULT_FOREIGN_SIGNER = 5;
uint256 constant SPEND_FAULT_OTHER_CHAIN = 6;
uint256 constant SPEND_FAULT_SWAPPED_SIGNATURES = 7;
uint256 constant SPEND_FAULT_CALL_REVERTS = 8;
uint256 constant SPEND_FAULT_REENTER_SPEND = 9;
uint256 constant SPEND_FAULT_REENTER_CONFIG = 10;
uint256 constant SPEND_FAULTS = 11;

// Faults of `ConfigHandler.changeRejected`: each mutates one field of a valid SEL_CONFIG block.
uint256 constant CONFIG_FAULT_COMMITMENT = 0;
uint256 constant CONFIG_FAULT_OP = 1;
uint256 constant CONFIG_FAULT_OLD_SALT = 2;
uint256 constant CONFIG_FAULT_INDEX = 3;
uint256 constant CONFIG_FAULT_NEW_KIND = 4;
uint256 constant CONFIG_FAULT_ZERO_KEY = 5;
uint256 constant CONFIG_FAULT_DUPLICATE = 6;
uint256 constant CONFIG_FAULT_FOREIGN_SIGNER = 7;
uint256 constant CONFIG_FAULT_STALE_UPDATE_NONCE = 8;
uint256 constant CONFIG_FAULT_OTHER_ACCOUNT = 9;
uint256 constant CONFIG_FAULT_FOREIGN_POSSESSION = 10;
uint256 constant CONFIG_FAULT_TRAILING = 11;
uint256 constant CONFIG_FAULTS = 12;

// Paths of `ConfigHandler.otherPath`: entries that are neither a spend nor a configuration block (spec 5.9-5.10).
uint256 constant OTHER_RECEIVE = 0;
uint256 constant OTHER_HOOK_721 = 1;
uint256 constant OTHER_HOOK_1155 = 2;
uint256 constant OTHER_HOOK_1155_BATCH = 3;
uint256 constant OTHER_TOKENS_RECEIVED = 4;
uint256 constant OTHER_UNKNOWN_SELECTOR = 5;
uint256 constant OTHER_SHORT_CALLDATA = 6;
uint256 constant OTHER_PATHS = 7;

// Call batches of a valid spend (`ConfigHandler.spend`, shapeSeed % CALL_SHAPES).
uint256 constant SHAPE_NONE = 0;
uint256 constant SHAPE_TRANSFER = 1;
uint256 constant SHAPE_OBSERVE = 2;
uint256 constant SHAPE_SELF_VALUE = 3;
uint256 constant SHAPE_SELF_HOOK = 4;
uint256 constant SHAPE_DATA = 5;
uint256 constant SHAPE_MIXED = 6;
uint256 constant SHAPE_TOKEN = 7;
uint256 constant CALL_SHAPES = 8;

/// @dev The publication slot of spec §5.4, from its formula: keccak256("glaux.account.published") - 1. Its word is
/// publishKey(st, pqEpoch) = (1 << 48) | (updateNonce(st) << 32) | pqEpoch, and 0 before the first publication.
uint256 constant PUBLISHED_SLOT = uint256(keccak256("glaux.account.published")) - 1;
uint256 constant PUBLISH_KEY_BIT = 1 << 48;
uint256 constant PUBLISH_NONCE_SHIFT = 32;

// `openingSeed % PUBLISH_OPENINGS` of `ConfigHandler.publishConfig`.
uint256 constant PUBLISH_OPENING_CURRENT = 0;
uint256 constant PUBLISH_OPENING_STALE = 1;
uint256 constant PUBLISH_OPENINGS = 2;

// `callerSeed % PUBLISHERS` of `ConfigHandler.publishConfig`; the other values pick a fresh address.
uint256 constant PUBLISHER_HANDLER = 0;
uint256 constant PUBLISHER_ACCOUNT = 1;
uint256 constant PUBLISHERS = 4;

// `opSeed % 3` of `ConfigHandler.change`.
uint256 constant OP_SEED_REPLACE = 0;
uint256 constant OP_SEED_ADD = 1;
uint256 constant OP_SEED_REMOVE = 2;

// `keySeed % 4` of `ConfigHandler.change` (the rest, keySeed >> 2, picks the kind or the slot).
uint256 constant KEY_MODE_FRESH = 0;
uint256 constant KEY_MODE_OWN_TWIN = 1;
uint256 constant KEY_MODE_TWIN = 2;
uint256 constant KEY_MODE_COPY = 3;
uint256 constant KEY_MODES = 4;
uint256 constant KEY_MODE_BITS = 2;

/// @dev Revert reason of `ConfigInvariantProbe.fail`, propagated unchanged by the spend that called it.
error ProbeFailure(uint256 tag);

/// @notice Call target of the spends driven by ConfigHandler. It records the account state word it sees while the
/// account runs its calls, accepts value, and reverts with the given bytes on request.
contract ConfigInvariantProbe {
    Vm private constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    address public immutable glauxAccount;
    uint256 public observations;
    uint256 public lastObserved;

    constructor(address glauxAccount_) {
        glauxAccount = glauxAccount_;
    }

    function observe() external payable {
        lastObserved = uint256(VM.load(glauxAccount, bytes32(STATE_SLOT)));
        observations++;
    }

    function fail(bytes calldata reason) external payable {
        bytes memory r = reason;
        assembly ("memory-safe") {
            revert(add(r, 32), mload(r))
        }
    }

    receive() external payable {}
}

/// @notice Invariant handler over one injected ANCHORED | ROTATED account. Its actions are valid and invalid SEL_SPEND
/// operations, valid and invalid REPLACE, ADD, REMOVE and INIT_RESERVE blocks, the entries that are neither (receive,
/// hooks, unknown selectors), publishConfig of the current opening or of an opening the account has left, from any
/// caller and with any value, and a declared counter harness. A test-side model predicts the exact outcome of every
/// action from the dispatch specification (CONFIG steps 8a-8g, 10b, 12b and 14 for op 4) and spec §7.9 (publishConfig steps 1-5);
/// each action then checks the exact revert data or the success effects, the state word, the counters (I-02), the PQ
/// root (I-04: only an applied INIT_RESERVE moves it, add-only), LOCK (I-05), the storage writes (I-07), the account
/// logs and the value accounting. The publication model is the set of pairs (updateNonce, pqEpoch) published with
/// surviving effects (I-11): every action other than publishConfig leaves PUBLISHED_SLOT unchanged, read before and
/// after the action.
/// @dev Every check reverts on failure: the invariant tests run with fail-on-revert, and a direct call from a unit test
/// fails that test. The handler never reverts on an outcome the model predicts.
contract ConfigHandler is CurveFixture {
    uint8 internal constant PATH_SPEND = 1;
    uint8 internal constant PATH_CONFIG = 2;
    uint8 internal constant PATH_OTHER = 3;

    // Rank of a predicted rejection: 10 x the dispatch step, plus the position of the check inside that step. The
    // lowest rank among the faults of an operation is the error the account must return.
    uint256 internal constant NO_FAULT = type(uint256).max;
    uint256 internal constant RANK_SPEND_EXPIRY = 30;
    uint256 internal constant RANK_SPEND_OPENING = 40;
    uint256 internal constant RANK_SPEND_TRAILING = 60;
    uint256 internal constant RANK_SPEND_OVERFLOW = 70;
    uint256 internal constant RANK_SPEND_SAME_KEY = 80;
    uint256 internal constant RANK_SPEND_SIGNATURE = 90;
    uint256 internal constant RANK_SPEND_CALLS = 100;
    uint256 internal constant RANK_CONFIG_COMMITMENT = 30;
    uint256 internal constant RANK_CONFIG_OP = 40;
    uint256 internal constant RANK_CONFIG_OLD_SALT = 50;
    uint256 internal constant RANK_CONFIG_INDEX = 70;
    uint256 internal constant RANK_RESERVE_OPENING_FORM = 80;
    uint256 internal constant RANK_RESERVE_OPENING_ROOT = 82;
    uint256 internal constant RANK_RESERVE_TWO_FINGERPRINTS = 83;
    uint256 internal constant RANK_RESERVE_PRESERVE = 84;
    uint256 internal constant RANK_RESERVE_GROWTH = 85;
    uint256 internal constant RANK_CONFIG_NEW_KIND = 90;
    uint256 internal constant RANK_CONFIG_ZERO_KEY = 92;
    uint256 internal constant RANK_CONFIG_DUPLICATE = 93;
    uint256 internal constant RANK_CONFIG_OVERFLOW = 100;
    uint256 internal constant RANK_RESERVE_PROOFS_FORM = 105;
    uint256 internal constant RANK_CONFIG_SAME_KEY = 110;
    uint256 internal constant RANK_CONFIG_SIGNATURE = 111;
    uint256 internal constant RANK_CONFIG_POSSESSION = 120;
    uint256 internal constant RANK_RESERVE_PROOFS = 125;
    uint256 internal constant RANK_CONFIG_TRAILING = 130;

    /// @dev Upper bounds of the value sent with an action and of the value of one signed call.
    uint256 internal constant MAX_CALLVALUE = 0.1 ether;
    uint256 internal constant MAX_CALL_VALUE = 0.001 ether;
    /// @dev Bounds of the token amount and allowance of a SHAPE_TOKEN spend, far below the account's token balance.
    uint256 internal constant MAX_TOKEN_PAY = 1_000_000;
    uint256 internal constant MAX_TOKEN_ALLOWANCE = 1 ether;
    uint256 internal constant MIN_TOKEN_FUNDS = 1 ether;
    /// @dev The allowance a rejected spend tries to set: no valid spend of the handler sets it.
    uint256 internal constant ROGUE_ALLOWANCE = type(uint256).max;
    uint256 internal constant X_LEN = 32;
    uint256 internal constant SECP_KEY_LEN = 20;
    uint256 internal constant COUNTER_GAPS = 3;

    bytes4 internal constant MAGIC_721 = 0x150b7a02;
    bytes4 internal constant MAGIC_1155 = 0xf23a6e61;
    bytes4 internal constant MAGIC_1155_BATCH = 0xbc197c81;
    bytes4 internal constant UNKNOWN_SELECTOR = bytes4(keccak256("glaux.test.unknownSelector()"));

    bytes32 internal constant FRESH_KEY_SEED = keccak256("glaux.test.config-invariants.fresh-key");
    bytes32 internal constant FRESH_SALT_SEED = keccak256("glaux.test.config-invariants.fresh-salt");
    bytes32 internal constant FRESH_PQ_SEED = keccak256("glaux.test.config-invariants.fresh-slh-pk");
    uint8 internal constant INIT_RESERVE = ReserveRef.INIT_RESERVE;
    uint256 internal constant ALL_MASKS = 15;
    /// @dev Bytes of a ReserveProof before its signature: index(1) || pk(32).
    uint256 internal constant PROOF_HEAD_LEN = 33;
    /// @dev Topic of Configured(n, slotHash[4], pqEpoch, keyId[4], salt) (spec §7.10), not anonymous.
    bytes32 internal constant CONFIGURED_TOPIC = keccak256("Configured(uint8,bytes32[4],uint32,bytes32[4],bytes32)");
    /// @dev Topic 0 of Discover(bytes32 indexed slotHash) (spec §7.10); topic 1 is the slot hash, the data is empty.
    bytes32 internal constant DISCOVER_LOG_TOPIC = keccak256("Discover(bytes32)");
    bytes32 internal constant PUBLISHER_SEED = keccak256("glaux.test.config-invariants.publisher");
    /// @dev Openings of the configurations the account has left, kept for publishConfig in a ring of this size.
    uint256 internal constant STALE_RING = 4;

    /// @dev The error the account must return, or NO_FAULT for success.
    struct Fault {
        uint256 rank;
        bytes err;
    }

    /// @dev Everything an action must produce: outcome, return or revert data, state word, balance and account log.
    struct Expected {
        uint8 path;
        bool ok;
        bytes err;
        bool checkRet;
        bytes ret;
        uint256 state;
        uint256 balance;
        bool hasLog;
        bytes32 topic0;
        bytes logData;
        uint256 tokenOut;
        bool approves;
        uint256 approved;
        /// @dev The PQ root after the action; an applied INIT_RESERVE (`reserve`) also writes it and logs PqChanged
        /// with `pqChangedData` before KeyChanged.
        bytes32 root;
        bool reserve;
        bytes pqChangedData;
        bool emitsDiscover;
        bytes32 discoverSlotHash;
    }

    /// @dev A SEL_UPDATE_SPEND bundle planned on the model: its calldata, the model after its blocks (`end`, state word
    /// `st`), the block count and the INIT_RESERVE count, the predicted outcome, the final spend and its call shape,
    /// and the account logs of an applied bundle in order (topic and data; Executed last, empty data). `installed`
    /// holds the slot hash of the new key of each REPLACE and ADD block, in block order (`replaceAdds` of them), for
    /// the §11.3 Discover parity ghosts.
    struct UpdatePlan {
        bytes data;
        Acct end;
        uint256 st;
        uint256 blocks;
        uint256 reserves;
        bool ok;
        bytes err;
        uint256 shape;
        SpendOp sp;
        uint256 logCount;
        bytes32[9] topics;
        bytes32[9] topic1;
        uint8[9] topicCount;
        bytes[9] logData;
        uint256 replaceAdds;
        bytes32[3] installed;
    }

    /// @dev A publishConfig planned on the model: calldata, caller and value, the predicted outcome (spec §7.9 steps
    /// 3-5), the key of the pair (updateNonce, pqEpoch) of the opening and the data of the Configured it must emit.
    struct PublishPlan {
        bytes data;
        address caller;
        uint256 value;
        bool ok;
        bytes err;
        uint256 key;
        bytes logData;
    }

    /// @dev External state an action can move (C.4): token balances, allowance, ETH of the call targets.
    struct ExternalState {
        uint256 tokenBalance;
        uint256 sinkTokens;
        uint256 allowance;
        uint256 sinkBalance;
        uint256 probeBalance;
    }

    address public immutable glauxAccount;
    bytes32 public immutable pqRoot0;
    ConfigInvariantProbe public immutable probe;
    address public immutable sink;

    // Model of the current configuration. The PQ vector changes only by an applied INIT_RESERVE (I-04).
    uint8 public n;
    uint8[4] internal kinds;
    uint256[4] internal sks;
    bytes32 internal salt;
    uint32 internal pqEpoch;
    bytes32[4] internal keyIds;

    uint256 public expectedState;
    uint256 public expectedBalance;
    bytes32 public expectedPqRoot;
    /// @dev nonce == nonceBase + spendsApplied and updateNonce == updateNonceBase + changesApplied (I-02); only the
    /// declared counter harness moves the bases.
    uint256 public nonceBase;
    uint256 public updateNonceBase;

    uint256 public spendsApplied;
    uint256 public spendsRejected;
    uint256 public changesApplied;
    uint256 public changesRejected;
    uint256 public othersAccepted;
    uint256 public othersRejected;
    uint256 public counterJumps;
    /// @dev Applied SHAPE_TOKEN spends, and rejected spends whose batch was the token batch (non-vacuity of C.4).
    uint256 public tokenSpendsApplied;
    uint256 public rejectedTokenBatches;
    uint256[SPEND_FAULTS] public spendFaultHits;
    uint256[CONFIG_FAULTS] public configFaultHits;
    /// @dev Applied and rejected INIT_RESERVE blocks (also counted in changesApplied and changesRejected).
    uint256 public reservesApplied;
    uint256 public reservesRejected;
    uint256[RESERVE_FAULTS] public reserveFaultHits;
    /// @dev Applied and rejected SEL_UPDATE_SPEND bundles, and the blocks the applied ones carried (the blocks are
    /// also counted in changesApplied and reservesApplied, the spend in spendsApplied).
    uint256 public updateSpendsApplied;
    uint256 public updateSpendsRejected;
    uint256 public updateSpendBlocksApplied;
    bytes public lastRevert;

    /// @dev I-11 ghost model: the expected PUBLISHED_SLOT word (0 until the first publication, then the key of the last
    /// one), the set of published pairs by key, the keys in publication order and the Configured logs that
    /// publishConfig emitted per key.
    uint256 public expectedPublished;
    mapping(uint256 => bool) public pairPublished;
    uint256[] internal publishedKeys;
    mapping(uint256 => uint256) public configuredPerKey;
    uint256 public publishesApplied;
    uint256 public publishesDuplicate;
    uint256 public publishesBadConfig;
    /// @dev Applied publications whose caller was the account itself, and those that carried value (non-vacuity).
    uint256 public publishesByAccount;
    uint256 public publishesWithValue;
    /// @dev The ring of left openings (`STALE_RING`) and the number of openings ever left.
    EHashOpening[STALE_RING] internal staleOpenings;
    uint256 public retiredOpenings;

    /// @dev §11.3 `Discover` count parity ghosts. The account is injected, not born, so its history holds no birth
    /// Discover and the birth term n of the invariant is 0 here (births are covered by EventDiscovery.t.sol).
    /// `survivingReplaceAndAdd` counts the applied REPLACE and ADD blocks of SEL_CONFIG and SEL_UPDATE_SPEND, and
    /// `expectedDiscoverTopics` holds the slot hash that each of them installed, in application order.
    /// `recordedDiscoverTopics` holds topic 1 of every Discover that the account logged in a surviving action, in
    /// log order. Rejected actions revert and commit no log, so they add to none of the three.
    uint256 public survivingReplaceAndAdd;
    bytes32[] internal expectedDiscoverTopics;
    bytes32[] internal recordedDiscoverTopics;

    uint256 internal freshCount;

    /// @param glauxAccount_ The account created by the test from `s` (clone at create2(c), injected pre-state).
    /// @param s The specification the account was created from.
    constructor(address glauxAccount_, AccountSpec memory s) {
        Acct memory a = CurveModel.build(s, IMPL);
        require(a.addr == glauxAccount_, "ConfigHandler: the account is not the clone of the spec");
        require(CONFIG_TOKEN.code.length != 0, "ConfigHandler: the token fixture is not deployed");
        require(
            IConfigToken(CONFIG_TOKEN).balanceOf(glauxAccount_) >= MIN_TOKEN_FUNDS,
            "ConfigHandler: the account holds no tokens"
        );
        require(SLH_VERIFIER.code.length != 0, "ConfigHandler: no SLH verifier for INIT_RESERVE");
        require(
            vm.load(glauxAccount_, bytes32(PUBLISHED_SLOT)) == bytes32(0), "ConfigHandler: the account has published"
        );
        glauxAccount = glauxAccount_;
        pqRoot0 = a.pqRoot;
        expectedPqRoot = a.pqRoot;
        probe = new ConfigInvariantProbe(glauxAccount_);
        sink = address(uint160(uint256(keccak256("glaux.test.config-invariants.sink"))));
        n = a.n;
        for (uint256 j = 0; j < 4; j++) {
            kinds[j] = a.kinds[j];
            sks[j] = a.sks[j];
            keyIds[j] = a.keyIds[j];
        }
        salt = a.salt;
        pqEpoch = a.pqEpoch;
        expectedState = CurveRef.anchoredState(s.nonce, s.updateNonce, a.c);
        expectedBalance = glauxAccount_.balance;
        nonceBase = s.nonce;
        updateNonceBase = s.updateNonce;
    }

    // ================================================================================================== actions

    /// @notice A valid spend by the signing pair `pairSeed` with the call batch `shapeSeed`, sent with value 0 or
    /// > 0. It succeeds unless the model has the nonce at its maximum (step 7) or two equal revealed keys (step 8).
    function spend(uint256 pairSeed, uint256 shapeSeed, uint256 valueSeed) external {
        SpendOp memory op = _validSpend(_model(), pairSeed, _calls(shapeSeed));
        Fault memory f = _noFault();
        _runSpend(op, CurveOps.encodeSpend(op), _callValue(valueSeed), f, shapeSeed);
    }

    /// @notice A spend with one field mutated (fault `faultSeed % SPEND_FAULTS`); the model gives its exact error.
    /// Its batch approves a rogue allowance, transfers tokens and pays ETH (the call faults replace it), so that an
    /// executed rejection would move the external state the handler compares.
    function spendRejected(uint256 pairSeed, uint256 faultSeed, uint256 valueSeed) external {
        Acct memory a = _model();
        SpendOp memory op = _validSpend(a, pairSeed, _tokenBatch(ROGUE_ALLOWANCE, 1, 1));
        uint256 fault = faultSeed % SPEND_FAULTS;
        spendFaultHits[fault]++;
        if (fault < SPEND_FAULT_CALL_REVERTS) rejectedTokenBatches++;
        Fault memory f = _noFault();
        bytes memory data = _applySpendFault(a, op, fault, faultSeed >> 8, f);
        _runSpend(op, data, _callValue(valueSeed), f, SHAPE_NONE);
    }

    /// @notice A REPLACE (index `indexSeed % n`), ADD or REMOVE (index 3) signed by the pair `pairSeed`. ADD on n = 4,
    /// REMOVE on n = 3, a duplicate key, an updateNonce at its maximum and equal revealed keys are rejected by the
    /// model with the error of their dispatch step; everything else must apply.
    function change(uint256 opSeed, uint256 pairSeed, uint256 indexSeed, uint256 keySeed, uint256 valueSeed) external {
        Acct memory a = _model();
        ChangeRequest memory q = _request(a, uint8(1 + opSeed % 3), pairSeed, indexSeed);
        if (q.op != GlauxEncoder.REMOVE) _chooseKey(a, q, keySeed);
        ConfigOp memory op = CurveOps.change(a, q);
        Fault memory f = _noFault();
        _runConfig(a, op, CurveOps.encodeConfig(op), _callValue(valueSeed), f);
    }

    /// @notice A block whose op fits the current n (REPLACE, or ADD on n = 3 / REMOVE on n = 4) with one field
    /// mutated (fault `faultSeed % CONFIG_FAULTS`); the model gives its exact error.
    function changeRejected(uint256 opSeed, uint256 pairSeed, uint256 indexSeed, uint256 faultSeed, uint256 valueSeed)
        external
    {
        Acct memory a = _model();
        ChangeRequest memory q = _fittingRequest(a, opSeed, pairSeed, indexSeed);
        uint256 fault = faultSeed % CONFIG_FAULTS;
        configFaultHits[fault]++;
        if (q.op == GlauxEncoder.REMOVE && _needsNewKey(fault)) fault = CONFIG_FAULT_FOREIGN_SIGNER;
        Fault memory f = _noFault();
        ConfigOp memory op = _configFaultOp(a, q, fault, faultSeed >> 8, f);
        _runConfig(a, op, _configFaultData(op, fault, faultSeed >> 8, f), _callValue(valueSeed), f);
    }

    /// @notice A valid INIT_RESERVE (op 4, index 0) by the pair `pairSeed`: W = V plus fresh key ids at the free
    /// positions that `maskSeed` picks, one binding-tag proof per added position, signed for the next
    /// updateNonce. The model rejects it at the first failing step: 8d when V holds two fingerprints already, 8f when
    /// no position is free, 10 at the updateNonce maximum, 11 on equal revealed keys; otherwise it applies (step 14).
    function initReserve(uint256 pairSeed, uint256 maskSeed, uint256 valueSeed) external {
        Acct memory a = _model();
        ReserveOp memory op = _validReserve(a, pairSeed, maskSeed);
        Fault memory f = _noFault();
        _runReserve(op, ReserveOps.encode(op), _callValue(valueSeed), f);
    }

    /// @notice An INIT_RESERVE with one field mutated (fault `faultSeed % RESERVE_FAULTS`), re-signed when the field
    /// is signed; the model gives its exact error.
    function initReserveRejected(uint256 pairSeed, uint256 faultSeed, uint256 valueSeed) external {
        Acct memory a = _model();
        ReserveOp memory op = _validReserve(a, pairSeed, faultSeed >> 8);
        uint256 fault = faultSeed % RESERVE_FAULTS;
        reserveFaultHits[fault]++;
        Fault memory f = _noFault();
        bytes memory data = _applyReserveFault(a, op, fault, faultSeed >> 16, f);
        _runReserve(op, data, _callValue(valueSeed), f);
    }

    /// @notice SEL_UPDATE_SPEND (spec 7.4, updateAndSpend): 1 + countSeed % 3 blocks chained on the model, each signed
    /// for the next updateNonce on the configuration the previous block installs, then a spend on the final
    /// configuration with the call batch `countSeed >> 8`, sent with value 0 or > 0. A block is INIT_RESERVE while the
    /// vector holds fewer than two fingerprints and its seed is 0 mod 3, the ADD or REMOVE that fits n when it is 1
    /// mod 3, a REPLACE otherwise; the seed of the first block is `blockSeed` itself, so that a caller can pick its op.
    /// The model predicts the first failing step, in block order: a duplicate candidate (CONFIG 9), the updateNonce
    /// at its maximum (step 10, Overflow) and equal revealed keys (step 11, BadAuth); then for the spend the nonce at its
    /// maximum (SPEND 7) and equal revealed keys (step 8). Every other bundle must apply; a rejected one is recorded,
    /// never a failure of the campaign.
    function updateAndSpend(uint256 countSeed, uint256 blockSeed, uint256 pairSeed, uint256 valueSeed) external {
        UpdatePlan memory p = _planUpdateSpend(1 + countSeed % 3, blockSeed, pairSeed, countSeed >> 8);
        _runUpdateSpend(p, _callValue(valueSeed));
    }

    /// @notice An entry that is neither a spend nor a configuration block: receive, the three receiver hooks,
    /// tokensReceived, an unknown selector and 1-3 byte calldata, with value 0 or > 0 (spec 5.9, the dispatch specification R5).
    function otherPath(uint256 pathSeed, uint256 valueSeed) external {
        uint256 value = _callValue(valueSeed);
        uint256 path = pathSeed % OTHER_PATHS;
        Expected memory e;
        e.path = PATH_OTHER;
        e.ok = true;
        e.checkRet = true;
        e.state = expectedState;
        e.root = expectedPqRoot;
        bytes memory data;
        if (path == OTHER_HOOK_721) {
            data = _hook721(pathSeed);
            e.ret = abi.encode(MAGIC_721);
        } else if (path == OTHER_HOOK_1155) {
            data = _hook1155(pathSeed);
            e.ret = abi.encode(MAGIC_1155);
        } else if (path == OTHER_HOOK_1155_BATCH) {
            data = _hook1155Batch(pathSeed);
            e.ret = abi.encode(MAGIC_1155_BATCH);
        } else if (path == OTHER_TOKENS_RECEIVED) {
            // Pure and in the closed list of R5: with value it reverts with empty data before any step.
            data = abi.encodeWithSignature(
                "tokensReceived(address,address,address,uint256,bytes,bytes)",
                sink,
                sink,
                glauxAccount,
                uint256(1),
                bytes(""),
                bytes("")
            );
            e.ok = value == 0;
        } else if (path == OTHER_UNKNOWN_SELECTOR || path == OTHER_SHORT_CALLDATA) {
            // Spec 5.9: with value the account accepts and returns empty; without value and without a module (before
            // MIGRA) it reverts NoModule. Calldata of 1-3 bytes follows the same rule.
            data = path == OTHER_UNKNOWN_SELECTOR
                ? abi.encodePacked(UNKNOWN_SELECTOR, bytes32(pathSeed))
                : GlauxEncoder.prefix(abi.encodePacked(keccak256(abi.encode(pathSeed))), 1 + (pathSeed >> 8) % 3);
            e.ok = value > 0;
            if (!e.ok) e.err = errNoModule();
        }
        e.balance = e.ok ? expectedBalance + value : expectedBalance;
        _execute(data, value, e);
        if (e.ok) othersAccepted++;
        else othersRejected++;
    }

    /// @notice Declared harness, not an account path: puts the nonce (whichSeed even) or the updateNonce (odd) at
    /// max - gap, gap in [0, 2], with vm.store. It acts once per counter: when the counter is already within 2 of its
    /// maximum it does nothing, so that a run reaches the last allowed increment and then Overflow. It leaves
    /// PUBLISHED_SLOT unchanged (I-11): an updateNonce moved here gives the unchanged opening a new pair.
    function counterNearLimit(uint256 whichSeed, uint256 gapSeed) external {
        uint256 published = _published();
        _counterNearLimit(whichSeed, gapSeed);
        _checkPublishedKept(published);
    }

    /// @notice publishConfig (spec §7.9) of the current opening (`openingSeed % PUBLISH_OPENINGS` ==
    /// PUBLISH_OPENING_CURRENT) or of an opening the account has left (one of the last STALE_RING; while none is left,
    /// the current opening with another salt, which opens no state of the account), from the handler, the account
    /// itself or a fresh address (`callerSeed % PUBLISHERS`), with value 0 or > 0. The model predicts step 3
    /// (BadConfig unless the opening passes checkCommitment and its root is the PQ root) and step 4 (Duplicate when
    /// the pair (updateNonce, pqEpoch) is in the set of published pairs); otherwise the publication applies:
    /// PUBLISHED_SLOT:= publishKey, one Configured with the opening, empty returndata, nothing else written.
    function publishConfig(uint256 openingSeed, uint256 callerSeed, uint256 valueSeed) external {
        Acct memory a = _model();
        EHashOpening memory h = openingSeed % PUBLISH_OPENINGS == PUBLISH_OPENING_CURRENT
            ? _openingOf(a)
            : _staleOpening(a, openingSeed / PUBLISH_OPENINGS);
        _runPublish(_planPublish(h, callerSeed, valueSeed));
    }

    function _counterNearLimit(uint256 whichSeed, uint256 gapSeed) internal {
        uint256 gap = gapSeed % COUNTER_GAPS;
        uint256 st = expectedState;
        if (whichSeed % 2 == 0) {
            if (CurveRef.nonceOf(st) >= NONCE_MAX - 2) return;
            st = CurveRef.withNonce(st, uint64(NONCE_MAX - gap));
            nonceBase = NONCE_MAX - gap - spendsApplied;
        } else {
            if (CurveRef.updateNonceOf(st) >= UPDATE_NONCE_MAX - 2) return;
            st = CurveRef.withUpdateNonce(st, uint16(UPDATE_NONCE_MAX - gap));
            updateNonceBase = UPDATE_NONCE_MAX - gap - changesApplied;
        }
        _setState(glauxAccount, st);
        expectedState = st;
        counterJumps++;
    }

    // ========================================================================================== publish paths

    /// @dev The HashOpening of model `a` (spec §5.6): n, the slot hashes of slots 0..n-1 (zero beyond n), pqEpoch,
    /// the PQ vector and the salt.
    function _openingOf(Acct memory a) internal pure returns (EHashOpening memory h) {
        h.n = a.n;
        for (uint256 j = 0; j < a.n; j++) {
            h.slotHashes[j] = a.slotHashes[j];
        }
        h.pqEpoch = a.pqEpoch;
        for (uint256 j = 0; j < 4; j++) {
            h.keyIds[j] = a.keyIds[j];
        }
        h.salt = a.salt;
    }

    /// @dev One of the last STALE_RING openings the account has left, `back` steps back from the newest; while none is
    /// left, the current opening with its salt inverted (an opening of no state of the account).
    function _staleOpening(Acct memory a, uint256 back) internal view returns (EHashOpening memory h) {
        uint256 left = retiredOpenings;
        if (left == 0) {
            h = _openingOf(a);
            h.salt = ~h.salt;
            return h;
        }
        uint256 kept = left < STALE_RING ? left : STALE_RING;
        h = staleOpenings[(left - 1 - back % kept) % STALE_RING];
    }

    /// @dev Keeps the opening of the configuration that the account leaves; `_commit` calls it before the model moves.
    function _retire(EHashOpening memory h) internal {
        staleOpenings[retiredOpenings % STALE_RING] = h;
        retiredOpenings++;
    }

    /// @dev The publication of `h` on the model. Steps 1-2 of spec §7.9 hold for every opening of the handler (the
    /// account is ANCHORED, the opening is a well-formed HashOpening of a model state, epoch and vector agree). Step 3:
    /// checkCommitment of the opening's c on the state word, then root(pqEpoch, keyIds) == PQ_ROOT_SLOT. Step 4: the
    /// pair (updateNonce of the state word, pqEpoch of the opening) already in the published set gives Duplicate.
    function _planPublish(EHashOpening memory h, uint256 callerSeed, uint256 valueSeed)
        internal
        view
        returns (PublishPlan memory p)
    {
        p.data = GlauxEncoder.opPublish(h);
        p.caller = _publisher(callerSeed);
        p.value = _callValue(valueSeed);
        p.key = _publishKey(expectedState, h.pqEpoch);
        bytes32[4] memory padded;
        for (uint256 j = 0; j < h.n; j++) {
            padded[j] = h.slotHashes[j];
        }
        p.logData = abi.encode(h.n, padded, h.pqEpoch, h.keyIds, h.salt);
        bool commitment =
            CurveRef.commitmentHolds(expectedState, GlauxRef.hashOpeningC(h), glauxAccount, CurveRef.initHash(IMPL));
        bool opens = commitment && GlauxRef.pqRoot(h.pqEpoch, h.keyIds) == expectedPqRoot;
        if (!opens) p.err = errBadConfig();
        else if (pairPublished[p.key]) p.err = errDuplicate();
        else p.ok = true;
    }

    /// @dev Caller of a publication: the handler, the account itself, or a fresh address derived from the seed.
    function _publisher(uint256 callerSeed) internal view returns (address) {
        uint256 kind = callerSeed % PUBLISHERS;
        if (kind == PUBLISHER_HANDLER) return address(this);
        if (kind == PUBLISHER_ACCOUNT) return glauxAccount;
        return address(uint160(uint256(keccak256(abi.encode(PUBLISHER_SEED, callerSeed / PUBLISHERS)))));
    }

    /// @dev Sends the publication and checks it (spec §7.9, §5.5): on success empty returndata, exactly one surviving
    /// storage write (PUBLISHED_SLOT of the account, from its old word to the key) and exactly one account log,
    /// Configured with the opening; on a rejection the exact revert data, no write attempted at any address (reverted
    /// ones included) and no log. On both, PUBLISHED_SLOT is read exactly when step 4 is reached. Then
    /// STATE_SLOT, PQ_ROOT_SLOT, MODULE_SLOT and MODULE_HASH_SLOT unchanged byte for byte, PUBLISHED_SLOT, the balances
    /// and the external state (C.4); finally the ghost set (I-11).
    function _runPublish(PublishPlan memory p) internal {
        uint256 published = _published();
        assertEq(published, expectedPublished, "I-11: PUBLISHED_SLOT out of step before publishConfig");
        assertEq(pairPublished[p.key], published == p.key, "I-11: the published set and PUBLISHED_SLOT disagree");
        bytes32[4] memory slots = _fourSlots();
        assertEq(uint256(slots[0]), expectedState, "model: state word out of step before the action");
        ExternalState memory ext = _external();
        uint256 callerBalance = _fundPublisher(p);
        Vm.AccountAccess[] memory diff = _sendPublish(p);
        _checkPublishWrites(diff, p, published);
        if (p.ok) {
            _checkPublishLog(p);
        } else {
            assertEq(vm.getRecordedLogs().length, 0, "publishConfig: a rejected call emitted a log");
        }
        uint256 credited = _checkPublishEffects(p, slots, published, callerBalance);
        Expected memory e;
        e.ok = p.ok;
        _checkExternal(ext, e);
        _commitPublish(p, credited);
    }

    /// @dev A fresh address gets exactly the value it sends; the handler and the account pay from their balance.
    function _fundPublisher(PublishPlan memory p) internal returns (uint256) {
        if (p.caller != address(this) && p.caller != glauxAccount) vm.deal(p.caller, p.value);
        return p.caller.balance;
    }

    function _sendPublish(PublishPlan memory p) internal returns (Vm.AccountAccess[] memory diff) {
        _recordLogs();
        vm.startStateDiffRecording();
        if (p.caller != address(this)) vm.prank(p.caller);
        (bool ok, bytes memory ret) = glauxAccount.call{value: p.value}(p.data);
        diff = _stopAndNoteLogFrames();
        if (p.ok) {
            if (!ok) emit log_named_bytes("unexpected revert data", ret);
            assertTrue(ok, "publishConfig: the account rejected a publication the model accepts");
            assertEq(ret.length, 0, "publishConfig: returndata is not empty");
        } else {
            assertFalse(ok, "publishConfig: the account accepted a publication the model rejects");
            assertEq(ret, p.err, "publishConfig: revert data differs from the spec");
        }
    }

    /// @dev I-07 for publishConfig: an applied publication keeps exactly one write, PUBLISHED_SLOT of the account from
    /// `old` to the key (writes inside reverted frames are not counted); a rejected one attempts no write at any
    /// address, not even inside a reverted frame. PUBLISHED_SLOT of the account is read if and only if the call reaches
    /// step 4 (an applied publication or Duplicate).
    function _checkPublishWrites(Vm.AccountAccess[] memory diff, PublishPlan memory p, uint256 old) internal view {
        bool reachesStep4 = p.ok || keccak256(p.err) == keccak256(errDuplicate());
        bool readPublished;
        uint256 kept;
        for (uint256 i = 0; i < diff.length; i++) {
            Vm.StorageAccess[] memory sa = diff[i].storageAccesses;
            for (uint256 k = 0; k < sa.length; k++) {
                if (!sa[k].isWrite) {
                    if (sa[k].account == glauxAccount && sa[k].slot == bytes32(PUBLISHED_SLOT)) {
                        readPublished = true;
                    }
                    continue;
                }
                assertTrue(p.ok, "I-07: a rejected publishConfig attempted a storage write");
                if (sa[k].reverted) continue;
                assertEq(sa[k].account, glauxAccount, "I-07: publishConfig wrote the storage of another address");
                assertEq(
                    sa[k].slot, bytes32(PUBLISHED_SLOT), "I-07: publishConfig wrote a slot other than PUBLISHED_SLOT"
                );
                assertEq(uint256(sa[k].previousValue), old, "I-11: PUBLISHED_SLOT written from another word");
                assertEq(uint256(sa[k].newValue), p.key, "I-11: PUBLISHED_SLOT written with another word than the key");
                kept++;
            }
        }
        assertEq(kept, p.ok ? 1 : 0, "I-07: publishConfig keeps one write when it applies, none otherwise");
        assertEq(readPublished, reachesStep4, "spec 7.9: PUBLISHED_SLOT read outside step 4 or missing at step 4");
    }

    /// @dev The account logs of an applied publication: exactly one, Configured with the data of the opening. Every
    /// Configured seen is counted for the pair of the publication (I-11: at most one per pair).
    function _checkPublishLog(PublishPlan memory p) internal {
        Vm.Log[] memory logs = _accountLogs(glauxAccount);
        _noteDiscovers(logs);
        uint256 configured;
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].topics.length != 0 && logs[i].topics[0] == CONFIGURED_TOPIC) configured++;
        }
        configuredPerKey[p.key] += configured;
        assertEq(logs.length, 1, "publishConfig: account log count");
        assertEq(logs[0].topics.length, 1, "Configured: topic count");
        assertEq(logs[0].topics[0], CONFIGURED_TOPIC, "Configured: event signature");
        assertEq(logs[0].data, p.logData, "Configured: data differs from the opening");
    }

    /// @dev The four other slots unchanged byte for byte, PUBLISHED_SLOT the key after an applied publication and
    /// unchanged otherwise, the value credited only to an applied publication from another address. Returns the
    /// credited value.
    function _checkPublishEffects(
        PublishPlan memory p,
        bytes32[4] memory slots,
        uint256 published,
        uint256 callerBalance
    ) internal view returns (uint256 credited) {
        bytes32[4] memory current = _fourSlots();
        assertEq(current[0], slots[0], "I-07: publishConfig changed STATE_SLOT");
        assertEq(current[1], slots[1], "I-07: publishConfig changed PQ_ROOT_SLOT");
        assertEq(current[2], slots[2], "I-07: publishConfig changed MODULE_SLOT");
        assertEq(current[3], slots[3], "I-07: publishConfig changed MODULE_HASH_SLOT");
        assertEq(_published(), p.ok ? p.key : published, "I-11: PUBLISHED_SLOT after publishConfig");
        bool self = p.caller == glauxAccount;
        credited = p.ok && !self ? p.value : 0;
        assertEq(glauxAccount.balance, expectedBalance + credited, "publishConfig: account balance");
        if (!self) assertEq(p.caller.balance, callerBalance - credited, "publishConfig: caller balance");
    }

    function _commitPublish(PublishPlan memory p, uint256 credited) internal {
        expectedBalance += credited;
        lastRevert = p.ok ? bytes("") : p.err;
        if (!p.ok) {
            if (keccak256(p.err) == keccak256(errDuplicate())) publishesDuplicate++;
            else publishesBadConfig++;
            return;
        }
        expectedPublished = p.key;
        pairPublished[p.key] = true;
        publishedKeys.push(p.key);
        publishesApplied++;
        if (p.caller == glauxAccount) publishesByAccount++;
        if (p.value > 0) publishesWithValue++;
    }

    /// @notice Number of applied publications, one key each, in publication order.
    function publishedKeyCount() external view returns (uint256) {
        return publishedKeys.length;
    }

    /// @notice Key of applied publication `i` (0 = the first).
    function publishedKeyAt(uint256 i) external view returns (uint256) {
        return publishedKeys[i];
    }

    /// @notice Number of slot hashes installed by applied REPLACE and ADD blocks (§11.3 Discover parity).
    function expectedDiscoverCount() external view returns (uint256) {
        return expectedDiscoverTopics.length;
    }

    /// @notice Slot hash installed by applied REPLACE or ADD block `i` (0 = the first).
    function expectedDiscoverTopicAt(uint256 i) external view returns (bytes32) {
        return expectedDiscoverTopics[i];
    }

    /// @notice Number of Discover logs that the account emitted in surviving actions.
    function recordedDiscoverCount() external view returns (uint256) {
        return recordedDiscoverTopics.length;
    }

    /// @notice Topic 1 of surviving Discover log `i` of the account (0 = the first).
    function recordedDiscoverTopicAt(uint256 i) external view returns (bytes32) {
        return recordedDiscoverTopics[i];
    }

    /// @dev §11.3 ghost: topic 1 of every Discover among the account logs of a surviving action, in log order. A
    /// Discover without topic 1 is recorded as zero, which no installed slot hash equals.
    function _noteDiscovers(Vm.Log[] memory logs) internal {
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].topics.length == 0 || logs[i].topics[0] != DISCOVER_LOG_TOPIC) continue;
            recordedDiscoverTopics.push(logs[i].topics.length > 1 ? logs[i].topics[1] : bytes32(0));
        }
    }

    /// @dev §11.3 ghost: an applied REPLACE or ADD block installed `slotHash`.
    function _expectDiscover(bytes32 slotHash) internal {
        survivingReplaceAndAdd++;
        expectedDiscoverTopics.push(slotHash);
    }

    /// @dev publishKey of spec §5.4: (1 << 48) | (updateNonce(st) << 32) | pqEpoch.
    function _publishKey(uint256 st, uint32 epoch) internal pure returns (uint256) {
        return PUBLISH_KEY_BIT | (uint256(CurveRef.updateNonceOf(st)) << PUBLISH_NONCE_SHIFT) | uint256(epoch);
    }

    function _published() internal view returns (uint256) {
        return uint256(vm.load(glauxAccount, bytes32(PUBLISHED_SLOT)));
    }

    /// @dev STATE_SLOT, PQ_ROOT_SLOT, MODULE_SLOT and MODULE_HASH_SLOT of the account, read with vm.load.
    function _fourSlots() internal view returns (bytes32[4] memory s) {
        s[0] = vm.load(glauxAccount, bytes32(STATE_SLOT));
        s[1] = vm.load(glauxAccount, bytes32(PQ_ROOT_SLOT));
        s[2] = vm.load(glauxAccount, bytes32(MODULE_SLOT));
        s[3] = vm.load(glauxAccount, bytes32(MODULE_HASH_SLOT));
    }

    /// @dev I-11 for every action other than publishConfig: PUBLISHED_SLOT read after the action equals the word read
    /// before it, and the model.
    function _checkPublishedKept(uint256 before) internal view {
        uint256 word = _published();
        assertEq(word, before, "I-11: an action other than publishConfig changed PUBLISHED_SLOT");
        assertEq(word, expectedPublished, "I-11: PUBLISHED_SLOT differs from the model");
    }

    // ============================================================================================ spend paths

    /// @dev `shapeSeed` is the call shape of a valid spend (SHAPE_NONE for the faulty ones): it says whether the probe
    /// observes the state word and which token effects an applied spend has.
    function _runSpend(SpendOp memory op, bytes memory data, uint256 value, Fault memory f, uint256 shapeSeed)
        internal
    {
        uint256 st = expectedState;
        bool observed = _observes(shapeSeed);
        bool tokens = shapeSeed % CALL_SHAPES == SHAPE_TOKEN;
        // Step 7 (nonce at its maximum) and step 8 (equal revealed keys) apply to every spend of the model.
        if (CurveRef.nonceOf(st) == NONCE_MAX) _raise(f, RANK_SPEND_OVERFLOW, errOverflow());
        if (keccak256(op.opening.key0) == keccak256(op.opening.key1)) _raise(f, RANK_SPEND_SAME_KEY, errBadAuth());
        Expected memory e = _rejection(PATH_SPEND, f);
        if (f.rank == NO_FAULT) {
            e.ok = true;
            e.state = CurveRef.stateAfterSpend(st);
            e.balance = expectedBalance + value - _outflow(op.calls);
            e.hasLog = true;
            e.topic0 = op.digest;
            if (tokens) {
                e.tokenOut = _tokenAmount(shapeSeed);
                e.approves = true;
                e.approved = _tokenAllowance(shapeSeed);
            }
        }
        uint256 seen = probe.observations();
        _execute(data, value, e);
        if (!e.ok) {
            spendsRejected++;
            return;
        }
        spendsApplied++;
        if (tokens) tokenSpendsApplied++;
        if (observed) {
            assertGt(probe.observations(), seen, "SPEND step 10: the signed calls did not run");
            assertEq(
                probe.lastObserved(),
                CurveRef.stateAfterSpend(st) | LOCK,
                "SPEND step 10: the state word during the calls is not (st + 1) | LOCK"
            );
        }
    }

    /// @dev Applies spend fault `fault` to the valid `op` and returns the calldata; records the expected error in `f`.
    /// Each fault changes one field and re-signs when the field is signed, so that it reaches exactly its step.
    function _applySpendFault(Acct memory a, SpendOp memory op, uint256 fault, uint256 seed, Fault memory f)
        internal
        returns (bytes memory)
    {
        if (fault == SPEND_FAULT_EXPIRED_ZERO || fault == SPEND_FAULT_EXPIRED_PAST) {
            // Step 3: validUntil = 0, or one second before block.timestamp; steps 1-2 pass on the injected state.
            op.validUntil = fault == SPEND_FAULT_EXPIRED_ZERO ? 0 : uint40(block.timestamp - 1);
            CurveOps.signSpend(a, op);
            _raise(f, RANK_SPEND_EXPIRY, errExpired());
        } else if (fault == SPEND_FAULT_COMMITMENT) {
            // Step 4: one byte of X differs, so the opening is well formed but its commitment is not the account's.
            _raise(f, RANK_SPEND_OPENING, errBadConfig());
            uint256 at = CurveOps.spendLayout(op).opening.xAt + seed % X_LEN;
            return CurveOps.xorByte(CurveOps.encodeSpend(op), at, _mask(seed));
        } else if (fault == SPEND_FAULT_TRAILING) {
            // Step 6: one byte after the Calls; steps 3-5 pass on the unchanged prefix.
            _raise(f, RANK_SPEND_TRAILING, errBadEncoding());
            return CurveOps.appendByte(CurveOps.encodeSpend(op), uint8(seed));
        } else if (fault == SPEND_FAULT_STALE_NONCE) {
            // Step 9: signed for the next nonce (V-04, another nonce).
            op.nonce = op.nonce + 1;
            CurveOps.signSpend(a, op);
            _raise(f, RANK_SPEND_SIGNATURE, errBadAuth());
        } else if (fault == SPEND_FAULT_OTHER_CHAIN) {
            // Step 9: signed for another chainId (V-04, another network).
            op.chainId = block.chainid + 1;
            CurveOps.signSpend(a, op);
            _raise(f, RANK_SPEND_SIGNATURE, errBadAuth());
        } else if (fault == SPEND_FAULT_SWAPPED_SIGNATURES && op.opening.kind0 == op.opening.kind1) {
            // Step 9: sig0 and sig1 exchanged (V-02); same kinds, so the grammar of step 5 still holds.
            ESig memory s0 = op.sig0;
            op.sig0 = op.sig1;
            op.sig1 = s0;
            _raise(f, RANK_SPEND_SIGNATURE, errBadAuth());
        } else if (fault == SPEND_FAULT_FOREIGN_SIGNER || fault == SPEND_FAULT_SWAPPED_SIGNATURES) {
            // Step 9: sig1 by a key that is in no slot (V-01); also the swap fault when the two kinds differ.
            op.sig1 = CurveSigner.signOpeningVote(_freshSecret(), a.addr, CurveOps.spendVote(a.addr, op), op.opening, 1);
            _raise(f, RANK_SPEND_SIGNATURE, errBadAuth());
        } else {
            _applySpendCallFault(a, op, fault, seed, f);
        }
        return CurveOps.encodeSpend(op);
    }

    /// @dev Step 10 faults: the signed call batch reverts, and the account propagates the reason unchanged.
    function _applySpendCallFault(Acct memory a, SpendOp memory op, uint256 fault, uint256 seed, Fault memory f)
        internal
    {
        if (fault == SPEND_FAULT_CALL_REVERTS) {
            bytes memory reason = abi.encodeWithSelector(ProbeFailure.selector, seed);
            op.calls = CurveOps.oneCall(address(probe), 0, abi.encodeCall(ConfigInvariantProbe.fail, (reason)));
            _raise(f, RANK_SPEND_CALLS, reason);
        } else if (fault == SPEND_FAULT_REENTER_SPEND) {
            // A spend re-entering SEL_SPEND finds LOCK on: BadState before any field is read (S-12).
            op.calls = CurveOps.oneCall(a.addr, 0, _reentrantSpend(a, op));
            _raise(f, RANK_SPEND_CALLS, errBadState());
        } else {
            // A spend re-entering SEL_CONFIG finds LOCK on: BadState at CONFIG step 1 (S-12).
            op.calls = CurveOps.oneCall(a.addr, 0, _reentrantConfig(a, op));
            _raise(f, RANK_SPEND_CALLS, errBadState());
        }
        CurveOps.signSpend(a, op);
    }

    /// @dev A valid spend by the same pair for the next nonce.
    function _reentrantSpend(Acct memory a, SpendOp memory op) internal view returns (bytes memory) {
        SpendOp memory again = CurveOps.spend(
            a, op.opening.i0, op.opening.i1, DEFAULT_VALID_UNTIL, CurveOps.noCalls(), op.nonce + 1, block.chainid
        );
        return CurveOps.encodeSpend(again);
    }

    /// @dev A valid REPLACE of slot i0 by a fresh key, signed by the same pair.
    function _reentrantConfig(Acct memory a, SpendOp memory op) internal returns (bytes memory) {
        ChangeRequest memory q = CurveOps.request(GlauxEncoder.REPLACE, op.opening.i0, op.opening.i1, op.opening.i0);
        q.newKind = op.opening.kind0;
        q.newSk = _freshSecret();
        q.newSalt = _freshSalt();
        q.currentUpdateNonce = CurveRef.updateNonceOf(expectedState);
        return CurveOps.encodeConfig(CurveOps.change(a, q));
    }

    // =========================================================================================== config paths

    function _runConfig(Acct memory a, ConfigOp memory op, bytes memory data, uint256 value, Fault memory f) internal {
        _configNatural(a, op.u, f);
        Expected memory e = _rejection(PATH_CONFIG, f);
        if (f.rank == NO_FAULT) {
            assertGt(op.next.n, 0, "model: an applied change has no next configuration");
            e.ok = true;
            e.state = CurveRef.stateAfterConfig(expectedState, op.next.c);
            e.balance = expectedBalance + value;
            e.hasLog = true;
            e.topic0 = KeyChanged.selector;
            e.logData = abi.encode(op.updateNonce, op.u.op, op.u.index, op.subject, op.u.newSalt);
            e.emitsDiscover = op.u.op == GlauxEncoder.REPLACE || op.u.op == GlauxEncoder.ADD;
            e.discoverSlotHash = op.subject;
        }
        _execute(data, value, e);
        if (!e.ok) {
            changesRejected++;
            return;
        }
        if (e.emitsDiscover) _expectDiscover(GlauxRef.slotHash(op.u.newKind, op.u.newKey));
        _commit(op.next);
        changesApplied++;
    }

    /// @dev Faults that every block of the model carries, whatever field a test mutates: the index rule (step 7), a
    /// duplicate key material (step 9), the updateNonce at its maximum (step 10) and equal revealed keys (step 11).
    function _configNatural(Acct memory a, EUpdate memory u, Fault memory f) internal view {
        if (!_indexFits(a.n, u.op, u.index)) _raise(f, RANK_CONFIG_INDEX, errBadEncoding());
        if (u.op != GlauxEncoder.REMOVE && _duplicates(a, u)) _raise(f, RANK_CONFIG_DUPLICATE, errDuplicate());
        if (CurveRef.updateNonceOf(expectedState) == UPDATE_NONCE_MAX) {
            _raise(f, RANK_CONFIG_OVERFLOW, errOverflow());
        }
        if (keccak256(u.opening.key0) == keccak256(u.opening.key1)) _raise(f, RANK_CONFIG_SAME_KEY, errBadAuth());
    }

    /// @dev Builds the block of `q` with config fault `fault` applied to its fields; records the expected error.
    function _configFaultOp(Acct memory a, ChangeRequest memory q, uint256 fault, uint256 seed, Fault memory f)
        internal
        returns (ConfigOp memory op)
    {
        if (fault == CONFIG_FAULT_INDEX) {
            // Step 7: REPLACE with index >= n, ADD or REMOVE with index != 3; X and root (steps 5-6) still match.
            q.index = _badIndex(a.n, q.op, seed);
            _raise(f, RANK_CONFIG_INDEX, errBadEncoding());
        } else if (fault == CONFIG_FAULT_DUPLICATE) {
            // Step 9: the new key equals the key of another slot (kind and key, so the slot hash coincides).
            uint8 k = _otherSlot(a, q, seed);
            q.newKind = a.kinds[k];
            q.newSk = a.sks[k];
            _raise(f, RANK_CONFIG_DUPLICATE, errDuplicate());
        }
        op = CurveOps.change(a, q);
        EUpdate memory u = op.u;
        if (fault == CONFIG_FAULT_OLD_SALT) {
            // Step 5: oldSalt is not signed; keccak256(0x11 || pqRoot || oldSalt) no longer equals X.
            u.oldSalt = u.oldSalt ^ bytes32(uint256(1));
            _raise(f, RANK_CONFIG_OLD_SALT, errBadConfig());
        } else if (fault == CONFIG_FAULT_ZERO_KEY) {
            // Step 9: a secp256k1 candidate with the null address, re-signed so that only the key is wrong.
            u.newKind = uint8(CurveSigner.KIND_SECP256K1_RAW + seed % 2);
            u.newKey = new bytes(SECP_KEY_LEN);
            CurveOps.signConfig(a, op);
            _raise(f, RANK_CONFIG_ZERO_KEY, errBadConfig());
        } else if (fault == CONFIG_FAULT_FOREIGN_SIGNER) {
            // Step 11: sig1 by a key that is in no slot.
            u.sig1 = CurveSigner.signOpeningVote(_freshSecret(), a.addr, CurveOps.configVote(a.addr, op), u.opening, 1);
            _raise(f, RANK_CONFIG_SIGNATURE, errBadAuth());
        } else if (fault == CONFIG_FAULT_STALE_UPDATE_NONCE) {
            // Step 11: signed for the current updateNonce (replay, S-01) or for current + 2 (skip, S-02).
            unchecked {
                op.updateNonce = seed % 2 == 0 ? q.currentUpdateNonce : q.currentUpdateNonce + 2;
            }
            CurveOps.signConfig(a, op);
            _raise(f, RANK_CONFIG_SIGNATURE, errBadAuth());
        } else if (fault == CONFIG_FAULT_OTHER_ACCOUNT) {
            // Step 11: every signature over the digest of another account (V-04, another account).
            Acct memory other = CurveModel.copy(a);
            other.addr = address(uint160(a.addr) ^ 1);
            CurveOps.signConfig(other, op);
            _raise(f, RANK_CONFIG_SIGNATURE, errBadAuth());
        } else if (fault == CONFIG_FAULT_FOREIGN_POSSESSION) {
            // Step 12: the possession signature is by another key of the same kind (V-15).
            u.newSig = CurveOps.signCandidate(a.addr, op, u.newKind, _freshSecret());
            _raise(f, RANK_CONFIG_POSSESSION, errBadAuth());
        }
    }

    /// @dev Calldata of `op` with the byte-level config faults applied; records the expected error.
    function _configFaultData(ConfigOp memory op, uint256 fault, uint256 seed, Fault memory f)
        internal
        pure
        returns (bytes memory data)
    {
        data = CurveOps.encodeConfig(op);
        if (fault == CONFIG_FAULT_COMMITMENT) {
            // Step 3: one byte of X differs; the opening parses but checkCommitment fails.
            _raise(f, RANK_CONFIG_COMMITMENT, errBadConfig());
            data = CurveOps.xorByte(data, CurveOps.configLayout(op.u).opening.xAt + seed % X_LEN, _mask(seed));
        } else if (fault == CONFIG_FAULT_OP) {
            // Step 4: op 0 or 5-255, read before X and root are checked.
            _raise(f, RANK_CONFIG_OP, errBadEncoding());
            data = GlauxEncoder.withByte(data, CurveOps.configLayout(op.u).opAt, _outOfDomain(seed));
        } else if (fault == CONFIG_FAULT_NEW_KIND) {
            // Step 9: newKind 0 or 5-255, checked before the key and the possession signature are read.
            _raise(f, RANK_CONFIG_NEW_KIND, errBadEncoding());
            data = GlauxEncoder.withByte(data, CurveOps.configLayout(op.u).newKindAt, _outOfDomain(seed));
        } else if (fault == CONFIG_FAULT_TRAILING) {
            // Step 13: one byte after a block with valid signatures.
            _raise(f, RANK_CONFIG_TRAILING, errBadEncoding());
            data = CurveOps.appendByte(data, uint8(seed));
        }
    }

    // ========================================================================================== reserve paths

    /// @dev The valid op 4 block of the model: W = V plus a fresh SLH key id at each free position of
    /// `maskSeed` (the lowest free position when the pick is empty; none when V is full).
    function _validReserve(Acct memory a, uint256 pairSeed, uint256 maskSeed) internal returns (ReserveOp memory) {
        return _chainedReserve(a, pairSeed, maskSeed, CurveRef.updateNonceOf(expectedState));
    }

    /// @dev `_validReserve` on model `a` with current updateNonce `un` (a block of a SEL_UPDATE_SPEND bundle).
    function _chainedReserve(Acct memory a, uint256 pairSeed, uint256 maskSeed, uint16 un)
        internal
        returns (ReserveOp memory)
    {
        ReserveRequest memory q;
        (q.i0, q.i1) = _pair(a.n, pairSeed);
        uint8 free;
        for (uint8 i = 0; i < 4; i++) {
            if (a.keyIds[i] == 0) free |= uint8(1 << i);
        }
        uint8 mask = uint8(1 + maskSeed % ALL_MASKS) & free;
        if (mask == 0 && free != 0) mask = free & (~free + 1);
        for (uint8 i = 0; i < 4; i++) {
            q.newKeyIds[i] = a.keyIds[i];
            if (mask & (1 << i) == 0) continue;
            q.pks[i] = _freshPk(i);
            q.newKeyIds[i] = ReserveRef.keyIdOf(q.pks[i]);
        }
        q.newSalt = _freshSalt();
        q.currentUpdateNonce = un;
        return ReserveOps.build(a, q);
    }

    function _runReserve(ReserveOp memory op, bytes memory data, uint256 value, Fault memory f) internal {
        _reserveNatural(op, f);
        Expected memory e = _rejection(PATH_CONFIG, f);
        if (f.rank == NO_FAULT) {
            e.ok = true;
            e.state = CurveRef.stateAfterConfig(expectedState, op.next.c);
            e.balance = expectedBalance + value;
            e.hasLog = true;
            e.reserve = true;
            e.root = op.newRoot;
            e.pqChangedData = abi.encode(op.newEpoch, op.newKeyIds);
            e.topic0 = KeyChanged.selector;
            e.logData = abi.encode(op.updateNonce, INIT_RESERVE, uint8(0), op.newRoot, op.u.newSalt);
        }
        _execute(data, value, e);
        if (!e.ok) {
            changesRejected++;
            reservesRejected++;
            return;
        }
        _assertAddOnly(op);
        _commit(op.next);
        pqEpoch = op.newEpoch;
        for (uint256 i = 0; i < 4; i++) {
            keyIds[i] = op.newKeyIds[i];
        }
        changesApplied++;
        reservesApplied++;
    }

    /// @dev Faults that every op 4 block of the model carries: the add-only verdict on (V, W) as sent (steps 8d, 8e,
    /// 8f, all BadConfig), the updateNonce at its maximum (step 10) and equal revealed keys (step 11).
    function _reserveNatural(ReserveOp memory op, Fault memory f) internal view {
        ReserveVerdict v = ReserveRef.addOnlyVerdict(op.oldKeyIds, op.newKeyIds);
        if (v == ReserveVerdict.Step8d) _raise(f, RANK_RESERVE_TWO_FINGERPRINTS, errBadConfig());
        else if (v == ReserveVerdict.Step8e) _raise(f, RANK_RESERVE_PRESERVE, errBadConfig());
        else if (v == ReserveVerdict.Step8f) _raise(f, RANK_RESERVE_GROWTH, errBadConfig());
        if (CurveRef.updateNonceOf(expectedState) == UPDATE_NONCE_MAX) {
            _raise(f, RANK_CONFIG_OVERFLOW, errOverflow());
        }
        if (keccak256(op.u.opening.key0) == keccak256(op.u.opening.key1)) {
            _raise(f, RANK_CONFIG_SAME_KEY, errBadAuth());
        }
    }

    /// @dev I-04 (add-only) on an applied block: every non-zero position of V is kept, at least one is added, the
    /// epoch grows by one, and the new root is root(newEpoch, W).
    function _assertAddOnly(ReserveOp memory op) internal pure {
        for (uint256 i = 0; i < 4; i++) {
            if (op.oldKeyIds[i] != 0) assertEq(op.newKeyIds[i], op.oldKeyIds[i], "I-04: a reserve position changed");
        }
        assertGt(ReserveRef.nonzeroCount(op.newKeyIds), ReserveRef.nonzeroCount(op.oldKeyIds), "I-04: no addition");
        assertEq(uint256(op.newEpoch), uint256(op.oldEpoch) + 1, "I-04: epoch is not + 1");
        assertEq(op.newRoot, ReserveRef.root(op.newEpoch, op.newKeyIds), "I-04: root of the new vector");
    }

    /// @dev Applies reserve fault `fault` to the valid `op` and returns the calldata; records the expected error in
    /// `f`. A fault on a signed field re-signs (curve signatures and proofs), so that only its own check fails.
    function _applyReserveFault(Acct memory a, ReserveOp memory op, uint256 fault, uint256 seed, Fault memory f)
        internal
        returns (bytes memory)
    {
        if (fault == RESERVE_FAULT_OPENING) {
            if (ReserveRef.nonzeroCount(op.oldKeyIds) == 0) {
                // Step 8a: a zero vector with epoch 1 breaks the epoch rule of PqOpening.
                op.oldEpoch = 1;
                _raise(f, RANK_RESERVE_OPENING_FORM, errBadEncoding());
            } else {
                // Step 8c: epoch + 1 keeps the epoch rule; root(PqOpeningOld) is no longer the block's pqRoot.
                op.oldEpoch = op.oldEpoch + 1;
                _raise(f, RANK_RESERVE_OPENING_ROOT, errBadConfig());
            }
        } else if (fault == RESERVE_FAULT_CHANGED_POSITION || fault == RESERVE_FAULT_NO_ADDITION) {
            _reserveVectorFault(a, op, fault == RESERVE_FAULT_CHANGED_POSITION);
        } else if (fault == RESERVE_FAULT_DUPLICATE_ADDITION) {
            _reserveDuplicateFault(a, op);
        } else if (fault == RESERVE_FAULT_FOREIGN_SIGNER) {
            // Step 11: sig1 by a key that is in no slot.
            op.u.sig1 = CurveSigner.signOpeningVote(_freshSecret(), a.addr, _reserveVote(a.addr, op), op.u.opening, 1);
            _raise(f, RANK_CONFIG_SIGNATURE, errBadAuth());
        } else if (fault == RESERVE_FAULT_OTHER_ACCOUNT) {
            // Step 11: signatures and proofs over the digests of another account (V-04, another account).
            Acct memory other = CurveModel.copy(a);
            other.addr = address(uint160(a.addr) ^ 1);
            ReserveOps.sign(other, op);
            _raise(f, RANK_CONFIG_SIGNATURE, errBadAuth());
        } else if (op.proofs.length == 0 || fault == RESERVE_FAULT_TRAILING) {
            // Step 13: one byte after the block (also the proof faults when no position is added).
            _raise(f, RANK_CONFIG_TRAILING, errBadEncoding());
            return CurveOps.appendByte(ReserveOps.encode(op), uint8(seed));
        } else {
            return _reserveProofFault(op, fault, seed, f);
        }
        return ReserveOps.encode(op);
    }

    /// @dev The INIT_RESERVE vote that `ReserveOps.sign` signs for `op` on `account`: the CONFIG digest with subject
    /// newRoot for kinds 1-3, and the readable reserve body (old root, new epoch, W, newSalt) for kind 4.
    function _reserveVote(address account, ReserveOp memory op) internal pure returns (VoteOp memory) {
        return reserveVoteOp(
            account, op.updateNonce, op.u.index, op.newRoot, op.u.newSalt, op.oldRoot, op.newEpoch, op.newKeyIds
        );
    }

    /// @dev Step 8e (`changed`): W replaces the first non-zero position of V with a fresh key id. For a zero V, and
    /// for the no-addition fault, W = V (step 8f: nothing added). The verdict comes from `_reserveNatural`.
    function _reserveVectorFault(Acct memory a, ReserveOp memory op, bool changed) internal {
        if (changed) {
            for (uint8 i = 0; i < 4; i++) {
                if (op.oldKeyIds[i] == 0) continue;
                op.newKeyIds[i] = ReserveRef.keyIdOf(_freshPk(i));
                ReserveOps.sign(a, op);
                return;
            }
        }
        for (uint256 i = 0; i < 4; i++) {
            op.newKeyIds[i] = op.oldKeyIds[i];
        }
        ReserveOps.sign(a, op);
    }

    /// @dev Step 8f: the lowest added position repeats a fingerprint of V, or (for a zero V) the next position repeats
    /// the lowest added key id. With nothing added (V full) the vector is left as built.
    function _reserveDuplicateFault(Acct memory a, ReserveOp memory op) internal pure {
        uint8 mask = ReserveRef.reserveMask(op.oldKeyIds, op.newKeyIds);
        if (mask == 0) return;
        uint8 low;
        while (mask & (1 << low) == 0) low++;
        for (uint8 k = 0; k < 4; k++) {
            if (op.oldKeyIds[k] == 0) continue;
            op.newKeyIds[low] = op.oldKeyIds[k];
            ReserveOps.sign(a, op);
            return;
        }
        op.newKeyIds[(low + 1) % 4] = op.newKeyIds[low];
        ReserveOps.sign(a, op);
    }

    /// @dev Steps 10b and 12b on the first proof: cut off (missing, BadEncoding), another key (keccak256(pk) != W[i],
    /// BadAuth) or one byte of its signature flipped (BadAuth).
    function _reserveProofFault(ReserveOp memory op, uint256 fault, uint256 seed, Fault memory f)
        internal
        returns (bytes memory data)
    {
        if (fault == RESERVE_FAULT_PROOF_KEY) {
            EPqSig memory p0 = op.proofs[0];
            bytes32 otherPk = _freshPk(p0.index);
            op.proofs[0] = ReserveOps.proof(
                glauxAccount, op.digest, op.u.pqRoot, op.newRoot, p0.index, op.newKeyIds[p0.index], otherPk
            );
            _raise(f, RANK_RESERVE_PROOFS, errBadAuth());
            return ReserveOps.encode(op);
        }
        data = ReserveOps.encode(op);
        ReserveLayout memory l = ReserveOps.layout(op);
        if (fault == RESERVE_FAULT_PROOF_MISSING) {
            // Step 10b: the calldata ends where the last proof starts; a position of A has no proof.
            _raise(f, RANK_RESERVE_PROOFS_FORM, errBadEncoding());
            return ReserveOps.cut(data, l.proofAt[l.proofAt.length - 1]);
        }
        // Step 12b: the first proof is well formed, by the right key, over the right digest, with a wrong signature.
        _raise(f, RANK_RESERVE_PROOFS, errBadAuth());
        return CurveOps.xorByte(data, l.proofAt[0] + PROOF_HEAD_LEN + seed % SLH_SIG_LEN, _mask(seed));
    }

    // ===================================================================================== update-and-spend paths

    function _planUpdateSpend(uint256 k, uint256 blockSeed, uint256 pairSeed, uint256 shapeSeed)
        internal
        returns (UpdatePlan memory p)
    {
        p.end = _model();
        p.st = expectedState;
        p.ok = true;
        p.blocks = k;
        p.shape = shapeSeed;
        bytes[] memory parts = new bytes[](k + 2);
        parts[0] = abi.encodePacked(GlauxEncoder.UPDATE_SPEND, uint8(k));
        for (uint256 b = 0; b < k; b++) {
            uint256 r = b == 0 ? blockSeed : uint256(keccak256(abi.encode(blockSeed, b)));
            parts[b + 1] = _planBlock(p, r, pairSeed % 6 + b);
        }
        (uint8 i0, uint8 i1) = _pair(p.end.n, pairSeed >> 8);
        uint64 nonce = CurveRef.nonceOf(p.st);
        p.sp = CurveOps.spend(p.end, i0, i1, DEFAULT_VALID_UNTIL, _calls(shapeSeed), nonce, block.chainid);
        if (p.ok) {
            if (nonce == NONCE_MAX) _planFail(p, errOverflow());
            else if (keccak256(p.sp.opening.key0) == keccak256(p.sp.opening.key1)) _planFail(p, errBadAuth());
        }
        parts[k + 1] = GlauxEncoder.spendBody(p.sp.validUntil, p.sp.opening, p.sp.sig0, p.sp.sig1, p.sp.calls);
        p.data = GlauxEncoder.concatAll(parts);
        _planLog(p, p.sp.digest, "");
    }

    /// @dev One block on `p.end` for the updateNonce of `p.st`; advances `p.end` and `p.st` as if it applied and
    /// records its logs and its predicted fault.
    function _planBlock(UpdatePlan memory p, uint256 r, uint256 pairSeed) internal returns (bytes memory enc) {
        Acct memory a = p.end;
        uint16 un = CurveRef.updateNonceOf(p.st);
        if (ReserveRef.nonzeroCount(a.keyIds) < 2 && r % 3 == 0) {
            ReserveOp memory op = _chainedReserve(a, pairSeed, r >> 8, un);
            if (p.ok) {
                if (ReserveRef.addOnlyVerdict(op.oldKeyIds, op.newKeyIds) != ReserveVerdict.Accepted) {
                    _planFail(p, errBadConfig());
                } else if (un == UPDATE_NONCE_MAX) {
                    _planFail(p, errOverflow());
                } else if (keccak256(op.u.opening.key0) == keccak256(op.u.opening.key1)) {
                    _planFail(p, errBadAuth());
                }
            }
            _planLog(p, PqChanged.selector, abi.encode(op.newEpoch, op.newKeyIds));
            _planLog(
                p, KeyChanged.selector, abi.encode(op.updateNonce, INIT_RESERVE, uint8(0), op.newRoot, op.u.newSalt)
            );
            p.reserves++;
            p.end = op.next;
            enc = bytes.concat(GlauxEncoder.updateHead(op.u), ReserveOps.tail(op));
        } else {
            uint8 opc = GlauxEncoder.REPLACE;
            if (r % 3 == 1) opc = a.n == 3 ? GlauxEncoder.ADD : GlauxEncoder.REMOVE;
            ChangeRequest memory q = _request(a, opc, pairSeed, r >> 8);
            q.currentUpdateNonce = un;
            if (opc != GlauxEncoder.REMOVE) {
                q.newKind = uint8(1 + (r >> 16) % 4);
                q.newSk = _freshSecret();
            }
            ConfigOp memory op = CurveOps.change(a, q);
            if (p.ok) {
                if (opc != GlauxEncoder.REMOVE && _duplicates(a, op.u)) _planFail(p, errDuplicate());
                else if (un == UPDATE_NONCE_MAX) _planFail(p, errOverflow());
                else if (keccak256(op.u.opening.key0) == keccak256(op.u.opening.key1)) _planFail(p, errBadAuth());
            }
            _planLog(p, KeyChanged.selector, abi.encode(op.updateNonce, op.u.op, op.u.index, op.subject, op.u.newSalt));
            if (opc == GlauxEncoder.REPLACE || opc == GlauxEncoder.ADD) {
                _planDiscoverLog(p, op.subject);
                p.installed[p.replaceAdds++] = GlauxRef.slotHash(op.u.newKind, op.u.newKey);
            }
            p.end = op.next;
            enc = GlauxEncoder.updateBlock(op.u);
        }
        p.st = CurveRef.stateAfterConfig(p.st, p.end.c);
    }

    /// @dev The first predicted fault wins: blocks are checked in order and the spend after every block.
    function _planFail(UpdatePlan memory p, bytes memory err) internal pure {
        p.ok = false;
        p.err = err;
    }

    function _planLog(UpdatePlan memory p, bytes32 topic, bytes memory data) internal pure {
        p.topics[p.logCount] = topic;
        p.topicCount[p.logCount] = 1;
        p.logData[p.logCount] = data;
        p.logCount++;
    }

    function _planDiscoverLog(UpdatePlan memory p, bytes32 slotHash) internal pure {
        p.topics[p.logCount] = DISCOVER_LOG_TOPIC;
        p.topic1[p.logCount] = slotHash;
        p.topicCount[p.logCount] = 2;
        p.logData[p.logCount] = "";
        p.logCount++;
    }

    /// @dev Sends the bundle and checks revert data or effects, storage writes (I-07), account logs (applied only),
    /// counters (I-02: nonce + 1 and updateNonce + k on an applied bundle, both unchanged otherwise), state word, LOCK
    /// (I-05), PQ root (I-04), balance and external state (C.4); then advances the model.
    function _runUpdateSpend(UpdatePlan memory p, uint256 value) internal {
        Expected memory e = _rejection(PATH_SPEND, _noFault());
        e.err = p.err;
        bool tokens = p.shape % CALL_SHAPES == SHAPE_TOKEN;
        if (p.ok) {
            e.ok = true;
            e.state = CurveRef.stateAfterSpend(p.st);
            e.balance = expectedBalance + value - _outflow(p.sp.calls);
            e.root = p.end.pqRoot;
            if (tokens) {
                e.tokenOut = _tokenAmount(p.shape);
                e.approves = true;
                e.approved = _tokenAllowance(p.shape);
            }
        }
        uint256 before = _state(glauxAccount);
        assertEq(before, expectedState, "model: state word out of step before the action");
        uint256 published = _published();
        ExternalState memory ext = _external();
        _recordLogs();
        vm.startStateDiffRecording();
        if (e.ok) _callExpectingSuccess(p.data, value, e);
        else Expect.expectRevertExact(glauxAccount, value, p.data, e.err);
        Vm.AccountAccess[] memory diff = _stopAndNoteLogFrames();
        _checkUpdateSpendWrites(diff, e);
        if (e.ok) _checkUpdateSpendLogs(p);
        _checkUpdateSpendCounters(before, e.ok, p.blocks);
        _checkAfter(e);
        _checkExternal(ext, e);
        _checkPublishedKept(published);
        expectedState = e.state;
        expectedBalance = e.balance;
        expectedPqRoot = e.root;
        lastRevert = e.ok ? bytes("") : e.err;
        if (!e.ok) {
            updateSpendsRejected++;
            return;
        }
        for (uint256 i = 0; i < p.replaceAdds; i++) {
            _expectDiscover(p.installed[i]);
        }
        _commit(p.end);
        pqEpoch = p.end.pqEpoch;
        for (uint256 i = 0; i < 4; i++) {
            keyIds[i] = p.end.keyIds[i];
        }
        spendsApplied++;
        changesApplied += p.blocks;
        reservesApplied += p.reserves;
        updateSpendsApplied++;
        updateSpendBlocksApplied += p.blocks;
        if (tokens) tokenSpendsApplied++;
    }

    /// @dev I-07 for SEL_UPDATE_SPEND (spec 7.4 updateAndSpend): an applied bundle keeps exactly two writes of
    /// STATE_SLOT, (final | LOCK) then final, and one write of PQ_ROOT_SLOT (the final root) only when its blocks moved
    /// the root; a rejected bundle keeps no write at any address. Writes inside reverted frames are skipped.
    function _checkUpdateSpendWrites(Vm.AccountAccess[] memory diff, Expected memory e) internal view {
        bool rootMoved = e.ok && e.root != expectedPqRoot;
        uint256 stateWrites;
        uint256 rootWrites;
        uint256 last;
        for (uint256 i = 0; i < diff.length; i++) {
            Vm.StorageAccess[] memory sa = diff[i].storageAccesses;
            for (uint256 k = 0; k < sa.length; k++) {
                assertTrue(
                    sa[k].account != glauxAccount || sa[k].slot != bytes32(PUBLISHED_SLOT),
                    "spec 5.4: a non-publication path accessed PUBLISHED_SLOT"
                );
                if (!sa[k].isWrite || sa[k].reverted) continue;
                assertTrue(e.ok, "S-09: a rejected bundle kept a storage write");
                assertTrue(sa[k].account != IMPL, "I-07: the implementation wrote its own storage");
                if (sa[k].account != glauxAccount) continue;
                if (sa[k].slot == bytes32(PQ_ROOT_SLOT)) {
                    assertEq(sa[k].newValue, e.root, "I-07: the bundle wrote another PQ root");
                    rootWrites++;
                    continue;
                }
                assertEq(sa[k].slot, bytes32(STATE_SLOT), "I-07: the bundle wrote a slot other than STATE_SLOT");
                if (stateWrites == 0) {
                    assertEq(uint256(sa[k].newValue), e.state | LOCK, "I-07: first state write is not final | LOCK");
                }
                last = uint256(sa[k].newValue);
                stateWrites++;
            }
        }
        assertEq(rootWrites, rootMoved ? 1 : 0, "I-07: PQ_ROOT_SLOT written other than once when the root moved");
        if (e.ok) {
            assertEq(stateWrites, 2, "I-07: an applied bundle writes STATE_SLOT exactly twice");
            assertEq(last, e.state, "I-07: last state write is not the final state word");
        } else {
            assertEq(stateWrites, 0, "I-07: a rejected bundle kept a state write");
        }
    }

    /// @dev The account logs of an applied bundle: per block PqChanged (INIT_RESERVE only) then KeyChanged, in block
    /// order, then Executed(d) of the spend (anonymous LOG1, empty data).
    function _checkUpdateSpendLogs(UpdatePlan memory p) internal {
        Vm.Log[] memory logs = _accountLogs(glauxAccount);
        _noteDiscovers(logs);
        assertEq(logs.length, p.logCount, "updateAndSpend: account log count");
        for (uint256 i = 0; i < p.logCount; i++) {
            assertEq(logs[i].topics.length, p.topicCount[i], "updateAndSpend: account log topic count");
            assertEq(logs[i].topics[0], p.topics[i], "updateAndSpend: account log topic");
            if (p.topicCount[i] == 2) {
                assertEq(logs[i].topics[1], p.topic1[i], "updateAndSpend: Discover slotHash");
            }
            assertEq(logs[i].data, p.logData[i], "updateAndSpend: account log data");
        }
    }

    function _checkUpdateSpendCounters(uint256 before, bool ok, uint256 blocks) internal view {
        uint256 st = _state(glauxAccount);
        assertEq(
            uint256(CurveRef.nonceOf(st)),
            uint256(CurveRef.nonceOf(before)) + _one(ok),
            "I-02: the nonce moved by other than one applied bundle"
        );
        assertEq(
            uint256(CurveRef.updateNonceOf(st)),
            uint256(CurveRef.updateNonceOf(before)) + (ok ? blocks : 0),
            "I-02: the updateNonce moved by other than the blocks of an applied bundle"
        );
    }

    // ================================================================================================ execution

    /// @dev Sends the action, then checks return or revert data, storage writes (I-07), account logs (applied paths
    /// only), counters (I-02), state word, LOCK (I-05), PQ root (I-04), balance and the external state (C.4); finally
    /// advances the model.
    function _execute(bytes memory data, uint256 value, Expected memory e) internal {
        uint256 before = _state(glauxAccount);
        assertEq(before, expectedState, "model: state word out of step before the action");
        uint256 published = _published();
        ExternalState memory ext = _external();
        _recordLogs();
        vm.startStateDiffRecording();
        if (e.ok) _callExpectingSuccess(data, value, e);
        else Expect.expectRevertExact(glauxAccount, value, data, e.err);
        Vm.AccountAccess[] memory diff = _stopAndNoteLogFrames();
        _checkWrites(diff, e);
        _checkLogs(e);
        _checkCounters(before, e);
        _checkAfter(e);
        _checkExternal(ext, e);
        _checkPublishedKept(published);
        expectedState = e.state;
        expectedBalance = e.balance;
        expectedPqRoot = e.root;
        lastRevert = e.ok ? bytes("") : e.err;
    }

    function _callExpectingSuccess(bytes memory data, uint256 value, Expected memory e) internal {
        (bool ok, bytes memory ret) = glauxAccount.call{value: value}(data);
        if (!ok) emit log_named_bytes("unexpected revert data", ret);
        assertTrue(ok, "the account rejected an action the model accepts");
        if (e.checkRet) assertEq(ret, e.ret, "return data differs from the spec");
    }

    /// @dev I-07: the only storage the account keeps after a spend, REPLACE, ADD or REMOVE is STATE_SLOT, and its
    /// final value is the expected state word; an applied INIT_RESERVE keeps STATE_SLOT and PQ_ROOT_SLOT (the new
    /// root), both written; every other path keeps no account write, and a rejected action keeps no write at any
    /// address (S-09). Writes inside reverted frames left no effect and are skipped. The implementation never writes
    /// its own storage. A configuration block makes no operational call (`_assertNoOperationalCall`).
    function _checkWrites(Vm.AccountAccess[] memory diff, Expected memory e) internal view {
        if (e.path == PATH_CONFIG) _assertNoOperationalCall(diff);
        uint256 writes;
        bool sawFinal;
        bool sawRoot;
        for (uint256 i = 0; i < diff.length; i++) {
            Vm.StorageAccess[] memory sa = diff[i].storageAccesses;
            for (uint256 k = 0; k < sa.length; k++) {
                assertTrue(
                    sa[k].account != glauxAccount || sa[k].slot != bytes32(PUBLISHED_SLOT),
                    "spec 5.4: a non-publication path accessed PUBLISHED_SLOT"
                );
                if (!sa[k].isWrite || sa[k].reverted) continue;
                assertTrue(e.ok, "S-09: a rejected action kept a storage write");
                assertTrue(sa[k].account != IMPL, "I-07: the implementation wrote its own storage");
                if (sa[k].account != glauxAccount) continue;
                if (e.reserve && sa[k].slot == bytes32(PQ_ROOT_SLOT)) {
                    assertEq(sa[k].newValue, e.root, "I-07: INIT_RESERVE wrote another PQ root");
                    sawRoot = true;
                    continue;
                }
                assertEq(sa[k].slot, bytes32(STATE_SLOT), "I-07: the account wrote a slot other than STATE_SLOT");
                writes++;
                if (uint256(sa[k].newValue) == e.state) sawFinal = true;
            }
        }
        assertEq(sawRoot, e.ok && e.reserve, "I-07: PQ_ROOT_SLOT written outside an applied INIT_RESERVE");
        if (e.ok && e.path != PATH_OTHER) {
            assertGt(writes, 0, "I-07: an applied operation wrote no state word");
            assertTrue(sawFinal, "I-07: no write of the expected state word");
        } else {
            assertEq(writes, 0, "I-07: storage written on a path that must write nothing");
        }
    }

    /// @notice No operational call by the account and no CALLCODE. The clone's delegation targets IMPL with the
    /// expected clone caller; the core delegations and the calls of R and C have the shape of `CoreFrames.check`.
    /// From the account frame, precompiles 0x01-0x11, 0x100 and P256_SOFT may use CALL or STATICCALL; SLH_VERIFIER
    /// is reached by C only (spec §5.1, line 1360).
    function _assertNoOperationalCall(Vm.AccountAccess[] memory diff) internal view {
        uint256 delegates;
        CoreFrames.Frames memory core = CoreFrames.frames(diff, glauxAccount);
        for (uint256 i = 0; i < diff.length; i++) {
            Vm.AccountAccess memory x = diff[i];
            assertTrue(x.kind != VmSafe.AccountAccessKind.CallCode, "config: CALLCODE");
            // The jump of I to R and the delegation serving R's initHash() read are inside the core: CoreFrames
            // proves their shape below (spec §5.1, lines 1365-1366 and 1421-1422). Every other one is the clone's.
            if (x.kind == VmSafe.AccountAccessKind.DelegateCall && !CoreFrames.isCoreDelegation(core, diff, i)) {
                assertEq(x.account, IMPL, "config: unexpected delegation");
                assertEq(x.accessor, address(this), "config: delegate caller");
                delegates++;
            }
            if (x.accessor != glauxAccount || !CoreFrames.byAccountFrame(core, i)) continue;
            uint160 target = uint160(x.account);
            if (x.kind == VmSafe.AccountAccessKind.StaticCall) {
                bool verifier = (target >= 1 && target <= 0x11) || target == 0x100 || x.account == P256_SOFT;
                assertTrue(verifier, "config: STATICCALL outside verifiers and precompiles");
            } else if (x.kind == VmSafe.AccountAccessKind.Call) {
                bool backend = (target >= 1 && target <= 0x11) || target == 0x100 || x.account == P256_SOFT;
                assertTrue(backend, "config: operational CALL");
            }
        }
        // R and C: closed call lists, one jump per operation, for the closed list only (spec §5.1, lines 1372-1388,
        // 1410-1415; C: lines 1262-1263). SLH_VERIFIER is reached by C only (line 1360).
        CoreFrames.checkOperation(diff, core);
        assertEq(delegates, 1, "config: delegate count");
    }

    /// @dev Rejections are not checked here: the recorder also keeps the logs of reverted frames, so an account that
    /// emits KeyChanged before the end-of-calldata check (step 13) reverts shows a log that was never committed. A
    /// rejection is judged by its exact revert data, `_checkWrites`, `_checkAfter` and `_checkExternal`. An applied
    /// INIT_RESERVE logs PqChanged(newEpoch, W) and then KeyChanged (step 14).
    function _checkLogs(Expected memory e) internal {
        if (!e.ok) return;
        Vm.Log[] memory logs = _accountLogs(glauxAccount);
        _noteDiscovers(logs);
        if (!e.hasLog) {
            assertEq(logs.length, 0, "the account emitted a log on a path that emits none");
            return;
        }
        uint256 k;
        if (e.reserve) {
            assertEq(logs.length, 2, "INIT_RESERVE: account log count");
            assertEq(logs[0].topics.length, 1, "PqChanged: topic count");
            assertEq(logs[0].topics[0], PqChanged.selector, "PqChanged: not the first log");
            assertEq(logs[0].data, e.pqChangedData, "PqChanged: data");
            k = 1;
        } else {
            assertEq(logs.length, e.emitsDiscover ? 2 : 1, "account log count");
        }
        assertEq(logs[k].topics.length, 1, "account log topic count");
        assertEq(logs[k].topics[0], e.topic0, "account log topic");
        assertEq(logs[k].data, e.logData, "account log data");
        if (e.emitsDiscover) {
            assertEq(logs[k + 1].topics.length, 2, "Discover: topic count");
            assertEq(logs[k + 1].topics[0], DISCOVER_LOG_TOPIC, "Discover: topic0");
            assertEq(logs[k + 1].topics[1], e.discoverSlotHash, "Discover: slotHash");
            assertEq(logs[k + 1].data.length, 0, "Discover: empty data");
        }
    }

    /// @dev I-02: the nonce grows by one on an applied spend only, the updateNonce by one on an applied block only.
    function _checkCounters(uint256 before, Expected memory e) internal view {
        uint256 st = _state(glauxAccount);
        bool spent = e.ok && e.path == PATH_SPEND;
        bool changed = e.ok && e.path == PATH_CONFIG;
        assertEq(
            uint256(CurveRef.nonceOf(st)),
            uint256(CurveRef.nonceOf(before)) + _one(spent),
            "I-02: the nonce moved outside an applied spend"
        );
        assertEq(
            uint256(CurveRef.updateNonceOf(st)),
            uint256(CurveRef.updateNonceOf(before)) + _one(changed),
            "I-02: the updateNonce moved outside an applied configuration block"
        );
    }

    function _checkAfter(Expected memory e) internal view {
        uint256 st = _state(glauxAccount);
        assertEq(st, e.state, "state word differs from the model");
        assertEq(st & LOCK, 0, "I-05: LOCK is on at the end of the transaction");
        assertEq(CurveRef.flagsOf(st), ANCHORED | ROTATED, "I-05: a state flag other than ANCHORED and ROTATED is on");
        assertEq(_pqRootStored(glauxAccount), e.root, "I-04: PQ_ROOT_SLOT differs from the model");
        assertEq(glauxAccount.balance, e.balance, "account balance differs from the value accounting");
    }

    // ==================================================================================================== model

    /// @notice The model of the current configuration, bound to the account address fixed at creation.
    function _model() internal view returns (Acct memory a) {
        a.addr = glauxAccount;
        a.n = n;
        a.pqEpoch = pqEpoch;
        for (uint256 j = 0; j < 4; j++) {
            a.keyIds[j] = keyIds[j];
        }
        for (uint256 j = 0; j < a.n; j++) {
            a.kinds[j] = kinds[j];
            a.sks[j] = sks[j];
            a.keys[j] = CurveSigner.keyOf(a.kinds[j], a.sks[j]);
            a.slotHashes[j] = GlauxRef.slotHash(a.kinds[j], a.keys[j]);
        }
        a.pqRoot = GlauxRef.pqRoot(a.pqEpoch, a.keyIds);
        a.salt = salt;
        CurveModel.recommit(a);
    }

    /// @dev P-14 after a change: no two slots of the committed model hold one key material (one secret on one curve).
    /// The opening of the configuration being left is kept for the stale publications of publishConfig.
    function _commit(Acct memory next) internal {
        _retire(_openingOf(_model()));
        for (uint256 j = 0; j < next.n; j++) {
            for (uint256 k = j + 1; k < next.n; k++) {
                bool sameCurve = (next.kinds[j] <= CurveSigner.KIND_P256_WEBAUTHN)
                    == (next.kinds[k] <= CurveSigner.KIND_P256_WEBAUTHN);
                require(!sameCurve || next.sks[j] != next.sks[k], "P-14: two slots hold one key material");
            }
        }
        n = next.n;
        for (uint256 j = 0; j < 4; j++) {
            kinds[j] = next.kinds[j];
            sks[j] = next.sks[j];
        }
        salt = next.salt;
    }

    /// @dev A valid spend of the current model by pair `pairSeed` for the current nonce, chain and DEFAULT_VALID_UNTIL.
    function _validSpend(Acct memory a, uint256 pairSeed, ECall[] memory cs) internal view returns (SpendOp memory) {
        (uint8 i0, uint8 i1) = _pair(a.n, pairSeed);
        return CurveOps.spend(a, i0, i1, DEFAULT_VALID_UNTIL, cs, CurveRef.nonceOf(expectedState), block.chainid);
    }

    /// @dev REPLACE (opSeed even) or the one of ADD / REMOVE that fits n, with a fresh key of kind
    /// 1 + (indexSeed >> 8) % 4 for REPLACE and ADD.
    function _fittingRequest(Acct memory a, uint256 opSeed, uint256 pairSeed, uint256 indexSeed)
        internal
        returns (ChangeRequest memory q)
    {
        uint8 op = opSeed % 2 == 0 ? GlauxEncoder.REPLACE : (a.n == 3 ? GlauxEncoder.ADD : GlauxEncoder.REMOVE);
        q = _request(a, op, pairSeed, indexSeed);
        if (op != GlauxEncoder.REMOVE) {
            q.newKind = uint8(1 + (indexSeed >> 8) % 4);
            q.newSk = _freshSecret();
        }
    }

    function _request(Acct memory a, uint8 op, uint256 pairSeed, uint256 indexSeed)
        internal
        returns (ChangeRequest memory q)
    {
        q.op = op;
        (q.i0, q.i1) = _pair(a.n, pairSeed);
        q.index = op == GlauxEncoder.REPLACE ? uint8(indexSeed % a.n) : 3;
        q.newSalt = _freshSalt();
        q.currentUpdateNonce = CurveRef.updateNonceOf(expectedState);
    }

    /// @dev Key of a REPLACE or ADD: a fresh key of any kind, the twin of another slot (same secret, the other kind of
    /// its curve: a different slot hash, an equal point or address), or a copy of a slot (kind and secret; equal to the
    /// replaced slot itself is allowed, to another slot it is a duplicate).
    function _chooseKey(Acct memory a, ChangeRequest memory q, uint256 keySeed) internal {
        uint256 mode = keySeed % KEY_MODES;
        uint256 rest = keySeed >> KEY_MODE_BITS;
        if (mode == KEY_MODE_OWN_TWIN && q.op == GlauxEncoder.REPLACE) {
            // The replaced slot keeps its material under the other kind of its curve: allowed (V-15).
            q.newKind = _twinKind(a.kinds[q.index]);
            q.newSk = a.sks[q.index];
        } else if (mode == KEY_MODE_TWIN) {
            uint8 k = _otherSlot(a, q, rest);
            q.newKind = _twinKind(a.kinds[k]);
            q.newSk = a.sks[k];
        } else if (mode == KEY_MODE_COPY) {
            uint8 k = uint8(rest % _slotCount(a, q));
            q.newKind = a.kinds[k];
            q.newSk = a.sks[k];
        } else {
            q.newKind = uint8(1 + rest % 4);
            q.newSk = _freshSecret();
        }
    }

    // ================================================================================================== helpers

    function _noFault() internal pure returns (Fault memory f) {
        f.rank = NO_FAULT;
    }

    function _raise(Fault memory f, uint256 rank, bytes memory err) internal pure {
        if (rank < f.rank) {
            f.rank = rank;
            f.err = err;
        }
    }

    function _rejection(uint8 path, Fault memory f) internal view returns (Expected memory e) {
        e.path = path;
        e.err = f.err;
        e.state = expectedState;
        e.balance = expectedBalance;
        e.root = expectedPqRoot;
    }

    function _one(bool b) internal pure returns (uint256) {
        return b ? uint256(1) : uint256(0);
    }

    /// @dev Signing pair number `seed % (n choose 2)`: (0,1), (0,2), (1,2), then (0,3), (1,3), (2,3) when n = 4.
    function _pair(uint8 n_, uint256 seed) internal pure returns (uint8, uint8) {
        uint256 p = seed % (n_ == 4 ? 6 : 3);
        if (p == 0) return (0, 1);
        if (p == 1) return (0, 2);
        if (p == 2) return (1, 2);
        if (p == 3) return (0, 3);
        if (p == 4) return (1, 3);
        return (2, 3);
    }

    function _indexFits(uint8 n_, uint8 op, uint8 index) internal pure returns (bool) {
        if (op == GlauxEncoder.REPLACE) return index < n_;
        if (op == GlauxEncoder.ADD) return n_ == 3 && index == 3;
        return n_ == 4 && index == 3;
    }

    /// @dev The model knows each slot preimage and compares the material directly (step 9).
    function _duplicates(Acct memory a, EUpdate memory u) internal pure returns (bool) {
        bytes32 material = keccak256(u.newKey);
        for (uint256 k = 0; k < a.n; k++) {
            if (k != u.index && keccak256(a.keys[k]) == material) return true;
        }
        return false;
    }

    /// @dev Slots whose key a REPLACE or ADD may copy: the current slots for REPLACE, slots 0-2 for ADD.
    function _slotCount(Acct memory a, ChangeRequest memory q) internal pure returns (uint256) {
        return q.op == GlauxEncoder.REPLACE ? a.n : 3;
    }

    /// @dev A slot of `_slotCount` other than q.index.
    function _otherSlot(Acct memory a, ChangeRequest memory q, uint256 seed) internal pure returns (uint8) {
        uint256 count = _slotCount(a, q);
        bool skip = q.index < count;
        uint256 k = seed % (skip ? count - 1 : count);
        if (skip && k >= q.index) k++;
        return uint8(k);
    }

    function _twinKind(uint8 kind) internal pure returns (uint8) {
        if (kind == CurveSigner.KIND_P256_RAW) return CurveSigner.KIND_P256_WEBAUTHN;
        if (kind == CurveSigner.KIND_P256_WEBAUTHN) return CurveSigner.KIND_P256_RAW;
        if (kind == CurveSigner.KIND_SECP256K1_RAW) return CurveSigner.KIND_SECP256K1_EIP712;
        return CurveSigner.KIND_SECP256K1_RAW;
    }

    function _badIndex(uint8 n_, uint8 op, uint256 seed) internal pure returns (uint8) {
        if (op == GlauxEncoder.REPLACE) return uint8(n_ + seed % (256 - uint256(n_)));
        uint256 v = seed % 255;
        return uint8(v >= 3 ? v + 1 : v);
    }

    /// @dev 0 or a value in [5, 255]: outside {1, 2, 3, 4} for op and kind. Op 4 is a valid op (INIT_RESERVE): a
    /// REPLACE, ADD or REMOVE block relabelled op 4 is read with the op 4 tail (step 8), so the op fault skips it.
    function _outOfDomain(uint256 seed) internal pure returns (uint8) {
        uint256 v = seed % 252;
        if (v == 0) return 0;
        return uint8(v + 4);
    }

    function _mask(uint256 seed) internal pure returns (uint8) {
        return uint8(1 + (seed >> 5) % 255);
    }

    function _needsNewKey(uint256 fault) internal pure returns (bool) {
        return fault == CONFIG_FAULT_NEW_KIND || fault == CONFIG_FAULT_ZERO_KEY || fault == CONFIG_FAULT_DUPLICATE
            || fault == CONFIG_FAULT_FOREIGN_POSSESSION;
    }

    function _callValue(uint256 valueSeed) internal pure returns (uint256) {
        if (valueSeed % 2 == 0) return 0;
        return 1 + (valueSeed >> 1) % MAX_CALLVALUE;
    }

    function _freshSecret() internal returns (uint256) {
        freshCount++;
        return CurveModel.deriveKey(FRESH_KEY_SEED, freshCount);
    }

    function _freshSalt() internal returns (bytes32) {
        freshCount++;
        return keccak256(abi.encode(FRESH_SALT_SEED, freshCount));
    }

    /// @dev A fresh SLH public key for reserve position `i`.
    function _freshPk(uint8 i) internal returns (bytes32) {
        freshCount++;
        return ReserveRef.slhPk(keccak256(abi.encode(FRESH_PQ_SEED, freshCount)), i);
    }

    /// @dev The call batch of a valid spend. Values stay well below the account balance.
    function _calls(uint256 shapeSeed) internal view returns (ECall[] memory cs) {
        uint256 shape = shapeSeed % CALL_SHAPES;
        uint256 v = expectedBalance >= 4 * MAX_CALL_VALUE ? 1 + (shapeSeed >> 8) % MAX_CALL_VALUE : 0;
        bytes memory observe = abi.encodeCall(ConfigInvariantProbe.observe, ());
        if (shape == SHAPE_NONE) return CurveOps.noCalls();
        if (shape == SHAPE_TRANSFER) return CurveOps.oneCall(sink, v, "");
        if (shape == SHAPE_OBSERVE) return CurveOps.oneCall(address(probe), v, observe);
        // ETH to the account itself while LOCK is on: accepted, no state change.
        if (shape == SHAPE_SELF_VALUE) return CurveOps.oneCall(glauxAccount, v, "");
        // A receiver hook of the account itself while LOCK is on: it answers and writes nothing.
        if (shape == SHAPE_SELF_HOOK) return CurveOps.oneCall(glauxAccount, 0, _hook1155(shapeSeed));
        if (shape == SHAPE_DATA) {
            return CurveOps.oneCall(sink, 0, abi.encodePacked(keccak256(abi.encode(shapeSeed)), uint8(shapeSeed)));
        }
        if (shape == SHAPE_TOKEN) return _tokenBatch(_tokenAllowance(shapeSeed), _tokenAmount(shapeSeed), v);
        cs = new ECall[](3);
        cs[0] = ECall(sink, v, 1_000_000, "");
        cs[1] = ECall(address(probe), 0, 1_000_000, observe);
        cs[2] = ECall(glauxAccount, 0, 1_000_000, _hook721(shapeSeed));
    }

    function _observes(uint256 shapeSeed) internal pure returns (bool) {
        uint256 shape = shapeSeed % CALL_SHAPES;
        return shape == SHAPE_OBSERVE || shape == SHAPE_MIXED;
    }

    /// @dev Value leaving the account: the signed call values to targets other than the account itself.
    function _outflow(ECall[] memory cs) internal view returns (uint256 total) {
        for (uint256 i = 0; i < cs.length; i++) {
            if (cs[i].to != glauxAccount) total += cs[i].value;
        }
    }

    /// @dev Approve CONFIG_SPENDER for `allowance`, transfer `amount` tokens to the sink, pay `ethValue` to the sink.
    function _tokenBatch(uint256 allowance, uint256 amount, uint256 ethValue)
        internal
        view
        returns (ECall[] memory cs)
    {
        cs = new ECall[](3);
        cs[0] = ECall(CONFIG_TOKEN, 0, 1_000_000, abi.encodeCall(IConfigToken.approve, (CONFIG_SPENDER, allowance)));
        cs[1] = ECall(CONFIG_TOKEN, 0, 1_000_000, abi.encodeCall(IConfigToken.transfer, (sink, amount)));
        cs[2] = ECall(sink, ethValue, 1_000_000, "");
    }

    function _tokenAmount(uint256 shapeSeed) internal pure returns (uint256) {
        return 1 + (shapeSeed >> 16) % MAX_TOKEN_PAY;
    }

    function _tokenAllowance(uint256 shapeSeed) internal pure returns (uint256) {
        return 1 + (shapeSeed >> 48) % MAX_TOKEN_ALLOWANCE;
    }

    function _external() internal view returns (ExternalState memory s) {
        IConfigToken t = IConfigToken(CONFIG_TOKEN);
        s.tokenBalance = t.balanceOf(glauxAccount);
        s.sinkTokens = t.balanceOf(sink);
        s.allowance = t.allowance(glauxAccount, CONFIG_SPENDER);
        s.sinkBalance = sink.balance;
        s.probeBalance = address(probe).balance;
    }

    /// @dev C.4, G-SEQ, S-09, S-21: after a rejection the token balances, the allowance and the ETH of the call
    /// targets are as before; after an applied action the tokens and the allowance moved exactly as its batch says.
    function _checkExternal(ExternalState memory pre, Expected memory e) internal view {
        ExternalState memory post = _external();
        if (!e.ok) {
            assertEq(post.tokenBalance, pre.tokenBalance, "C.4: a rejected action moved the account's tokens");
            assertEq(post.sinkTokens, pre.sinkTokens, "C.4: a rejected action moved the sink's tokens");
            assertEq(post.allowance, pre.allowance, "C.4: a rejected action changed the allowance");
            assertEq(post.sinkBalance, pre.sinkBalance, "C.4: a rejected action moved the sink's ETH");
            assertEq(post.probeBalance, pre.probeBalance, "C.4: a rejected action moved the probe's ETH");
            return;
        }
        assertEq(post.tokenBalance, pre.tokenBalance - e.tokenOut, "C.4: account tokens after the action");
        assertEq(post.sinkTokens, pre.sinkTokens + e.tokenOut, "C.4: sink tokens after the action");
        assertEq(post.allowance, e.approves ? e.approved : pre.allowance, "C.4: allowance after the action");
    }

    function _hook721(uint256 seed) internal view returns (bytes memory) {
        return abi.encodeWithSignature("onERC721Received(address,address,uint256,bytes)", sink, sink, seed, bytes(""));
    }

    function _hook1155(uint256 seed) internal view returns (bytes memory) {
        return abi.encodeWithSignature(
            "onERC1155Received(address,address,uint256,uint256,bytes)", sink, sink, seed, uint256(1), bytes("")
        );
    }

    function _hook1155Batch(uint256 seed) internal view returns (bytes memory) {
        uint256[] memory ids = new uint256[](1);
        uint256[] memory amounts = new uint256[](1);
        ids[0] = seed;
        amounts[0] = 1;
        return abi.encodeWithSignature(
            "onERC1155BatchReceived(address,address,uint256[],uint256[],bytes)", sink, sink, ids, amounts, bytes("")
        );
    }
}
