// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {GlauxRef} from "../lib/GlauxEncoder.sol";
import {BBirth} from "../base/BirthKit.sol";
import {WorldStateReader} from "../base/WorldStateReader.sol";
import {WorldActionRunner} from "../base/WorldActionRunner.sol";
import {WorldSwap} from "../base/WorldSwap.sol";
import {WorldBirth} from "../worlds/WorldBirth.sol";
import {PqaKit, PqCase} from "./PqaKit.sol";
import {PqaSameChainWorlds} from "./PqaSameChainWorlds.sol";

/// @notice Births with fingerprints in two worlds: two isolated EVMs with the same chain id, and a second network
/// with another chain id born from the public data of the first.
/// @dev Spec §5.3, line 1190 (two births with the same keys and fingerprints are the same account); §5.7, lines
/// 1363-1365 and 1413-1414 (the birth families carry no chain id: the same proofs serve every network); §7.9, lines
/// 2432-2436 (birth on a new network from the calldata of the transaction that carries the birth Configured,
/// BirthPqProofs included, without new signatures); §11.3 T9, line 3499 (birth on a second network from the
/// public data of the first only, with every key destroyed); S-28, lines 3367-3370.
contract PqaWorldsTest is PqaKit {
    uint64 private constant CHAIN_A = 1001;
    uint64 private constant CHAIN_B = 2002;

    function setUp() public override {
        super.setUp();
        installEntry();
        installRealSlhVerifier();
    }

    // =========================================================================================================
    // (a) Two isolated EVMs, one chain id
    // =========================================================================================================

    /// @notice The same birth with three fingerprints, run in two isolated worlds of the same chain id: the same
    /// address, the same outcome (factory return and Configured) and the same state over the whole domain.
    function test_worlds_sameChainId_sameBirth_sameAccountAndState_m3() public {
        _sameChain("n4-mask1011", false);
    }

    /// @notice The same with one fingerprint at the fourth position and hedged signatures.
    function test_worlds_sameChainId_sameBirth_sameAccountAndState_m1() public {
        _sameChain("n3-mask1000", true);
    }

    function _sameChain(string memory id, bool hedged) private {
        PqCase memory v = loadCase(id);
        BBirth memory b = pqBirth(v, hedged);
        WorldBirth.Birth memory birth = WorldBirth.fromKit(b, entryCalldata(b.c, b.segment, ""));
        WorldStateReader.Domain memory d = _domain(b.acct);
        WorldActionRunner.Context memory ctx = WorldBirth.context(CHAIN_A, 100, 1_000_000);

        PqaSameChainWorlds.World memory first = PqaSameChainWorlds.runBirth(birth, ctx, d, ORIGIN);
        assertEq(b.acct.code.length, 0, "isolation: the first world left the account behind");
        assertEq(stateOf(b.acct), 0, "isolation: the first world left its state behind");
        PqaSameChainWorlds.World memory second = PqaSameChainWorlds.runBirth(birth, ctx, d, ORIGIN);

        _assertBornIn(first, b, v, string.concat(id, " first world"));
        _assertBornIn(second, b, v, string.concat(id, " second world"));
        assertEq(first.chainId, CHAIN_A, "first world chain id");
        assertEq(second.chainId, CHAIN_A, "second world chain id");
        assertEq(second.returndata, first.returndata, "same address returned");
        assertEq(second.outcomeHash, first.outcomeHash, "same outcome");
        assertEq(second.projectionHash, first.projectionHash, "same state over the domain");
        assertEq(abi.encode(second.projection), abi.encode(first.projection), "same projection");
    }

    /// @dev The world holds the born account: success, abi.encode(acct), one Configured, and in the projection the
    /// clone runtime, STATE_SLOT = withCommitment(ANCHORED, c) and PQ_ROOT_SLOT = the vector root.
    function _assertBornIn(PqaSameChainWorlds.World memory w, BBirth memory b, PqCase memory v, string memory label)
        private
        pure
    {
        if (!w.success) assertEq(w.returndata, bytes(""), string.concat(label, ": birth rejected, revert data"));
        assertTrue(w.success, string.concat(label, ": birth rejected"));
        assertEq(w.returndata, abi.encode(v.account), string.concat(label, ": factory return"));
        assertConfiguredOnly(w.events, b, label);
        WorldStateReader.AccountView memory view_ = _accountView(w.projection, v.account);
        assertEq(view_.codeHash, keccak256(cloneRuntime(IMPL_ADDR)), string.concat(label, ": clone runtime"));
        bytes32[] memory slots = WorldBirth.accountSlots();
        for (uint256 i = 0; i < slots.length; i++) {
            bytes32 want;
            if (slots[i] == bytes32(STATE_SLOT)) want = bytes32(birthWord(v.c));
            if (slots[i] == bytes32(PQ_ROOT_SLOT)) want = v.pqRoot;
            assertEq(view_.values[i], want, string.concat(label, ": account slot"));
        }
    }

    function _accountView(WorldStateReader.Projection memory p, address account)
        private
        pure
        returns (WorldStateReader.AccountView memory)
    {
        for (uint256 i = 0; i < p.accounts.length; i++) {
            if (p.accounts[i].account == account) return p.accounts[i];
        }
        revert("account not in the projection");
    }

    /// @dev The birth domain of `acct` plus the SLH verifier: a birth must not change the verifier account.
    function _domain(address acct) private pure returns (WorldStateReader.Domain memory d) {
        address[] memory accounts = new address[](1);
        accounts[0] = acct;
        d = WorldBirth.birthDomain(accounts, ORIGIN);
        d = WorldBirth.withAccount(d, CALLER, new bytes32[](0));
        d = WorldBirth.withAccount(d, SLH_VERIFIER_ADDR, new bytes32[](0));
    }

    // =========================================================================================================
    // (b) A second network from the public data of the first
    // =========================================================================================================

    /// @notice T9. The account is born on network A (chain id 1001). The birth of network B (chain id 2002) is then
    /// built from two public items of A only: the calldata of the transaction that carries Configured and the
    /// Configured event. No key is used after the birth on A. The same bytes give the same account on B, delivered
    /// by another sender; both networks then hold the same account state under their own chain id.
    function test_T9_secondNetwork_bornFromPublicDataOfTheFirst_m3() public {
        _secondNetwork("n3-mask0111", true);
    }

    function test_T9_secondNetwork_bornFromPublicDataOfTheFirst_m4() public {
        _secondNetwork("n4-mask1111", false);
    }

    function _secondNetwork(string memory id, bool hedged) private {
        PqCase memory v = loadCase(id);
        // Control outside the worlds: the birth succeeds on its own, so a refusal shows its revert data here.
        controlBorn(pqBirth(v, hedged), id);
        WorldSwap.Session memory s = WorldSwap.begin(
            WorldBirth.context(CHAIN_A, 100, 1_000_000), WorldBirth.context(CHAIN_B, 200, 2_000_000), _domain(v.account)
        );
        Vm.Log memory configured;
        {
            // The only place where the keys exist.
            BBirth memory b = pqBirth(v, hedged);
            WorldBirth.Birth memory onA = WorldBirth.fromKit(b, entryCalldata(b.c, b.segment, ""));
            WorldActionRunner.Outcome memory o = WorldBirth.applyBirth(s, 0, onA, ORIGIN, ORIGIN);
            assertEq(o.events.length, 1, "network A: one event");
            configured = o.events[0];
        }

        // Public data of network A: the journaled transaction and its event.
        (WorldActionRunner.Action memory sent, bytes memory cause) =
            WorldActionRunner.decodeAction(s.journals[0][0].encodedAction, 0);
        assertEq(cause, bytes(""), "network A: journaled transaction");
        WorldBirth.Birth memory onB = _fromPublicData(sent.to, sent.data, configured);
        assertEq(onB.account, v.account, "the public data name the same account");

        WorldSwap.activate(s, 1);
        assertEq(block.chainid, CHAIN_B, "network B chain id");
        assertEq(v.account.code.length, 0, "network B: the account does not exist yet");
        WorldActionRunner.Outcome memory onBOutcome = WorldBirth.applyBirth(s, 1, onB, CALLER, CALLER);
        assertEq(onBOutcome.returndata, abi.encode(v.account), "network B: factory return");
        assertEq(onBOutcome.events[0].data, configured.data, "network B: the same Configured");

        uint256[2] memory chainIds = [uint256(CHAIN_A), CHAIN_B];
        for (uint8 world = 0; world < 2; world++) {
            WorldSwap.activate(s, world);
            assertEq(block.chainid, chainIds[world], "chain id of the network");
            assertEq(stateOf(v.account), birthWord(v.c), "STATE_SLOT on the network");
            assertEq(pqRootOf(v.account), v.pqRoot, "PQ_ROOT_SLOT on the network");
            assertEq(keccak256(v.account.code), keccak256(cloneRuntime(IMPL_ADDR)), "clone runtime on the network");
        }
    }

    /// @dev The birth of another network from public data only (spec §7.9, lines 2432-2434): the Entry calldata of
    /// the transaction that carries the birth Configured, and that event. The event gives the opening; c is
    /// recomputed from it and must be the c of the calldata; the account is the emitter and must be create2(c); the
    /// BirthSegment is the birthLen bytes after the 34-byte prefix, and nothing follows it.
    function _fromPublicData(address to, bytes memory data, Vm.Log memory configured)
        private
        pure
        returns (WorldBirth.Birth memory w)
    {
        require(to == ENTRY_ADDR, "public data: not a GlauxEntry transaction");
        require(configured.topics.length == 1 && configured.topics[0] == PQA_CONFIGURED_TOPIC, "public data: event");
        (w.n, w.slotHashes, w.pqEpoch, w.keyIds, w.salt) =
            abi.decode(configured.data, (uint8, bytes32[4], uint32, bytes32[4], bytes32));
        w.c = GlauxRef.commitC(w.n, w.slotHashes, GlauxRef.commitX(GlauxRef.pqRoot(w.pqEpoch, w.keyIds), w.salt));
        require(data.length >= 34 && bytes32(data) == w.c, "public data: c of the calldata");
        w.account = cloneAddress(w.c);
        require(w.account == configured.emitter, "public data: the emitter is not create2(c)");
        uint256 birthLen = (uint256(uint8(data[32])) << 8) | uint8(data[33]);
        require(data.length == 34 + birthLen, "public data: bytes after the BirthSegment");
        w.entry = to;
        w.segment = tailFrom(data, 34);
        w.data = bytes.concat(data);
    }
}
