// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {GlauxAccount, COLD_HASH} from "../../src/GlauxAccount.sol";
import {GlauxCold, CHECKS_HASH} from "../../src/GlauxCold.sol";
import {GlauxChecks} from "../../src/GlauxChecks.sol";
import {GlauxSlhVerifier} from "../../src/GlauxSlhVerifier.sol";
import {PackedUserOperation} from "../../src/interfaces/PackedUserOperation.sol";
import {GlauxCommit} from "../../src/lib/GlauxCommit.sol";
import {GlauxState} from "../../src/lib/GlauxState.sol";
import "../../src/lib/GlauxConstants.sol" as G;
import {ChainCode} from "../base/ChainCode.sol";

/// @dev Test-only A/B. The MIGRA path authenticates through C. The other ports probe routing and static context.
contract V050Module {
    address private immutable self;
    GlauxChecks private immutable checks;
    uint256 private validations;

    constructor(GlauxChecks c) {
        self = address(this);
        checks = c;
    }

    function glauxCoreUpgradeLayout() external pure returns (bytes32) {
        return keccak256("glaux.coreUpgrade.layout.v1");
    }

    function isValidSignature(bytes32 action, bytes calldata) external returns (bytes4) {
        require(msg.sender == address(checks));
        if (action == bytes32("count")) ++validations;
        if (action == bytes32("refuse")) revert G.BadAuth();
        return this.isValidSignature.selector;
    }

    function validateUserOp(PackedUserOperation calldata, bytes32, uint256) external view returns (uint256) {
        require(msg.sender == G.ENTRYPOINT);
        return 17; // Recognizable raw module verdict.
    }

    fallback(bytes calldata data) external payable returns (bytes memory) {
        if (msg.sig == G.SEL_MIGRA) {
            uint256 st = GlauxState.loadState();
            require(st & (G.ANCHORED | G.UPGRADED | G.MODE_PQ | G.LOCK) == (G.ANCHORED | G.UPGRADED));
            GlauxChecks.MigraReply memory r = checks.checkMigra(0, GlauxState.loadPqRoot(), 0, data[4:]);
            uint256 q = G.PQ_SCHEME_SLOT;
            uint256 h = G.PQ_SCHEME_HASH_SLOT;
            uint256 word = GlauxState.packModule(r.module, r.module == address(0) ? 0 : 1);
            bytes32 hash = r.moduleCodeHash;
            assembly ("memory-safe") {
                sstore(q, word)
                sstore(h, hash)
            }
            GlauxState.storePqRoot(r.root);
            GlauxState.storeState(st | G.MODE_PQ);
            return "";
        }
        // The test harness injects a single storage delta inside this frame to exercise the return guard.
        if (msg.sig == bytes4(keccak256("sampleFrame()"))) V050FrameSampler(msg.sender).sampleFrame();
        return abi.encode(self, msg.sender, data);
    }
}

interface V050FrameSampler {
    function sampleFrame() external;
}

abstract contract V050Fixture is Test, V050FrameSampler {
    address internal constant F = 0xA8Aa7d6525aB427D1A4a51cE2a4b2ad7D97d6EF3;
    address internal constant V = 0x8E54Ce06A80620061bf0c54251F5F888b800CAf9;
    address internal constant C = 0xD09dfd9DAEF8A1c6b89b54c759351913917D3a2d;
    address internal constant R = 0x3b7A0Ba150d21F5081Ad382E325D26a9536882da;
    uint40 internal constant EXPIRY = 5000;
    uint256 internal constant INITIAL = (uint256(0x1234) << 64) | G.ANCHORED | G.ROTATED | (3 << 40) | 9;
    bytes32 internal constant PK0 = bytes32("v050 seat 0");
    bytes32 internal constant PK2 = bytes32("v050 seat 2");
    bytes32 internal constant UPGRADE_TYPE = keccak256(
        "GlauxUpgrade(address destination,bytes32 codeHash,uint32 n,uint40 validUntil,bytes32 pqRoot,bytes32 curveConfig)"
    );

    GlauxAccount internal account;
    address internal impl;
    address internal cold;
    GlauxChecks internal checks;
    V050Module internal core;
    V050Module internal scheme;
    bytes32[4] internal ids;
    bytes32 internal root;
    uint256 internal sampleSlot;
    bytes32 internal sampleValue;
    bytes internal nestedUpgrade;

    function setUp() public {
        vm.warp(1000);
        vm.etch(G.NICK, ChainCode.NICK_RUNTIME);
        deployCodeTo("P256Verifier.sol:P256Verifier", F);
        deployCodeTo("GlauxSlhVerifier.sol:GlauxSlhVerifier", V);
        deployCodeTo("GlauxChecks.sol:GlauxChecks", abi.encode(F, V), C);
        checks = GlauxChecks(C);
        deployCodeTo("GlauxCold.sol:GlauxCold", abi.encode(F, C), R);
        cold = R;
        impl = _nick("I", "GlauxAccount.sol:GlauxAccount", abi.encode(F, cold, checks));
        assertEq(address(checks).codehash, CHECKS_HASH);
        assertEq(cold.codehash, COLD_HASH);
        bytes memory init = GlauxCommit.cloneInitCode(impl);
        (bool ok, bytes memory result) = G.NICK.call(abi.encodePacked(bytes32("upgrade tests"), init));
        assertTrue(ok);
        account = GlauxAccount(payable(address(bytes20(result))));
        assertEq(address(account).code.length, 52);
        core = new V050Module(checks);
        scheme = new V050Module(checks);
        ids[0] = keccak256(abi.encodePacked(PK0));
        ids[2] = keccak256(abi.encodePacked(PK2));
        _anchor();
    }

    function _nick(string memory role, string memory artifact, bytes memory args) internal returns (address) {
        bytes32 salt = keccak256(abi.encodePacked("glaux/deploy/v1/", role));
        (bool ok, bytes memory result) = G.NICK.call(abi.encodePacked(salt, vm.getCode(artifact), args));
        assertTrue(ok, artifact);
        assertEq(result.length, 20);
        return address(bytes20(result));
    }

    function _anchor() internal {
        root = GlauxCommit.pqRoot(1, ids);
        _store(G.STATE_SLOT, bytes32(INITIAL));
        _store(G.PQ_ROOT_SLOT, root);
    }

    function _store(uint256 slot, bytes32 value) internal {
        vm.store(address(account), bytes32(slot), value);
    }

    function _load(uint256 slot) internal view returns (bytes32) {
        return vm.load(address(account), bytes32(slot));
    }

    function _pass(bytes memory data) internal returns (bytes memory out) {
        bool ok;
        (ok, out) = address(account).call(data);
        if (!ok) assembly ("memory-safe") { revert(add(out, 32), mload(out)) }
    }

    function _refused(bytes memory data, bytes4 errorSelector) internal {
        (bool ok, bytes memory out) = address(account).call(data);
        assertFalse(ok);
        assertEq(out, abi.encodePacked(errorSelector));
    }

    function _opening() internal view returns (bytes memory) {
        return abi.encodePacked(uint32(1), ids[0], ids[1], ids[2], ids[3]);
    }

    function _pair() internal pure returns (bytes memory) {
        bytes memory sig = new bytes(7856);
        return abi.encodePacked(uint8(0), PK0, sig, uint8(2), PK2, sig);
    }

    function _votes(bytes32 structHash) internal returns (bytes32 digest) {
        digest = keccak256(abi.encodePacked(hex"1900", address(account), structHash));
        vm.mockCall(V, _vote(PK0, digest), abi.encode(true));
        vm.mockCall(V, _vote(PK2, digest), abi.encode(true));
    }

    function _vote(bytes32 pk, bytes32 digest) internal pure returns (bytes memory) {
        return abi.encodeCall(
            GlauxSlhVerifier.verifyPure, (abi.encodePacked(pk), "", abi.encodePacked(digest), new bytes(7856))
        );
    }

    function _upgrade(address target, bytes32 hash, uint32 n, uint40 expiry) internal returns (bytes memory data) {
        _votes(keccak256(abi.encode(UPGRADE_TYPE, target, hash, n, expiry, root, bytes32(0))));
        data = abi.encodePacked(hex"0a80223800", n, expiry, target, hash, _opening(), _pair());
        assertEq(data.length, 15976);
    }

    function _activate(address target, uint32 n) internal {
        _pass(_upgrade(target, target.codehash, n, EXPIRY));
    }

    function _migra() internal {
        address b = address(scheme);
        // v0.6.0: the MIGRA digest has a 4th word and the tail carries the 84-byte module triple
        // module(20) || moduleCodeHash(32) || initPolicyHash(32), with initPolicyHash = 0 here.
        _votes(keccak256(abi.encode(G.MIGRA_TYPEHASH, root, b, b.codehash, bytes32(0))));
        _pass(abi.encodePacked(G.SEL_MIGRA, uint8(0), _opening(), b, b.codehash, bytes32(0), _pair()));
    }

    function _record(address a, uint32 epoch) internal pure returns (bytes32) {
        return bytes32(uint256(uint160(a)) | (uint256(epoch) << 160));
    }

    function _assertScheme(address b, uint32 epoch, bytes32 hash) internal view {
        assertEq(_load(G.PQ_SCHEME_SLOT), _record(b, epoch));
        assertEq(_load(G.PQ_SCHEME_HASH_SLOT), hash);
    }

    function _assertCore(address a, uint32 n) internal view {
        (address target, uint32 epoch, bytes32 hash) = account.module();
        assertEq(target, a);
        assertEq(epoch, n);
        assertEq(hash, a.codehash);
    }

    function sampleFrame() external {
        require(msg.sender == address(account));
        if (nestedUpgrade.length != 0) _pass(nestedUpgrade);
        else _store(sampleSlot, sampleValue);
    }
}

contract GlauxV050SignedUpgradeTest is V050Fixture {
    function test_twoRealSlhVotesBindCloneAndAuthorizeUpgrade() public {
        address signerAccount = address(0x5050a);
        address target = address(0x5050b);
        vm.etch(target, abi.encodePacked(hex"7f", G.CORE_LAYOUT, hex"5f5260205ff3"));
        V050SignedVotes vector = V050SignedVotes(deployCode("GlauxV050Upgrade.t.sol:V050SignedVotes"));
        (bytes32 pk0, bytes32 pk2, bytes memory pair) = vector.votes();
        ids[0] = keccak256(abi.encodePacked(pk0));
        ids[2] = keccak256(abi.encodePacked(pk2));
        _anchor();
        bytes memory frame =
            abi.encodePacked(hex"0a80223800", uint32(17), EXPIRY, target, target.codehash, _opening(), pair);
        _refused(frame, G.BadAuth.selector);
        vm.etch(signerAccount, address(account).code);
        account = GlauxAccount(payable(signerAccount));
        _anchor();
        _pass(frame);
        _assertCore(target, 17);
        assertEq(account.state(), INITIAL | G.UPGRADED);
    }
}

contract GlauxV050UpgradeTest is V050Fixture {
    function test_activationBeforeMigraAndSuccessor() public {
        assertTrue(account.supportsInterface(0xc73bddda));
        assertFalse(account.supportsInterface(0xffffffff));
        assertFalse(account.isPqMode());
        bytes memory frame = _upgrade(address(core), address(core).codehash, 13, EXPIRY);
        bytes32 digest = keccak256(
            abi.encodePacked(
                hex"1900",
                address(account),
                keccak256(
                    abi.encode(
                        UPGRADE_TYPE, address(core), address(core).codehash, uint32(13), EXPIRY, root, bytes32(0)
                    )
                )
            )
        );
        vm.expectCall(V, _vote(PK0, digest), 1);
        vm.expectCall(V, _vote(PK2, digest), 1);
        vm.recordLogs();
        vm.warp(EXPIRY);
        assertEq(_pass(frame), bytes(""));
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 1);
        assertEq(logs[0].emitter, address(account));
        assertEq(logs[0].topics.length, 1);
        assertEq(logs[0].topics[0], keccak256("Upgraded(uint32,address,bytes32)"));
        assertEq(logs[0].data, abi.encode(uint32(13), address(core), address(core).codehash));
        assertEq(account.state(), INITIAL | G.UPGRADED);
        _assertCore(address(core), 13);
        _assertScheme(address(0), 0, 0);
        assertFalse(account.isPqMode());
        _migra();
        assertTrue(account.isPqMode());
        _assertScheme(address(scheme), 1, address(scheme).codehash);
        _activate(address(scheme), 38);
        _assertCore(address(scheme), 38);
        _assertScheme(address(scheme), 1, address(scheme).codehash);
        assertEq(account.pqRoot(), root);
        _refused(frame, G.BadState.selector);
    }

    function test_migraBeforeActivationAndSchemeRouting() public {
        _migra();
        assertTrue(account.isPqMode());
        _activate(address(core), 2);
        _assertCore(address(core), 2);
        _assertScheme(address(scheme), 1, address(scheme).codehash);
        assertTrue(account.isPqMode());
        bytes memory payload = hex"fe11223344";
        assertEq(_pass(payload), abi.encode(address(core), address(this), payload));
        vm.etch(address(core), "");
        assertEq(_pass(abi.encodePacked(hex"0a80223801", payload)), abi.encode(address(scheme), address(this), payload));
        _refused(payload, G.NoModule.selector);
        _refused(abi.encodePacked(G.SEL_SPEND), G.NoModule.selector);
        _activate(address(scheme), 3);
        _assertCore(address(scheme), 3);
    }

    function test_removedSchemeEpochSurvivesActivation() public {
        _migra();
        // v0.6.0: GlauxPqModule carries initPolicyHash, and the tail is the 84-byte module triple.
        _votes(keccak256(abi.encode(G.PQMODULE_TYPEHASH, root, uint32(2), address(0), bytes32(0), bytes32(0))));
        _pass(abi.encodePacked(G.SEL_PQ_MODULE, _opening(), address(0), bytes32(0), bytes32(0), _pair()));
        _activate(address(core), 1);
        _assertScheme(address(0), 2, 0);
        _refused(hex"0a80223801ab", G.NoModule.selector);
    }

    function test_epochAndExpiryPrecedeBody() public {
        _refused(hex"0a8022380000000001", G.BadEncoding.selector);
        _refused(abi.encodePacked(hex"0a80223800", uint32(0), uint40(0)), G.BadState.selector);
        _refused(abi.encodePacked(hex"0a80223800", uint32(1), uint40(0)), G.BadEncoding.selector);
        _refused(abi.encodePacked(hex"0a80223800", uint32(1), uint40(999)), G.Expired.selector);
        _activate(address(core), type(uint32).max);
        _refused(hex"0a8022380000000000", G.BadEncoding.selector);
        _refused(abi.encodePacked(hex"0a80223800", uint32(0), uint40(0)), G.Overflow.selector);
    }

    function test_upgradeRejectsWrongLengthBeforeCallingChecks() public {
        _activate(address(core), 1);
        bytes memory shortFrame = _upgrade(address(scheme), address(scheme).codehash, 2, EXPIRY);
        bytes memory longFrame = bytes.concat(shortFrame, hex"00");
        assembly ("memory-safe") {
            mstore(shortFrame, sub(mload(shortFrame), 1))
        }
        assertEq(shortFrame.length, 15975);
        assertEq(longFrame.length, 15977);

        vm.expectCall(address(checks), "", 0);
        _refused(shortFrame, G.BadEncoding.selector);
        _refused(longFrame, G.BadEncoding.selector);
        _assertCore(address(core), 1);
        assertEq(account.state(), INITIAL | G.UPGRADED);
    }

    function test_insufficientQuorumAfterGrammarAndRoot() public {
        ids[2] = 0;
        _anchor();
        bytes memory frame = _upgrade(address(core), address(core).codehash, 1, EXPIRY);
        _refused(bytes.concat(frame, hex"00"), G.BadEncoding.selector);
        _refused(frame, G.BadConfig.selector);
        frame[198] = 0x04;
        _refused(frame, G.BadEncoding.selector);
        assertEq(account.state(), INITIAL);
    }

    function test_openedRootSeatOrderAndBothVotes() public {
        bytes memory frame = _upgrade(address(core), address(core).codehash, 1, EXPIRY);
        _store(G.PQ_ROOT_SLOT, bytes32(uint256(root) ^ 1));
        _refused(frame, G.BadConfig.selector);
        _store(G.PQ_ROOT_SLOT, root);
        frame[198 + 7889] = 0;
        _refused(frame, G.BadAuth.selector);
        frame[198 + 7889] = 0x02;
        frame[198 + 7889 + 1] ^= 0x01;
        _refused(frame, G.BadAuth.selector);
        frame[198 + 7889 + 1] ^= 0x01;
        bytes32 digest = keccak256(
            abi.encodePacked(
                hex"1900",
                address(account),
                keccak256(
                    abi.encode(UPGRADE_TYPE, address(core), address(core).codehash, uint32(1), EXPIRY, root, bytes32(0))
                )
            )
        );
        vm.mockCall(V, _vote(PK2, digest), abi.encode(false));
        _refused(frame, G.BadAuth.selector);
        assertEq(account.state(), INITIAL);
    }

    function test_rejectCoreDependenciesAndCloneWithValidSentinel() public {
        (bool ok, bytes memory out) =
            G.NICK.call(abi.encodePacked(bytes32("other clone"), GlauxCommit.cloneInitCode(address(core))));
        assertTrue(ok);
        address other = address(bytes20(out));
        address[5] memory targets = [address(account), impl, cold, address(checks), other];
        for (uint256 i; i < targets.length; ++i) {
            address target = targets[i];
            vm.mockCall(target, abi.encodePacked(G.SEL_LAYOUT), abi.encode(G.CORE_LAYOUT));
            _refused(_upgrade(target, target.codehash, 1, EXPIRY), G.NoModule.selector);
        }
        assertEq(account.state(), INITIAL);
    }

    function test_upgradeRejectsCloneTargetWithDirtyColdScratch() public {
        (bool deployed, bytes memory out) =
            G.NICK.call(abi.encodePacked(bytes32("dirty scratch clone"), GlauxCommit.cloneInitCode(address(core))));
        assertTrue(deployed);
        address target = address(bytes20(out));
        assertEq(target.code.length, 52);
        bytes memory sentinel = abi.encodePacked(G.SEL_LAYOUT);
        (bool answers, bytes memory layout) = target.staticcall(sentinel);
        assertTrue(answers);
        assertEq(layout, abi.encode(G.CORE_LAYOUT));

        // The cold helper's initHash STATICCALL writes its reply at memory offset 0 in the upgrade frame.
        // Its final 12 nonzero bytes survive the 20-byte copy of the account's implementation address.
        bytes memory initHashCall = abi.encodeCall(GlauxAccount.initHash, ());
        vm.mockCall(address(account), initHashCall, abi.encode(type(uint256).max));
        vm.expectCall(address(account), initHashCall, 1);
        vm.expectCall(target, sentinel, 0);
        _refused(_upgrade(target, target.codehash, 1, EXPIRY), G.NoModule.selector);
        assertEq(account.state(), INITIAL);
        assertEq(_load(G.MODULE_SLOT), bytes32(0));
        assertEq(_load(G.MODULE_HASH_SLOT), bytes32(0));
    }

    function test_targetIdentityAndExactLayoutReply() public {
        address target = address(core);
        _refused(_upgrade(address(0), 0, 1, EXPIRY), G.NoModule.selector);
        _refused(_upgrade(address(0x5678), 0, 1, EXPIRY), G.NoModule.selector);
        _refused(_upgrade(target, bytes32(uint256(1)), 1, EXPIRY), G.NoModule.selector);
        _refused(_upgrade(address(this), address(this).codehash, 1, EXPIRY), G.NoModule.selector);
        bytes memory frame = _upgrade(target, target.codehash, 1, EXPIRY);
        vm.mockCall(target, abi.encodePacked(G.SEL_LAYOUT), abi.encode(G.CORE_LAYOUT, bytes32(0)));
        _refused(frame, G.NoModule.selector);
        vm.mockCall(target, abi.encodePacked(G.SEL_LAYOUT), abi.encode(bytes32(0)));
        _refused(frame, G.NoModule.selector);
        vm.etch(target, abi.encodePacked(hex"ef0100", address(scheme)));
        _refused(_upgrade(target, target.codehash, 1, EXPIRY), G.NoModule.selector);
        assertEq(account.state(), INITIAL);
    }

    function test_bridgeRejectsDirtyDestinationAndWrongHash() public {
        address a = address(core);
        bytes memory frame = _upgrade(a, a.codehash, 1, EXPIRY);
        vm.mockCall(
            address(checks), GlauxChecks.checkUpgrade.selector, abi.encode(uint256(uint160(a)) | (1 << 160), a.codehash)
        );
        _refused(frame, G.BadState.selector);
        vm.mockCall(address(checks), GlauxChecks.checkUpgrade.selector, abi.encode(a, bytes32(0)));
        _refused(frame, G.BadState.selector);
        assertEq(account.state(), INITIAL);
    }
}

contract GlauxV050DispatchTest is V050Fixture {
    function test_tagAndClassificationPrecedeValueAndStorage() public {
        _store(G.STATE_SLOT, bytes32(G.LOCK));
        vm.deal(address(this), 1 ether);
        bytes[3] memory invalid = [bytes(hex"0a802238"), bytes(hex"0a80223802"), bytes(hex"0a80223801")];
        for (uint256 i; i < invalid.length; ++i) {
            (bool ok, bytes memory out) = address(account).call{value: 1}(invalid[i]);
            assertFalse(ok);
            assertEq(out, abi.encodePacked(G.BadEncoding.selector));
        }
        bytes memory selectors =
            hex"d8e7e184d1f6a4a37cee514a34ac886c74e58e5ca9041f7f9fc03d74e8fc13983da5981f6249eb4f0a80223801ffc9a7150b7a02f23a6e61bc197c810023de2919822f7c1626ba7e5b9d295dc19d93fbb86d5298bce633c5229de4cfe5a63915";
        assertEq(selectors.length, 24 * 4);
        for (uint256 i; i < selectors.length; i += 4) {
            bytes4 sel;
            assembly ("memory-safe") { sel := mload(add(add(selectors, 32), i)) }
            (bool ok, bytes memory out) = address(account).call{value: 1}(abi.encodePacked(hex"0a80223801", sel));
            assertFalse(ok);
            assertEq(out, abi.encodePacked(G.BadEncoding.selector));
        }
        vm.record();
        (bool paid, bytes memory result) = address(account).call{value: 1}(hex"0a802238010023de");
        (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(address(account));
        assertTrue(paid);
        assertEq(result.length, 0);
        assertEq(reads.length, 0);
        assertEq(writes.length, 0);
        assertEq(address(account).balance, 1);
        _refused(hex"0a802238010023de", G.NoModule.selector);
    }

    function _signature(bytes32 action) private pure returns (bytes memory) {
        return abi.encodeCall(GlauxAccount.isValidSignature, (action, bytes("")));
    }

    function _checkStaticValidation() private {
        bytes memory good = _signature(0);
        assertEq(_pass(good), abi.encode(GlauxAccount.isValidSignature.selector));
        _refused(_signature("refuse"), G.BadAuth.selector);
        // An ordinary CALL still faults on SSTORE. Bound the gas of the deliberately faulting frame.
        (bool ok,) = address(account).call{gas: 250000}(_signature("count"));
        assertFalse(ok);
        assertEq(_load(0), bytes32(0));
    }

    function test_staticRelayInBasePqAndUpgradedUnderCallAndLock() public {
        _migra();
        _checkStaticValidation();
        _store(G.STATE_SLOT, bytes32(account.state() | G.LOCK));
        _checkStaticValidation();
        _store(G.STATE_SLOT, bytes32(account.state() & ~G.LOCK));
        _activate(address(core), 9);
        _checkStaticValidation();
        _store(G.STATE_SLOT, bytes32(account.state() | G.LOCK));
        _checkStaticValidation();
    }

    function checkSpendCallback() external {
        require(msg.sender == address(account));
        assertTrue(account.state() & G.LOCK != 0);
        _checkStaticValidation();
    }

    function test_ordinarySignatureCallbackInPqSpend() public {
        _migra();
        bytes memory callback = abi.encodeCall(this.checkSpendCallback, ());
        bytes32 callHash =
            keccak256(abi.encode(G.CALL_TYPEHASH, address(this), uint256(0), uint32(3_000_000), keccak256(callback)));
        bytes32 callsHash = keccak256(abi.encodePacked(callHash));
        _votes(keccak256(abi.encode(G.PQSPEND_TYPEHASH, root, block.chainid, uint64(9), EXPIRY, callsHash)));
        _pass(abi.encodePacked(G.SEL_PQ_SPEND, EXPIRY, _opening(), _pair(), uint8(1), _item(address(this), callback)));
        assertEq(account.state(), (INITIAL | G.MODE_PQ) + 1);
    }

    function test_publishAndOperationalCallerGates() public {
        _store(G.STATE_SLOT, bytes32(INITIAL | G.LOCK));
        _refused(abi.encodePacked(G.SEL_PUBLISH), G.BadState.selector);
        _store(G.STATE_SLOT, bytes32(INITIAL));
        _activate(address(core), 1);
        bytes memory exec = abi.encodePacked(G.SEL_EXEC4337);
        _refused(exec, G.BadState.selector);
        vm.prank(G.ENTRYPOINT);
        assertEq(_pass(exec), abi.encode(address(core), G.ENTRYPOINT, exec));
        PackedUserOperation memory op;
        bytes memory validate = abi.encodeCall(GlauxAccount.validateUserOp, (op, bytes32(0), 1 ether));
        vm.deal(address(account), 1 ether);
        assertEq(_pass(validate), abi.encode(uint256(1)));
        vm.prank(G.ENTRYPOINT);
        assertEq(_pass(validate), abi.encode(uint256(17)));
        _store(G.STATE_SLOT, bytes32(account.state() | G.LOCK));
        _refused(abi.encodePacked(G.SEL_PUBLISH), G.BadState.selector);
        _refused(abi.encodePacked(G.SEL_SPEND), G.BadState.selector);
        _refused(hex"fafafafa", G.NoModule.selector);
        vm.prank(G.ENTRYPOINT);
        assertEq(_pass(validate), abi.encode(uint256(1)));
        _store(G.STATE_SLOT, bytes32(account.state() & ~G.LOCK));
        vm.etch(address(core), "");
        vm.prank(G.ENTRYPOINT);
        assertEq(_pass(validate), abi.encode(uint256(1)));
        assertEq(address(account).balance, 1 ether);
        assertEq(_pass(_signature(0)), abi.encode(bytes4(0xffffffff)));
    }

    function _item(address to, bytes memory data) private pure returns (bytes memory) {
        return abi.encodePacked(to, uint8(0), uint32(3_000_000), uint24(data.length), data);
    }

    function test_executeBatchStopsAfterUpgrade() public {
        bytes memory upgrade = _upgrade(address(core), address(core).codehash, 1, EXPIRY);
        bytes memory head = abi.encodePacked(G.SEL_EXEC4337, bytes32(INITIAL & ~G.LOW64), uint16(3));
        bytes memory first = _item(address(account), upgrade);
        vm.prank(G.ENTRYPOINT);
        _refused(abi.encodePacked(head, uint8(2), first, _item(address(0x701), "")), G.BadState.selector);
        assertEq(account.state(), INITIAL);
        vm.prank(G.ENTRYPOINT);
        _pass(abi.encodePacked(head, uint8(1), first));
        _assertCore(address(core), 1);
    }
}

contract GlauxV050FrameTest is V050Fixture {
    function test_shortSchemePayloadsAndPayableActivation() public {
        _migra();
        address a = address(core);
        bytes memory frame = _upgrade(a, a.codehash, 1, EXPIRY);
        vm.deal(address(this), 1 ether);
        _store(G.STATE_SLOT, bytes32(account.state() | G.LOCK));
        (bool ok, bytes memory out) = address(account).call{value: 1}(frame);
        assertFalse(ok);
        assertEq(out, abi.encodePacked(G.BadState.selector));
        _store(G.STATE_SLOT, bytes32(account.state() & ~G.LOCK));
        (ok, out) = address(account).call{value: 1}(frame);
        assertTrue(ok);
        assertEq(out.length, 0);
        assertEq(address(account).balance, 1);
        bytes[3] memory prefixes = [bytes(hex"00"), bytes(hex"0023"), bytes(hex"0023de")];
        for (uint256 i; i < prefixes.length; ++i) {
            assertEq(
                _pass(abi.encodePacked(hex"0a80223801", prefixes[i])),
                abi.encode(address(scheme), address(this), prefixes[i])
            );
        }
        _store(G.STATE_SLOT, bytes32(account.state() | G.LOCK));
        _refused(hex"0a80223801ab", G.NoModule.selector);
    }

    function test_activationMustFinishOutsideModuleFrame() public {
        _migra();
        bytes memory trigger = abi.encodeCall(V050FrameSampler.sampleFrame, ());
        nestedUpgrade = _upgrade(address(core), address(core).codehash, 7, EXPIRY);
        _refused(trigger, G.BadState.selector);
        assertEq(account.state(), INITIAL | G.MODE_PQ);
        _pass(nestedUpgrade);
        _assertCore(address(core), 7);

        nestedUpgrade = _upgrade(address(scheme), address(scheme).codehash, 8, EXPIRY);
        _refused(trigger, G.BadState.selector);
        _refused(abi.encodePacked(hex"0a80223801", trigger), G.BadState.selector);
        _assertCore(address(core), 7);
        _pass(nestedUpgrade);
        _assertCore(address(scheme), 8);
    }

    function _rejectDelta(bytes memory data, uint256 slot, bytes32 value) private {
        bytes32 original = _load(slot);
        assertTrue(original != value);
        sampleSlot = slot;
        sampleValue = value;
        _refused(data, G.BadState.selector);
        assertEq(_load(slot), original);
    }

    function test_coreAndSchemeReturnGuards() public {
        _migra();
        _activate(address(core), 9);
        bytes memory a = abi.encodeCall(V050FrameSampler.sampleFrame, ());
        bytes memory b = abi.encodePacked(hex"0a80223801", a);
        _rejectDelta(a, G.MODULE_SLOT, _record(address(core), 8));
        _rejectDelta(a, G.MODULE_HASH_SLOT, 0);
        _rejectDelta(b, G.MODULE_SLOT, _record(address(scheme), 9));
        _rejectDelta(b, G.MODULE_HASH_SLOT, 0);
        _rejectDelta(b, G.PQ_SCHEME_SLOT, _record(address(scheme), 2));
        _rejectDelta(b, G.PQ_SCHEME_HASH_SLOT, bytes32(uint256(17)));
        _rejectDelta(b, G.PQ_ROOT_SLOT, bytes32(uint256(17)));
        _rejectDelta(a, G.PQ_SCHEME_SLOT, _record(address(scheme), 257));
        _rejectDelta(a, G.PQ_SCHEME_HASH_SLOT, bytes32(uint256(17)));
        _rejectDelta(a, G.PQ_ROOT_SLOT, 0);
        _rejectDelta(b, G.STATE_SLOT, bytes32(account.state() + 256));
        // v0.6.0: the initPolicy slot is part of the frame integrity snapshot, for the core and for the scheme.
        _rejectDelta(a, G.INIT_POLICY_SLOT, bytes32(uint256(17)));
        _rejectDelta(b, G.INIT_POLICY_SLOT, bytes32(uint256(17)));
    }
}

/// @dev Independent OpenSSL Pure SLH-DSA-SHA2-128s votes with empty context, for the fixed clone above.
/// Kept in a separate test artifact so the suite does not embed the signatures in its own initcode.
contract V050SignedVotes {
    function votes() external pure returns (bytes32 pk0, bytes32 pk2, bytes memory pair) {
        pk0 = 0x952d833b21ca43402bfbb67c543b9f3002f4dd8aedcea343411c15cfd00e15ae;
        pk2 = 0x4d04af6723e3ccf9a3ecbf27dec104c34f6ebf35b47679f5de19f037342ac470;
        bytes memory sig0 = hex"1d60ef143e5b662d1def5b3d4b282c3ac13b759757d58b083eda0e9bcfa154bd1a4b7b88790b4dcc04a34aa480b363a2"
            hex"03a45953373c84faf0be96626188ebf8692d951175de496d2d235515f2a00120865cd509e8bdb6fb85d05f3159223b59"
            hex"28dfa9b8a653b16c1bfe93b9c68a2dd2f1cf230b2b149c64a7a2cf2375502975a67346679e9d95ecd8c7fce3f7355c9c"
            hex"17bf054948ee7ef0759c2c8e4b6e7f5f5c7d667c21d680c19f8a92a62d8bf5dcc24c92c190055eeb82dfdcf7df884c91"
            hex"82a44229e394d0405b0b5fd9a4e872b9079fd8cefec3bb8536162005dccf0fecbfbd198d3d2f215fe4a01e6f09e004ed"
            hex"0ce84fc54922fa6cd7441172fd4c0db9fa85e0d54fedbc3b9f503e36c774288df41c8d53ea695546ed798be338e79a02"
            hex"61a93f82516ca25d4871fc7cef68d1deb86f80440ee1e93eab642f732c48319324c3d64a32b019670303ef1b59e12cbc"
            hex"5c239d2386bf765c1e10622e79da5ad8ee9ea74a7bc14918e6b40e1192123e3b6baad83cae5d89abd598084dedc26c4e"
            hex"584964724e7e13b1eb8921984e560bfdad297349e34145cafb4e2ea78e445d0646dbc6e3b54892884dcc65b78fa1a79b"
            hex"f43650be86cbea471977a2f0d452f0978e0877caef0abe3274a8d8e18454e647928b185f1b38ee66c5dc26c621d02204"
            hex"2d9306e3d68f0932162304c4d1ef6d3302a6933f64d416e5c54903d8b8ebf0d38c10dd0650c9c9078671d8b72ffcbee3"
            hex"4bf2b79d419df1a4036a903e75a245837efea3a6d77e28bfbd84001c7aa465009ef9c39fbebe5e37477efc327ab28952"
            hex"86315264a8c17d3d9a1b3681514426bbe4df14c2e8a25bced96b2199b383255ffc80d2454e93d5688b5a582bd6c492a0"
            hex"7d654f350dc667b616aa0356737df6827c8266ef779dc50889c6bdbb10aac04ecace90d56dc66a27ad51400b9e64018a"
            hex"603ad932068f7a84f0c0380ea9645b68391d09c50a3b4947e06ee9b5d2f2ac7c3e4454e7de895c411c4f1f6a8a4dc39e"
            hex"5c27fdb4e743a1f0d1045f70278cd0fae4b3d80f93521d1647813ba6133a3c3dda205be7a1c2ecaa15625dd82e5faf94"
            hex"9c22785bade3621ffafdf541fca9c087f2cae5d891d42dadecb8c5819ec96ef5234418c0d4a7626da572036ad9e601ad"
            hex"7f162827b6c51680667a913b556ca33071b7d2141dbb372edb249d8148a05c1b4b5780ee3ab241c9b4f97ac443238647"
            hex"c0c27153a0b88f65fcc6ba8521ceb65f41aa9efa71a237237f17ee68598525b033e52f923b27c4cc86c7a8b1e2053888"
            hex"710c3a08b4d9d810f614e0c9acc1e2be1d319375e726afa650d21296f7babeacf3013efaf08e892be89cd63ef76d06b4"
            hex"71d66de3fa07c5adf9f1ce3858715c74149aafdeada79c5cca8e54238367ea715a8251503f97b680c5e0ddcf06d74a0d"
            hex"7adee451578d9f6c3b628087ff26a565aa841e8d20815ceaacdd500aeaf2b632add908c8445815b73facbe3e8fcc05a5"
            hex"188d22c37d5e72ab232c559a891a08186a099af6b384467e1eff222f86ccd470311f5960fe8e30d3389f00f01bbff733"
            hex"6ffb11af8eac344c55c9642e7f50af63fbddaaa392827034fab1045ac549060517ac6b9d6b19639dab39536f743caf33"
            hex"f914292d94fc17e0c8151209f8a776236a748ce8346050872131310a4945daba9002a19b3f818d06d46453a45dede545"
            hex"9e789872cf5e653ec815d836fffe565475109a681513cc65e17f4b824b34c7c85a0c17e7565ae00a6d75cb4de3e928e7"
            hex"5a6a73ca543e7856aa25a7df1e8baa6ea5588937fd889f4af08782759b3d19a2a4bbc03e2632c90e864b9b19f9095489"
            hex"719605008fcf26f846398c446243574ce51d5b44941db8464c3e3416d61945007ffaf0d7b69c7c21cca80a35cb83b6ef"
            hex"a0bb0e250020f51d06a6b337d7aa63b4648e9562a54bb3e4a9a8660cd452cc0657ebc0a67c40440aeb14fc62770475ae"
            hex"249377ccfc9df7943368d35ad254ade8046bc3e4bdb5811afe7f5070e0d7dd5cbce438c6d66c06d671ef531a480a10a3"
            hex"03cce91ae071d0c28fe57639123fa755b05dde99bd34cd015b4766db74e398a517e5f1e5a9066bf740fb8b3edd658943"
            hex"ca0d9f71f07ffec90259bc099a09862b106e9735939a7ff0c14c4eabb262d9229b3f96c7a16b8a5e15301ede8cf11b4d"
            hex"9c791044d1464521ed1f8740273bca0339e61e7b66fcdf571b88f4b72acd543c0bb6aa2d2f22597b818909efd8a3881f"
            hex"9d88a1f925d3561ee33e8fc1f11065d06c525c7512d380d427aa9c2ac682023508c0c4d014d52780c55e6cefd9d47937"
            hex"01d9d045156b0add7ca3926c4564b1b9cdb9914383409734d061385c68711735575f453eaacb3d7a131f156c1b82d9ee"
            hex"08e0bcfa65a8aa5823db69902c3d7c10a001b8aff3f36ef04fbb8dc48140188e35b07fccf525ca545e4bc118c2d1c4dd"
            hex"5ea41c434556b1b83cd484c4fc6df9d8407bb383eef9a8a12d8149ab2c27a05ff291ee2933b970b78ef02bb4a2df18a5"
            hex"1a6256001a814f8d09e888c835e48a70b478270f2093ebda1d77bc078c33fc398861d54c1d61df9af4377968900357a6"
            hex"513ed6d6284cc9adf26fd33c247b8ef3deec6bd17dfb5426c165662b7bb6fa2a86c2f96eac3de338027ecf95f1d8d776"
            hex"6a0cea30af71a87db1a3a429e498c296742c133ca95275b85f1b97c291548bd3a6185d7aa28bd8fdf868505480eef1c2"
            hex"3972839f3e22cf8e717f9825612ed6267165d7780eba28630a2d1c51b93f92b162c68d0ccc44c4765230d3c1ca366de7"
            hex"29895792f9df9e33f959123c43657c9aae95c56e99a4381ef023ff077338dfd62cda2bf3ded07db154414bf94b571277"
            hex"0c66252798cd82ecea8c641879e53247e0b8cad0c042d68e1bcde5bece7eddb77e1cd9f47ed969c185d22e4365a7bf30"
            hex"8fccef3d7cfe9a0d67062f5a1ddb70b18de1263bdceee9958c3973fc41249960c6efd5253004b0e21c645f635fc3ef0b"
            hex"1c29886f4057cbde2d4e18521bbf507fb5bc6d1fc195e1ddedea7c558903691dcb87a07b2102bf211cf92c905f74ac5b"
            hex"9668ea2bead17dbf4a56484f10bfcc57557565ba6536d0e6ca50cde0d38c3cf571d618b1b6808b95653d3ac4a7044801"
            hex"74cacba2573f4bcccff417f752afaaac3296d262fbe870568fc7c41e09a47ea36919b256177d38ac7d990861082bcb0c"
            hex"b033913e8fafd2bc36e8b5f25af8ae8993dbcad2fbe8f7203646edb291de0b201baea1f0bbf3538ea161b9846cc752dc"
            hex"7138cd15c58a243ed33e9ed71c6125fd48bde4b94e53ed4b4a94353346816d00e1f54488788296060011b9d4a47a7309"
            hex"9e5ea636bb5fc009c92a47bf25b42bb30311c2ae7b951b324ab11d14a0c3eb82119dfa5464c3ed419220161075fc29ce"
            hex"d1362694790bca905e56133415bcc115fd3376db19586c99e97af90d24a2a203fbaa3ee4bd0a899dea23defd46a18611"
            hex"451a604bc1ab8b340076adebe2f22bbe138c232aac43b75e0b7e816f6ea12ce7f2ff9463a03dd037b1384560d2c2ae3d"
            hex"00abf3b1cc96ad307f34539ae362aa3486d0f365a088ba74be66d5a30743b465fb9eae4c7d6205c472178fec6db0d340"
            hex"e479c78514291ed612e52071ad25d5ce4f2d39fef044927585f5ab0a38ae51a0a141cb3abe8bacca431ef06593f8e4ee"
            hex"7e0df21bff2187271df735de18b0436cebf9eabdceaccef18dcaec10a571727e102c2622c02d2341fab498df0d433704"
            hex"afadc2a354c1b6d76a0df7b6951184018ca9a1b25403cf1d40817cdc456c2d8d2a7006d040edeb6b15c39d502539a129"
            hex"159abdf573a06bc696ab332874d1e81f93e0c87b3ecc947a99b3e0330931dd464a592350b67a4fb192e6ece248dcda39"
            hex"c538c1c83ad0cedf3255ddd8a41806738aabef7261b2076e62ac717320f56c3f09a580d5549b47d162e8c7de52c3d498"
            hex"5753f7be1c5a5097c24cb197d617c30530508f30dbb4041e67fe4945683e34c1c792e82333b44f06ff7c3ea2358fd06d"
            hex"1fc07e7544476e38698e7345b7b65065ce4ca08a1062ecc780a9bbd052bc77b5d1f89c9a02dcdfb060e668e5aaf31727"
            hex"6da2178360e501e700b23c700e6fcf3dbee6d0508abaa66d9e6d6c35777e5e4cc131ba362d6842c3c0abda6d8d15d7af"
            hex"341008587daff0cae24ce3fbf5af84a9615ea3f4e74ac9e1e1f9a55c4d4793170c0f9c9168d1d12bf457af19ec3408f4"
            hex"5f81413ba065cb1b4f6df44df16ba5bcd143155802500a0da32df672c684cfaf00a1857ae61d2395250acb6a83cee4ad"
            hex"37666e31c56e039da97559fa8b4166dc47490e6e5d64ba058ddf1ce9ccf6daa47dcf6ff93113bac1c49222075e471b00"
            hex"c892d2ab1fae6e128f063e6ad755030ad1247cd85d4cd3690ccd53d3e9ff59cf19069e995cfdea08b95777e315f5e04f"
            hex"7ba99af7d3dc12abe2fb40ae2063e6d7261ab05c048c1a2677dbea0e78f983c8afadc801f3f44776b195cd19708322c2"
            hex"a108a492fa8c91ab6e88db3dcc97dac686447691262f9b9186f9e3f7e2087384a02da42d1625aa6df6c64f77ebd948a3"
            hex"54a432dc516f195d8e73ff95c10b8b716f1520238f5b409df6b68d59d00bc5f79100fd23574bb40d21491d054e444b73"
            hex"e21accc5ce7810cad9a76e54818d51b1508aa6d86fe496c6925beb05b5204ec40197bd19412fdab1c3b72bb6b2ac9d8e"
            hex"e43ca187bb5e9d98c62544f503148ef5e62fc39ae663607e99fe1ada40c01b2f140ff9ee23317b8bf1669e3870fd90f6"
            hex"ea5723646f2ef48e62ca8137b9a5cf72c5b7e484940ba36cf56a0a58d75be3200b59de8b75055b0cf96aa77d84a856eb"
            hex"e91f5160e4495d0ef0494af24e55edfc5379e653dedd3334d76210381a6f9ac5feb99f099f23b8edc4adf62bbd6b5c56"
            hex"eae548c6c4bbca85373df9ce6dbac52d7dca3e24d93601cebc7ed828e3d449bfe0bfb8c147b4926fa72c06c8bd56e77a"
            hex"9683056afa1f271a6a9ab7c5e139ec860d4e29301e0ed13ee14bd23e6a2284c50db881d9434b95ed3f2872f256e93735"
            hex"ebc64b2b271237e74a775cb0edbd58ed9f6b387d967220c4e6cdd1214e930f996eac5373ded0b8a31ce188824155245e"
            hex"ccd62341695eb0b61908f252d24b1382890d2c7b25e9e6dc8946f01fd4bad65662f1f0951c08d82a39ba165c44de96c2"
            hex"aa5349d8990fa52699a922c6b02dad7ca491cc4f18b76cb07c04804bc6e1cb36d973b074e489929c2d756bacd4f6d5f5"
            hex"a5aebac42bc4423b7914f555ac4c308aa6a17b0894fda3ec841fb582ff370bedb9703e19fcd11987885a3aabf700813b"
            hex"b6c1b53423bdf3d24a2649ca3021c1fec91b0a0a963f7d1bf61c9ab575c792fa8bad6c15ae1922fe9378e0a221bd1f2f"
            hex"c53c64fa999eb439308339bd65e4a0766a49bdea987b4b527743dd8444ae21aa7e2b1dc6503d9ee12350b6bd4a362d2f"
            hex"d72258eb83996080956f681ae81c236294ec620c373834bb562d7e347f95d0807c17422ccf9cf7c25141b6c7ae321f03"
            hex"973f6d0500e6eeec08109d8bc6c9ad9643427a6afb3b488d3e2cf9a16b618a2b5cac720ee0c0bbd6302126a4d16f5016"
            hex"92f979df68ae2aa9633207237c45675e152cc288d8288530b3e5366faf30ddd3d4716582c09a8e1817434cab18fd3839"
            hex"04696dd1de306bfeab66e406e3013c29e89d5b213217a16c121278f5d8209f5a2743579bb1bd3abb955239b808d0ead5"
            hex"79e3575959c255165bc4085ab4c6df33f1aab532a814c586ab49bcc8a095caadfff560b38b2931cdcd03aa3cdf2ffd51"
            hex"9b99ab598d3efc64fda8553d02354555dbea7b4fbb542aace19e83f4651998e5fbaf8493ff66828b4fe6755c649efd18"
            hex"5ada62c243ca5e711438e4117ce12c4bb3dd4946881ee53b88f996539d49454c40a9b0af1f53fe347d398a5aa7512cf5"
            hex"c213bb716d3c77e47a64934c33e859e939848302f1d504d412eb754d67b94cd0cb5e920df0df7f0e6953eb20c36192c9"
            hex"18365ecc016d12dae376428b6f15915b15b80d89a71119d04d4d9ff73755858b521b064770c671d1e8c8e23db3561d3b"
            hex"c2ebc7ac9b80d68dd267cedb965cf7d372ec19f971c49bbcfc45acadd135b794e200209dd36d957adc336d143ef9ed4b"
            hex"44d99e8c57664717a00ecc55d6b8c03a3c88e3c4fdc9c66b6025932eae144141c672677b921ff9f9c3e8ba44ff5d1dd8"
            hex"6e6efaa5fcc368e0ed67c921dd43125f2938f959cc4b2779a0f408c32e782aa49514f70c6cc1062a85bdff460983e502"
            hex"9cd4f4730b6645e70244b17041524cdbe853aefae25da21b74712380a2b652e9b1607fb2fe297b38c0863c04ca83ff25"
            hex"7f5777dc4981bd8b2bc67f8335287341b3ffa0011b22c6863dd8474a0ee53ab36f0f2fce9ae8272503687ad5404dc315"
            hex"e7d5bbce27e6c999b32b71a453ce11ea6aedb452d8fec6e3e48e50b7883c1b15a878c9767f563e953e3865a4a0acc140"
            hex"94cefea2c68e30c6e2757c4173c465cf5c1594feec97465727d61ecb1e392934219360304e16c1f438b29402359eeba7"
            hex"d463054a0be3729ce2d44ae21533965f76c51c7bad2029362b7724075f0b91f2c6bc5d617c6f2677c49fa98f63d00a17"
            hex"f4ea6190f3ce996e76f298b4e3d91aeddb9bd110d88f8bd109080691faf171cb4373161cae8f1d1300e471d034e70526"
            hex"5e19de24e1f0f4d6b72e5303c95056fd6556dbed757bbbebcae2aa8088efbb2654336eb78fb0850a9374a5ea3b89b7aa"
            hex"5010c03996f0d096fe102dde38e4bb200b74bfa2f7e67bd4ddba42d558ca09637778a894125109f97a195379a25ec15e"
            hex"41386aeb455335a0f55ee4bd8736a4491c649e5b8a84d65854248bc49a279b8d86bd42bc5c95bb7c2461c3e06dfc625e"
            hex"56edf01125b46c9934df87128dddd0430777596ce49a006ca67ea4fa7721e0d867280da6fc5d6f8427882eba117937cf"
            hex"1d3101d287803c16458e75947a1b02e66df23810bca8b0c2588644cbc40c4533ab6c89e380c20667cb6a03fe808c1caf"
            hex"63a3661e950d7354e84f7b77ed55ecbd24a70c36239991054ec7b72cabd05b43dba43fd61ad040f5f4aea718e5a69a4a"
            hex"f18efd245ed75ce65c6c5206edc7076fc22edab4c8da8e6e9cf2494e2fd1fccfb39922d545911ca100f4e16c3a2740e5"
            hex"ed03bc1934c5698df1de71ea85db262748c9d38626ff6e346339d454338ca841eeec26805e7d9607b317162b18bd04ef"
            hex"5b3bafc807b5afc9e7a768dfa36c78bae3c6ef8d1fcafb595ad4171d2bf43e699bc3fc128d1f0bcc9195e5d5fc65e22d"
            hex"83926fffb30141b69c3545b6ceae61c783cd6a08d4adbfa9d4cb0cf3e15f1c8ed28d32d7a9ce3e80dd9e0b7ca67fc531"
            hex"62a202e3fe09dc00f40af3559c3c6bfd9f451fa010991bf29d0c0eeb87b8ad3b5ba7b10ffad06eee7b160e74f5b4bdd2"
            hex"e3208e65d4fa582ada75c464d5801cd7bc28210a716f760f9d69c847b1658da2927760a5bc78a1975b7ba67e5318ba00"
            hex"1c33fe829370575c9fb0a4a8e702af69a1f1bc393edad909ab38bf6e82adbd72435c40b0097646f241ef02410da9afc2"
            hex"396cf1802fdf126e24a820be64274e28289a700b7b914f16ab9acb90fdb2ab14e9f46c1b3c9efa8fbbd919d8a93d5fd4"
            hex"59589eccb3b4f6fd8d690c36b5b0d4aa33a05f0238a4396f5c31d0ad0c8265b52263cbcef8618b794c8705f24155388e"
            hex"29d5a48da9d4ade40390b2b03818e65319d2a5e292a3eb0ad960064235e78d87438a7acd770fd2ecf2d97526f02ec997"
            hex"8a6e9b171993d65f315763b81db5cfe289bb0acbdab8268ecbbe5ca095763516e98e9c5b8eceddb5e3b298ae96037b8c"
            hex"1547179058b35d0cd1922baf71a91852702d56e5be69c1d5445a59cb43fb14ca2a0fb1aa9efbc271b24d3662f9879afa"
            hex"1f69e9df17596e664a7747ea1365eb9e9c6ff9aa8b8e7eb651030a7d797300a2877ab9552c6914c0ea16dd13bdca571b"
            hex"f5daf43587ed891fdec0544208aa40240b1ad9e5f2a2979597b46ad77a24cb110fcacfd07ab9d05c49c08d07cf1479fc"
            hex"e114163133557f5a26e0412ff5f650029e8afb3a48fadaff80ff0b7d3d1e530119ec314451f3e0fc2b30c2a11e0eaa24"
            hex"28dd1f791355993f893f73fbb79309c3ebc84a5e68f623bb0082916606bff998de3f9f5ac42d49148b554d17b06f0bf2"
            hex"899f22c0dbf934a0240bbe6aff99fd619a4a0a2b80c238650942617a14e32297a561806e403fbfbca571cbb6e9ddfe3b"
            hex"104d9207eda211bc5413d6d6cae9695008c0e0deaa4494539f5703b7ee639d50f2fe73ac48f0b8b9450cb67db963359a"
            hex"771709a8fc7760392ac29e43561e12182d7165635652fc39e43ba392bbdab6e1bb52870e187e5bbcec7914d5c1417c40"
            hex"1f51dcb048aeb5b47cb83c5b6480763f3043cd9e73cb133376fc60ae383ed7e7f8223f5b8257d5ce8367dfafdb15f9b4"
            hex"416ae5030849c814b7cbcb373a37a8032d8eeae1d2fe25e4433c48f2dbe023313a1131b5ef417d8bcff14b1dfb5461f2"
            hex"68014d1800935bc1d02c1ecf4d071384fed576716ea07e1905d5ebe32d553fcbec42392f6d645ab975802e3b66623595"
            hex"66f2a515584c59897b1e955bd4d21761d5f9d33718affa7c54eb3a9851dc35e201632ee0ceb4a8543be3b16df314edff"
            hex"5e455a44b94d302be900401a8e4741389f8398bf4ca0b8383643241d3612b08a1f55d5f3121d0fc895682d80c53cde09"
            hex"9bb907d93c8501337753e157100bbd9b329bf28e93e95e7b2e3d9e26bf41d2933ac3cf0e2e52ab8b4ac054ecd4aaf63d"
            hex"266a195d17bf7e4036d0c6c020af9571700d9e9d192572027039171edb013a012ed9f47a599084345e3d579763aebac6"
            hex"bde6e3076f318c7dc96cbdce97cd2247a732cba34b01b3cb37679d4178ef8cdf59f18578311cae76a8ca6b45d4251744"
            hex"9a2c37c06dfdf022519f882a071919869dafa3c86ab6f98c39829058c66e288bd9539ba59a2a3d9687f88955559d9ee0"
            hex"29e2568c25d63ace2e7c5e47fad91c83520631e42d9dcb933b8a4f46ca776b36267ff1e7824726fbc01aa5be9cbfdd8b"
            hex"5a73dc3901147b908ba669c94e67cab1b0ab3c255a5402c4beb9b18322f77c795e056e398ef96c31a551ff9dec1372d4"
            hex"9ccf12ee7f818f7d62887c45dfe716d4112033b29aa54e8dcd77634eef20cc9fe3f0ff85364f36cb3ac0dd50938c6fa1"
            hex"7271da6e6f1e55d4194bc77d758664ae39fbd4dc080010a652403fcc12f599e4262da479ac9b16a5ca8cf0bd3c72d4af"
            hex"e1d1d8268b77b3630256d97d6c27ab6c83004434dc4ed02356371b78a6399ede1310e2b1dd3895e0903de35fcd70c6a7"
            hex"e17c6f7941dbd16fdf90296987db41b89dd891ca417735b9e534e7dbe5bead381390ff0eb590c3c38126e3272df1a17f"
            hex"8fe0ec1c069669f0251509284087895f2e4fab872d7dd9e311addcb4a88d9db7e15de13bc914ae6fb6935a9e239bf019"
            hex"076dfff4b395f2063e099c99d97f427602b9631d6d8ccb217be74248815e10d5d3e0e5c77fbaccf8cd017d99a9057b7d"
            hex"f1c6e3b6c9b5e06c0fa074589b963c8a7a4314d748b77f20c7119c4feb9fd719fcc4366bcfa868e244621b7ea0969561"
            hex"68fd006f89afb376c12520e2b2f2a21fab4460fd6c8262a3ab6c3cf87f58dbc253274024663702c1d3f396f26d39025e"
            hex"c75e82a11a89c1b8f17aa9c8db2f9c1f3cad5cf2b7bea999a5cacdf9838227ed6558011fc69628959b85616ab5366aba"
            hex"1f703a5384fb21a55702cf01ff03711562b1205850b2fdc5a859c1904a610d8d3fe048d4f9d80a317bb54438d5de2596"
            hex"9f836d5ca347e6dceb94e436291cd37d682646398eae9a5605536200fdaf06a1ef89e277ddeb6264756a6fdff2cea23d"
            hex"007ca27a24eeab7304267d15af62ed5457c8f853a46a4140c0eb6e9a490d8b213091080894a333729a824890d5eead12"
            hex"8cdf860c37e3b988f168ddbdcd0616ec1e3d32d8741c2533d57079cb7c1a6a3afbb676316e0dfbffb582a28fcbdaa0fb"
            hex"dfc5556ff7f9baeecdfcb3765cd8e90b6e083d3a7885c64b356d57a2bbe35640aa032263d3ac3a03c20f0ba45af8079c"
            hex"bdb7ae27e82bf63e2239b71e4c760f0506bbb1ee18ebd89e80c3732a5b12fab03ce47e7b6580d76d96d266ae4c16a486"
            hex"1ea8d2044e6ad0b450f15604cf048e568f3aa3b3ef45a6217feb90d74ab4f1f1c7869b3b03da82a6ca01f33c94e21496"
            hex"dba3569c933d3728755f754b745dba1df0d59bd1bdb39a3cc152fada4bf2203af6dc98ca8eddf40054fc9ab994761c1a"
            hex"4fadf08aefc062a61655ed70a3e922af44b5223c3690c0776adfc22f9634f263db07971dcbee6cbe6359f1b67b371745"
            hex"1a3eaa899d0cfa2b495383d16c9616b211f79db58e1e23ad37c2bd74b5cd9601d021cd25abd258786f235bde6f46edee"
            hex"65f356f696361f9dc5fe3149d22e7aa8196a8f5409440c4efe8d4a1d45bcac06f4535e38d3222bdec83d66a8e5c31ffc"
            hex"d1649b9b06da6522e8082354d31bc4103ecfcdf6518ef9c801831bda456b137a5ef7eb5a28bee1d16f4e0c30c7a913fa"
            hex"b80fc79d46c662be30c771270a43f9d7379d34c9829c827a75cc8e2e385bde46aa81e7ecfb16fe06c7d2119e3f53771f"
            hex"c9112ff2fdcba46ef43f903e1556a1a84c0af18633f79f906ec265c156bd27088aafa87bd5d96653a8fbe56def13b333"
            hex"2672dcdaf9e0964bc8be972247fbdca6bee4d41831858ee0c95782ab95ebd0e08c7b1baae25323bb1dfba1a3bf2221c3"
            hex"17de08691f7ca6f6e62e7cf47a752fb67f1921ec783c7c0e670ad4f971c682d154530e8fb60866d7c62e209ce4345e66"
            hex"6fd0dd5f0d27f490c7e3279c733d54d18a397794c4f9a64d5ba51835533901d5d632546989c2ae2e399e9b9602ce4963"
            hex"5b60195c06c29c9b07d0824edc3ee0ef4cc75c8d544ed82e2340c94a3760f62a812a114df1d246df1ea896694e699cad"
            hex"e6c81aee008723c1cba55097949418efbd16d5c098e3b179aa090b27e6f8b36ba0904ead1dc5713d39a02c49d873a6ac"
            hex"2ed7f97ad1670aadd06c7f0195a660c67f8adf06ddb883cf2ca905e49e9e47e256c7240f45f5587c9e070ee8a166bef9"
            hex"2bc5493d7ca40e09e842d7739168e5b19878a2132f8f13acb3dcdb13fab1c66c";
        bytes memory sig1 = hex"3e57288c637101516720575965a1a648d7804f91644fc1ffc05bf6cca10dc310b6fce4efe8c987b11d79fcae08fbff8e"
            hex"5e2cfcec28690e9c33ba5be2d242c9bfd7dc7d2393f4cdf4f9b61df4e94354773f5c0f1b698da3a6103141d573ee2386"
            hex"38b177891f46af8f90491c1218c3e676ad6d48fa42501f1e39385e585ece38213672f575f550c04623cb3ffa695e0271"
            hex"df85afb22216cfb4412db7c50a612bc13fd7498644d5a49207bf627287c4199065604ae0d29ba503ca2a3674b60cc190"
            hex"ce2c3000beeefc1e516e3120efa619a46e8c32d27001748359cc45e06340f8ef9f2463310171ba2f8f7b081a21290e3d"
            hex"228b9d8944d14cbf762ee7df6385fcd29f403e1c424bc8a11c305b3e9050760f68768968c090292b796425b0c00e0c65"
            hex"eb0639dcde72f3a0e0514cf30e005c3c69d954ad71bf5f319057721a903565f547c52584540a181b7b079251bf678f80"
            hex"c53ec33445d0efdd94bed3ad316248bbaaa2ce6649eb8d8764532d32e24c6a26b72bd50b07edefb8d5dd7021c6704f44"
            hex"82bcdea93c4c45c8ab7a2084b8f1844ce1510d3b04d3c723c33cc54e1667af753b14985e726a61462c5f55393b851e93"
            hex"038fa50a1e5321069e41c436f43cfd68929260cc447950612e83240c0e82781c6e66dbac7beb479e297ca02b3e612b87"
            hex"76f16897893f8f7e8a49b29c49bc02bda19d79e396bdc60743936618394eb0c26027c796a8efa08fdcf9778072bbea0c"
            hex"651a4653aed06c160d7ca4d6e6d7ffb87f0d0cfd8d0f77dfb2ee2100ca277e126933eb9e964c8f0f961415e74697cd55"
            hex"58ee45fcd7960692da260f10f910823d1d6a36b98cd5d12ce2ff5fe301e7a21e335005be2222a128e16c9cc5a98f6613"
            hex"12b8ad1a464425518f198a39eedfedd8e2c6c8382f2a9c8438e3f2230880d7664c5a0200945045943df2c1d89f0da8f0"
            hex"12cd4cd7d69a9abd13781fc8a9026159e133ffad074a66b1685c485e98190b222ef2b3d006124b88b16b449c989e3988"
            hex"415fba288cdc91df2e577a73a4c3e370f885f532351c14715efea46f4abd8f057cd385417a3a33952fa5b63280f8e586"
            hex"9acb5b048397dbc73f506d42545545082a5614043b6d56bc529d58af9af6653e9fe1c0242d9b1cb2c4bb21b8ec311b89"
            hex"0aa068cb4238c8e13047c0afb27a3f67132346e19e49d1bb8842f3f74c017498b5a13fe783b4362ed835c2085dc6044f"
            hex"0e972d83129fcd3cf6f1e9311a9a415192be6fc084fb2c05bececf75f14e9affaa88121fbee1fad081ea0532fa71da57"
            hex"2ccabea93c17bb20616d519aa895a17cec92df012f7f90a179a26dbd2e321b5df1cd3fba77ee4ff113baa892283350a3"
            hex"a352eea4c30557794ede0c9680bcb5c54d658664456dd5b82d49d31f460769dda22ffef9aa58d08b174cc661b2f2f344"
            hex"5411256bb3499fc4ccab6234bd5e5a6d2af1eadb5f98764d0a692329b110bfe6db7e22bba1a32b2673d35f70dcaa047b"
            hex"d3d443d51e1b0559e4fc95687860b8f8403a1514fadd7cc199eb48b7f00c9851c72eb004dcb47c2b51e4bde7d513d3d8"
            hex"c7c4435a984d74f8fea3fbabb04bfe8ca53b44d55ca494f1c98e3b74fdbbf1cc2dd34608611953bc6e99e11c854042f5"
            hex"c0e948c594eb4313945f7b63279ce456e6d38168c1f218f18b1934146aa9a9ade55e3b41da98b4a4276f37f71cddf9f3"
            hex"de3a1b677df6ca32eccf758b8082acc967003bf40c73de482d0afa0c1452c8ed70dd7f6e211f87dff022411f0d425d16"
            hex"fb6da6be989c79176fc7ac842ae721e1d4e8c75879074ee33a273fb3262cdc3b071c45c9ede6d1083304b99aad005385"
            hex"3bb4d6b874c5a18a24d16d959c9e72b6873582f694a5da5db98f111c89fea5280828fe150ea357ce4da84e58e26490a1"
            hex"0fbebab166d1abcbbe5fe43c66d000097eb3c175498448ff37997078173a243341dedbb295f73dc2b6ae474d313ffb92"
            hex"dcb1a3bc77746cc7e3149df4cd648f4174aa18930a3214d98daa4901191af323d02049a1dbb3144743c7f18cf0fbb09a"
            hex"53df091c4a527fa9b27161b667ffdf01a74a63c4e7fd231966a13deb4ab5a4a891989bd773e8bc4ff55417747e3564a1"
            hex"d3bbdc3af5d4e4c1147ae70ea57c9d69ed0fd1fef5cb4fbe29109faa0bb4856cfe14f23340b031365b4ffa7f8d82f5d5"
            hex"df03175834ca30d424f07e82a2bcdc95985a07554ec1115d7b457651554623b4ec86136d284cac0fedc1579bd119368e"
            hex"c58399d9e360529e79cfe3793dbd6c981d730fa63c02826ba55d2e1f256697018fcdd2273dcb4cd71951143fbe54d487"
            hex"a17316714fded31f64f1ae40d625ee222db8c464b05d2edc11967cca375230f3eeb29d3dddd24663225418fbf7f77b71"
            hex"50393d6dad936a257cb17f63df16588945ff6696cab3a9e99dd03092bd36c902472039f0672d194f6ad5f1eb455b20ab"
            hex"406e1ad25eb60fc27955ba7ee3bc890b09ea86629e08d3871742f81981aa8a10de66223260c9b82d2676fb029b339748"
            hex"c56e7bb0403ab3eded7c8cbf880b9b951a5ec00377f2415a1c42a4811effe7995b82fe0c3df9057bed4cc07831d0d60e"
            hex"e04102140f811938d1dbf2cc28f8336d493c81d22228d0e6e2d66a4e34e1eea0552583f3e1298f4a747c8e88e88ffc2a"
            hex"f4d25ffdffea52daf1c5562aec929a3638428c03f80910f39521d494e23ceb464ed9ceea1e31be07c24daa8a5b40bcce"
            hex"16c48becf50d0f42a038290f3ce9c218c32907997b4770a5660f3c1ba8b093c339ae3d0528b64028307eef3c3e261e63"
            hex"a0fb2f833dbba6547ef9d9877cc16793f3a4352ed3fc370dbccb7743578cd5b23105e31114f38c2a2ddf7cb62b87c035"
            hex"259b1665e701129411a8f9d5a1d584f3eab4b9249e07abb04d0b81924548758b9c223b6ec42eb7715a7fe57b29550592"
            hex"337b33d161ff97f47ea2b0fcb933cf65b6ba1de02f6138aa31a7eb9ca3a286bb140df7a957663b241eb3d9422b40645d"
            hex"9203e3a7d838a9d7060b6685c636cc803654b39c717cdb7d901a3919ec896f18dbb810e900e11a1f8e98d49da532e367"
            hex"543cb8b8b5b222dd91cd3c91feec6c61221b246db9ee71e3fb9deb5dab91933f0c7e952193bdfdfff83091b4501761b0"
            hex"3f956a9fc1f89eda6e80de969ae39c582359731c0333b6b3e312e514ed9a07f6dd4a2b4deba7c9de16840ad60276628e"
            hex"40ba83ca1cf981f6efe9936736f7461c923c4323c09134d04ae88c3cc95d48b45600ff0fbf811aa7387ffc76dc403b49"
            hex"98f6558d530609fe4a0f4dfcf02398a5f7cc38e9509276b3b7d11b0a5d33aa31463899a17516d86b3fbdf75057d62544"
            hex"2903b42fc00b2630f64d90716ef1c514edfb9ee1d20846ad7b8349f28bfa62b5473b5ec98781947451ab227ec7a9c8b5"
            hex"81623c7edcf9fc137b65206b1af47bf109b6cd13ef72a25f9047bc378634c22745ce4453781b2883ff8bd05c9d9f8e18"
            hex"42a3b1b417810263419bc59588ad2b96888a89e1c25f732943b4c51d20c6e67ca123f137e3b3d887005b70ba5ed1ed14"
            hex"ee48c5e3cf6f87ce7e7e23e7810ba7a55189d575724f3751b2a01fd7d4e69f564e2745b354d51a08d441fae5b12c6732"
            hex"4f7cdc50cbd5503f53d5f0b3e68ae272aac9ce00911ab5b83031b389d632ce5e4f2d1401ede0c3fbdcd8f88a9426e692"
            hex"8b3bfe20380ad5742efea148249928dd5606fd27fc6c984a08f933cadfa4e92e15e950b4770673351e5d28bc3d40a747"
            hex"7eaddab23a1436e3ca89b6914452130adac662361e3c6ee66b37173c52bc018e54d95eab4c0c81615c22e0311d5470a0"
            hex"0d39f1f40d5431456db8a62ae3b3aa0900a9ccfd8e13efb0a40757050c7d9be45eb625fe27f18208f74acafce1ad2ef8"
            hex"8f6a9cfe65f3c04b4fe4a538715bde486d23ba7ae88aafba4d7882b93a8172f431c70d49661a1e7c90b5a97818f96125"
            hex"a406f6fe5687268fa1877aef853cb16385031937b28337c8b849a1158e849531f1f290ec3dda369f0dfac2f2be3088dd"
            hex"500e8ad5b43453030ff0629c7137603854963019addb9264e2502296e7a3c4a21b6577bc22d9271ef5c2e77cbefe2be9"
            hex"2c8fd6e8292b857605dd7580127c82e54ef6c77d4e3910e506d62258481891012878ea37c9a99f75c9edb0bb7db32195"
            hex"9a6a2a7acd34ad74ae4bb2e89b4d1365ae9d885741b47ef2e7c9c118b384bc70587e501138a356f2f3b190673b9b19ae"
            hex"213708716c46addd70f85fcd5c9db868eb38ef2effb36a4ad7c893eb11f56956210c7399cb7b548d42a4e627e2ead7a7"
            hex"a239bc88ac20cc0c0c15090e7939a8e3a6cc825e349c5136bcfba29288c5b3ad3f789c909078ffb4dca9a58f34f2b939"
            hex"6be45951ca383de2d18ea2aa66586ba7adda0a19e90b81df1dc32217716e62455c013ca9706862b2d5be70f66d674a5c"
            hex"4af6f54f353905386ca2d1fa0da9699fa7fdc3cd17e7f5b49486403480592798314d4306907033a7399c16a8ffc31269"
            hex"929cf2fe26c788cce839f5a8a24747d77bd712a041dff7fad6c96f3022465a65948ded6990a2a75b9707bcd50d7ff370"
            hex"24b85a6484b54c0ab0ad5ea4bfba87c834b5f21cd42976f89127496ec716343fe519596ed6a729f81adb07c5ffd7fbe5"
            hex"59ea2882ddcf75d6ecf17acaf6d70b5f6864050e5e57251a59b5fadb06bafcf89bf899cfbe0ff0c8ed81706ee41c4b51"
            hex"377ed9c38391c924615362298cb3cb2d64ab4b7a1673a65cd55bd26eb2ac6c3bdebfd48169d5dcd8863a441a59e4a607"
            hex"56dc0f7fb2f24a10633154b8363b8578bbfc27d3f4fb12d167804f9578673b6d012ce13145ccdffbad4e3a6438642011"
            hex"ef9f09da033cc3c9a628436707a512f2d010041e81bcb36b2601baf1caa2ce4ce65407c8dbd34338feaabdeaa67f9572"
            hex"31b95e43339762d127e38818954e45ffef94fed8082e73ae357d89de2c3e8b956d9a8f254080010de63234eda7ceaf2c"
            hex"41c9657cc33415f8f8b21823c2cad287b12506878fec7a1c342cc837f65a4fdefa7d5b9f34df7b6d416a86d646bed9ee"
            hex"7d6b67121b0229e0dd159f15e69fa3eee504fa6a5ab23e6daaeb3f748d85b3a3a74f187d18d1081fe85f8c0576b410b2"
            hex"95e6b13d6c71193658aa1f8073b3f9009f93d39a0bd25dc46c8eae2d6522f3e92c765626b769c29989438b3a858a4a5e"
            hex"8c2273f4d62b8b815200ee2c22745830c248d8b26ccd6fc770c53f16fe4bd5ae2bc046d1a864f7e2f0b4d77da1551c1b"
            hex"0f906454ca291f8dff160d6a3cae24435616a7a4f57b1e45d0f8d246629fc30e6a10ef21dabf2a7f973b1d60ebea49ad"
            hex"a97ce6441b90d05a5fd2cde65cd8c14e0efdbe34d9bb6660a377f645bad0474b8000a5afd8e47546b1df37c3b781e501"
            hex"80987bec58c4a4a4fd76462693e8799e7cb3fdb7791a22d3a343688e78b16787eff13e67bb5bef28eb543d14bfa37173"
            hex"58c7d8b81bd44cb8a20f29d7d6b29a335be4b0fa4225484094fe1a0a39167983e7a1d7279786f38cb9a301651becd85f"
            hex"ef342c8c7ef65fe92773bb8f47bf1c695d42db1ad3be31a6af3c6e1999e6d860eb5d400ec574dad8f25e5256f71db32a"
            hex"64ee53e44a7334a8b90b13d91419e0f8a0b3cbdc72f2ec3c351725aeca3a0988146d660512e93d10434c62445594831b"
            hex"77f84537c8797ad75c79de6ca7c22e16763cfdb9ee8100d571d6f7de46ba3e13acea785a4512ec49c17fd0ece0a4c782"
            hex"fb3feb201dfb71ceefaf6cd286f53f7860aab5c576f343228d5ccd2935b2d81156028c79d4d11c87c718c8130cf9544f"
            hex"333bbd83c1dbeb8bc35935ad13c40640fe889bd311c0a00433eaa32a9292ee701808a74bbc4e0f93da78f81ffe157a37"
            hex"4a1395df28ca616805838eb185994a50fb9c921729f9c7450bfcc6c3ac52d83eed3e98c4c8f95cfbee053a4be1ada99f"
            hex"f79ebbe2e1392cfa200c00558876e583ac57401a018589e049dd5f604b3f19dd98f1e8da4687c941f29891d86e479d4b"
            hex"168b6e2e15e991bb1a0c6482d634a39b7fb6a4e94b39b36afc7321cfffbfb09584d3d8df8a27c43d5c2d407d63039f60"
            hex"92c70a477dd0697588d64a39bbcd61df680f8b6241ed2961f9397fd6b0588ba327abd90c1a495ddb0c6a0002ec55e3a6"
            hex"a60a50465d7d879d81acbfcf2ad1cb009deb9efe9b0c7a97c397cc0e8493a756fa0873819b779864ce823e099be5dfcc"
            hex"fdada305d0b189a8d02410aed150e74c38c5ce2e10f03baf2c3da1189738f70fb2f6ea241abcf1066d6ae2cb49a34a2b"
            hex"4ce35ccfe4ff22ee8de30146ca976ce46ff0ab8ae707d8d760fda5e756777984ccabb7353ba993e9716cfed9cde767ff"
            hex"90c7085ca9ca4f569504b42750e1d2f2835c3e71659fb58454ba0a18f8bbd28b03619903f46075ed9813e03cb6bede2a"
            hex"bfb4e0676b6d74c93240a1baae3cd9c5ecdda3bc119576a7e5e40d55e816ae8f01eedfa292a7a56d9d6fad239efeb01e"
            hex"6155d359a85f4f25426be418bcdb4d3aaef0754f148df78d5f96ac0839af7363b3f71c54bb1d09c210fe0da13c232de8"
            hex"6715054a35ef648e1e4438b62fda6d4508c761c659134d8efcf1b5c0e091c2ebdce07ffd629e118ade0baf32908777b7"
            hex"e03aebb4d0561a4e6e65ccd448ce571e44aabf778cea20376bad7909e510c7537ef36caf1d2c028e4f4d3f362dc0149c"
            hex"c7634ad0b49fcaed9c6d48a4446f4df15ac58da7398b8a474c406b772d003bd7ace4204694e8903f3d48358c74feccc6"
            hex"dc2cbaedebb2c558d1675a0bea1b2703f19ea18ef0f59cb2c3bbf38380173bcb13aa2285c2d6b71e844b40d59a1fd774"
            hex"9a9c6b513f99f13bb8f1e6730c587b11666d79377e7d7239d133bb9a8d0932172295d9bde14dcd3f3f08c28e1a714f7f"
            hex"8a7bb48ff00e4a14e588c9d638e9c32d03c47b869c021e844dfc07ca118a229f44aa5691aaae6825d4b45ff2ed38005a"
            hex"915585b5511d0438d490128de44d676a5dfd5008876fa2b69f1e184567ea903bdb9c3d8ba6c60238c02cd15bcd881728"
            hex"4dd731b2b987fbc2e5d072060ffe48cd1bc961c6822a0b9494acaf8ed9f648cf4ce8e8fb10f547996b4940db28c6a01e"
            hex"7e10543d9c3fb94401ee5ccdc23b0383ec2b78f0d1fa3176be3a4441b11d7094696922b0a2477149a6deea8bbc31e3e5"
            hex"88e34e19b925b23edb09f172c00f74a4efaf9d9f5607e2473f8777cb71b404ea3cffb1879af61ae8bfdf28b895dda266"
            hex"68c69a88db964f6c8345dca883ff1e27950947820d23272811f011d145dc159f0f02ace751ff6ef202c5f93873e45950"
            hex"1807b524d34aca67213462c1de625b5cfdf3e358fb2cfae72d6d9fabfc3cd38fcf8cbcb22695b5ed70e519c2b6a60f43"
            hex"2d786524d578f173a93aa9322c3254adbad31c6ccfa7644711960cff5775ee6835f972853f9737cd46046410b289273e"
            hex"e272d77d0129ef07e745b05c719598b0b25f3980110f2eb0dc19f8bf36601571c79298d3fff386e381358e9581682884"
            hex"b5fe432b4952aaa50d8d3493e143085f131b3f5d11f45f6cb33ddbda4498d0f78ae4927623f916c2e8fa364a70c0bea0"
            hex"8d9fd03a011d2d9aad679986661422ba8a240443ecd11b24dab5cd9bbf46c9f868c419ddf2d784fc0b7fdf44bb7dbe90"
            hex"53926ad7e2a79933568b53f3004a92ca2908832d448a05ed5c15c20761b48395758c99705df8bcf005f39d0105ecc335"
            hex"cf94d3330e5ccfc1d0b5b185f726ac865cd2231626c97580c8b0be3b9ecb87758fd92df0f6eb0edc774b8b19bfc1f8b3"
            hex"f07ec607759c13c6b19c7290a814198f3509a0c566085b0d26151cbd2fff9f1b6403fbf0e5edf1a66f6e69555de5f175"
            hex"1471320bdd3b260356fdf403260d266741273f1b2f058374720761dab46f73af4eb247e746384a391742692a97c52a41"
            hex"b85536f9567d15e1f0fac49a016ec7966b6bed9056f187f22166ab21ffd38e8998042a81487193ce860665349b53753f"
            hex"ef1543e756ebce695547be9d48f53af7394dd45466a9e100198c85d882d9b48f33cb47858097c67dc1da3f06addabda1"
            hex"e07019fb88aea9cd67ef7d72a89ddfa3eac2dd7a5d781384a56e4ebe4b10f4c1277d3a6a917c86d2690a391878446034"
            hex"ac9bd7637ee4c0b71152887ae7694693a23636aed4c23170771673805f3378b8610b91de50cb5fdd6c50834f99142476"
            hex"a1c8ffe23187305bf9c3b3116a5723aaafa1b5c0523201e36667348339d591a8c2cf6542f1fc142af618b4501243dd98"
            hex"f8b6d8f9ef4ebf268c9030d01c96809ef2c62a2514a12ad1b596b22359e411e5aff8a5121e0675fb51ab7a8e23cdf4eb"
            hex"7ad4381275adbf993b6e0a7acddc32cafb2e849fc2becfce7885ed4b56e37fdd247f26ff996745604d64a414a3090e84"
            hex"4b5551c87ff4fedc8521ef39918ade35d5902a89b7a87f8403d6f65e163491db8dc180a4733dc2e5b101755ed56bf76d"
            hex"969bf2324ba945e62e2beba7f3a8c4d3b20a5cc2962e7705f6b1304d431734cebcdbdcf97950c96cd579461e1de01b5b"
            hex"13fff2060789ebd26d396de09204af4aa363f3ee74a416ce09fc253a12dcb8b236e0a3cab437ee83375a1760495e329b"
            hex"28e81ac420b1579f54f227d401de9a6f7d6e0ef13880ceb40481018571447663a07dda511406635229eae5f8cc3c9b75"
            hex"e3354f59d689dbf22b06a59167336bcf4157f9dd371f5607528fe690dc626fe4a8b8deed8c0cf7eb6bbc7440f3011cfc"
            hex"09503c1d564e651a994f3be2090810d4e199936d2f85aa43d62161700ce12084534ea7f8f1c6e4817d5d22be19ef2210"
            hex"8948e5988716371d118decc2dd80e70bbd06c2c66b2e1caae7e069220260558b4514cbcdf8c0b46e18e2ffafef42f041"
            hex"211a77252ba43901c5e7937aa01e918a883aa58c2c669abd1f81fc074d34ed2b75151b9b58e09078143d4a5b3903fbb2"
            hex"95c32c39198a72488edc7f7b4d3b58ecb483319a44f0455d5c29d0989e1d2b71f7680f7e1e1148e9f047245c8a418256"
            hex"cd9ed87228b36175f1fd02abd099f9e0b09f226f01060b015c26e19238efa29e59b3274bf31ebe86e621fb7d21ac7edf"
            hex"74720e335c203390016c1fdbd19ebed8a12264225949e885c8d86c1d9d9be8e7b280bdfd58cac12da846533c09b70863"
            hex"435a5d0e616c4e1192f5257fa76619d6a531eabb7ba17ef4145ff1a9256103a8abfe656d85fde6641db2e12f9decd5dc"
            hex"91de64f789a32487bfef55caba67c1063b762698ecb93721a14ced9d5a46e2f20d4df89e11d72f4ed22fc56640c2497f"
            hex"a50d234e772454db8edf8bb06464aa369fee710fae3e1c467604d3ff4f6c24a784f05d904dbbbb80dea79d2d41a09e4e"
            hex"69f8e5eee2fe763b5e36a763a5ba9b953227f3d7064f21d003271d66fa34dbab499e1d3724719a16e1590ba83b98d6f4"
            hex"c475cbc572808b34a8c52ed8682219e6463099f2da63c26e9cfc9f37287cea50db4b8b0406c7bc97288f96145e0b61e7"
            hex"43dd33382daa98bff13bde7841e3203e69add8ec067b9aa49f1574307939bf05a4df00a565a40b982d4ce7f377f9621a"
            hex"cc4bddcb27de51a58bb2783f3c1f5d9bb9222eccd2ce895664958acf2b770834a33875fd4681b93ef98233d6be34f448"
            hex"2f961efe95dc7c482dd26c414393db8a1aac02557058c70ff69cb8f28ed8b0f26ab55fc95f4a18b605bf713788655381"
            hex"c0ff3591791c0650f0091d882c0e55760252db9721f977c5805558c9e9d34a2857570875bd69952d81e1e4558e9f0c14"
            hex"6660521d48ef9628e20f238718cd0c21732befe9f535691b94c90cc3256efa34522938c36b0f2c07e5566f89b5925376"
            hex"0d919c6803f7932119b71c0735acc3f97115d4687d34be238abca4d32d3784bb31ff35b6f7a0d0ba1d1929bd6f84fd00"
            hex"9f049c26300f48b5c6dccb87def5645441b622d1c0fe31beb7574c58d07435ac0012b072fca14ad9bc46152a8d4af8a0"
            hex"071fab26871ba1bbc2cd975aa98c5a258c3276375c4783b173a0e171b7faebd01c50ab24696db746c9902c65dcb2d18f"
            hex"a3184b4a4bf766a506a2a01c19a84690ed331686229a96ca4d02df065f70f7a521bbb8765c02de034e010fbbf276790c"
            hex"dcbb41cc165fe0c0f5bc3cc0cbdc5712148a24eb8b971b6b3e65f2d4a40d48a8625b089de2bd1ee9dc7856c32ec59e65"
            hex"ad18cd41d2d82c25b71b7228c6f15480448d98ef197347e5f178f8d2903c15d911ab65b42725d3e2c5ae29d2811bc426"
            hex"ebccb8ccc16b7a1d41dd5b4d0320c10d180781beacaa024289404d3fb6d10da070d55642528920f20798352f43c98202"
            hex"44811752850fe0cc68022941de9b0f1814f02b4138829a78c84fda9fea048da8596fc5bd1343489d61c137b772a66d4f"
            hex"a0374d0504ef44dd8e811078a154b6f3f632d362c376e272526a3b46b8af88b3ee71c43a6ac502425251e16d7ccf0ffb"
            hex"32964a0ac9788d4515053a0453bdc772582aebd95706abb2b2fc7d5ba58c2cbc2a1b1fc19db261578d0a0bc051eb7ddf"
            hex"88130bb16f0836d04b632a4285ccd34a5404cf466a321ada477dad6d4b859e0868ed1f5220052a55e78a8638caecca71"
            hex"8936919ffc946c8e042066920886c33a55d65104dbe797629e23c8b98a7723e3bd3f51d17fed864ce4d4e0fcff4d873b"
            hex"0b7bc6b0ceb8872efc410663547ba39ecedc361c1f5f0bbe39c236760db45e7505ebcfd85e7979c017beee04463136bd"
            hex"1e91bbd7b321b4eefef506a3e8e77a80ed55a45a97c9d09a4ba4af71eebf3ecd87203579b647de91f31f66610d328266"
            hex"773fb5fdbc257043b7a990a3fb5c75fed2b92092c8c4c63a2d1e98400af6a3add450ed115031a4f7a59a57664f68ba58"
            hex"58156c9da81a06beca45f2e8cc40d5f413df6e4673dc57f57cefcea7e9b74a7dbdd0d4126b2ce4db1f1e7c5a0aca6f59"
            hex"953d0676c52dc017b8dc1a965980a8b34b60b9680aa874fe6afa5cfcae48145a89957a3705096483a42760f5d3cd8486"
            hex"34aa80a7189fce93e82f3bc2e18ee905e02de800bb5fd58f8618a3497dd74febe184da711df1cd8e08727da03ca4c851"
            hex"b2ef71331bd613e31f9e3f21b4e2b368b3a309fd0a777abea8d9d1840dda45d86c6c456afccaf1b6f0149e355ceb1791"
            hex"fc60d0147a7045afe67fa81a5793d09d863bc223f71af720c00a8c29dc8fd001";
        pair = abi.encodePacked(uint8(0), pk0, sig0, uint8(2), pk2, sig1);
    }
}
