// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {VectorReader as R} from "../lib/VectorReader.sol";
import {GlauxEncoder} from "../lib/GlauxEncoder.sol";
import {TrailKit} from "../base/TrailKit.sol";
import {PQ_SCHEME_SLOT, PQ_SCHEME_HASH_SLOT, INIT_POLICY_SLOT} from "../../src/lib/GlauxConstants.sol";

/// @notice SEC-05 parity with the machine vectors: the GlauxEntry rows n2-segment-trailing and
/// n2-segment-trailing-commitment on an ANCHORED account, and the PQ birth row n2-segment-trailing on an absent
/// account, replayed byte for byte on GlauxEntry; each with the companion vector that differs only by the bytes inside
/// birthLen as control.
/// @dev Spec §5.8 (exact consumption before H.c == c for anchored and absent states, and exact consumption inside
/// birthLen before creation checks).
/// The replayed rows are selected in the machine file listed in the MANIFEST. The file SHA-256 and each row id are
/// checked. The pre-world is rebuilt at the base addresses using the clone of c = calldata[0:32], its balance and its
/// eight storage slots (spec §5.4; v0.6.0 adds INIT_POLICY_SLOT).
contract GlauxEntrySec05VectorsTest is TrailKit {
    string private constant VECTORS = "test/vectors/";
    string private constant MANIFEST = "test/vectors/MANIFEST.json";

    string private constant ID_TRAILING = "machine-tx/a-entry/pos-anchored/mut/calldata/n2-segment-trailing";
    string private constant ID_TRAILING_COMMITMENT =
        "machine-tx/a-entry/pos-anchored/mut/calldata/n2-segment-trailing-commitment";
    string private constant ID_WITH_SEGMENT = "machine-tx/a-entry/pos-anchored/mut/calldata/pos-with-segment";
    string private constant ID_ANCHORED_COMMITMENT =
        "machine-tx/a-entry/pos-anchored/mut/calldata/n1-anchored-commitment";
    string private constant ID_PQ_TRAILING = "machine-tx/a-entry/pqproof/pos-birth/mut/calldata/n2-segment-trailing";
    string private constant ID_PQ_BIRTH = "machine-tx/a-entry/pqproof/pos-birth";

    /// @dev One machine vector, read and ready to replay.
    struct VecCase {
        string id;
        string v;
        bytes data;
        address sender;
        uint256 value;
        uint256 gas;
        bytes32 c;
        address acct;
        bool present;
    }

    function setUp() public override {
        super.setUp();
        installEntry();
    }

    // =========================================================================================================
    // tests
    // =========================================================================================================

    /// @notice Parity for n2-segment-trailing (spec §5.8):
    /// on the ANCHORED account the own segment with one byte inside birthLen is BadEncoding, as the vector says, and
    /// the post-state is the vector's. Control: removing that byte gives exactly the calldata of pos-with-segment,
    /// which returns abi.encode(acct).
    function test_SEC05_vectorParity_anchoredSegmentTrailing() public {
        (VecCase memory x, VecCase memory y) = _loadPair(ID_TRAILING, 41, ID_WITH_SEGMENT, 39);
        _applyPre(x);
        assertTrue(x.present, "precondition: the vector account exists");
        assertTrue((stateOf(x.acct) & ANCHORED) != 0, "precondition: the vector account is ANCHORED");
        (bool ok, bytes memory ret) = _run(x);
        _checkExpected(x, ok, ret);
        assertEq(R.readString(x.v, ".expected.error"), "BadEncoding", "vector error");
        assertEq(ret, errBadEncoding(), "SEC-05: BadEncoding");

        assertEq(_strip(x.data, 1), y.data, "control: the vectors differ by more than the trailing byte");
        _applyPre(y);
        (ok, ret) = _run(y);
        _checkExpected(y, ok, ret);
        assertEq(ret, abi.encode(x.acct), "control: exact segment on ANCHORED returns abi.encode(acct)");
    }

    /// @notice Parity for n2-segment-trailing-commitment: on the ANCHORED account the segment of another birth (H.c != c)
    /// with 32 bytes inside birthLen is BadEncoding, not BadConfig. Control: removing the 32 bytes gives exactly the calldata of
    /// n1-anchored-commitment, which is BadConfig (spec §5.8: exact consumption before H.c).
    function test_SEC05_vectorParity_anchoredSegmentTrailingCommitment() public {
        (VecCase memory x, VecCase memory y) = _loadPair(ID_TRAILING_COMMITMENT, 42, ID_ANCHORED_COMMITMENT, 40);
        _applyPre(x);
        assertTrue(x.present, "precondition: the vector account exists");
        assertTrue((stateOf(x.acct) & ANCHORED) != 0, "precondition: the vector account is ANCHORED");
        (bool ok, bytes memory ret) = _run(x);
        _checkExpected(x, ok, ret);
        assertEq(R.readString(x.v, ".expected.error"), "BadEncoding", "vector error");
        assertEq(ret, errBadEncoding(), "SEC-05: BadEncoding before BadConfig");

        assertEq(_strip(x.data, 32), y.data, "control: the vectors differ by more than the 32 trailing bytes");
        _applyPre(y);
        (ok, ret) = _run(y);
        _checkExpected(y, ok, ret);
        assertEq(ret, errBadConfig(), "control: BadConfig without the trailing bytes");
    }

    /// @notice Parity on the absent account with m = 1, n2-segment-trailing of the PQ birth group (spec
    /// §5.8): one byte inside birthLen
    /// after the BirthPqProofs is BadEncoding, Nick is never called and the account stays absent. The control is
    /// byte-level only: removing the byte gives exactly the calldata of pos-birth (its success needs the SLH
    /// verifier, so it is not replayed here).
    function test_SEC05_vectorParity_absentPqBirthSegmentTrailing() public {
        (VecCase memory x, VecCase memory y) = _loadPair(ID_PQ_TRAILING, 45, ID_PQ_BIRTH, 44);
        _applyPre(x);
        assertFalse(x.present, "precondition: the vector account is absent");
        (bool ok, bytes memory ret) = _run(x);
        _checkExpected(x, ok, ret);
        assertEq(R.readString(x.v, ".expected.error"), "BadEncoding", "vector error");
        assertEq(ret, errBadEncoding(), "SEC-05: BadEncoding on the absent account");
        assertEq(x.acct.code.length, 0, "account created");

        assertEq(_strip(x.data, 1), y.data, "control: the vectors differ by more than the trailing byte");
    }

    // =========================================================================================================
    // vector access
    // =========================================================================================================

    string private constant MACHINE_FILE = "machine/machine-tx-1.json";

    function _loadPair(string memory first, uint256 i, string memory second, uint256 j)
        private
        view
        returns (VecCase memory x, VecCase memory y)
    {
        string memory doc = _readMachineFile();
        (uint256[] memory starts, uint256[] memory ends) = R.splitArray(doc, "vectors");
        assertLt(i, starts.length, "first vector index");
        assertLt(j, starts.length, "second vector index");
        x = _load(first, R.slice(doc, starts[i], ends[i]));
        y = _load(second, R.slice(doc, starts[j], ends[j]));
    }

    function _readMachineFile() private view returns (string memory doc) {
        string memory manifest = vm.readFile(MANIFEST);
        uint256 n = R.objectArrayLength(manifest, ".files");
        bytes32 checksum;
        bool found;
        for (uint256 i = 0; i < n; i++) {
            string memory p = R.index(".files", i);
            if (!_eq(R.readString(manifest, R.child(p, "path")), MACHINE_FILE)) continue;
            assertFalse(found, "duplicate machine file in manifest");
            assertEq(R.readString(manifest, R.child(p, "op")), "machine.tx", "manifest op");
            checksum = R.readBytes32(manifest, R.child(p, "sha256"));
            found = true;
        }
        assertTrue(found, "machine file missing from manifest");
        bytes memory raw = vm.readFileBinary(string.concat(VECTORS, MACHINE_FILE));
        assertEq(sha256(raw), checksum, "machine file SHA-256 mismatch");
        doc = string(raw);
        assertEq(R.readString(doc, ".op"), "machine.tx", "machine file op");
    }

    function _load(string memory id, string memory vector) private view returns (VecCase memory x) {
        x.id = id;
        x.v = vector;
        assertEq(R.readId(vector, ".id"), id, "machine vector id at pinned row");
        assertEq(R.readString(x.v, ".op"), "machine.tx", "vector op");
        x.data = R.readBytes(x.v, ".calldata");
        assertGe(x.data.length, 34, "vector calldata shorter than the Entry head");
        assertEq(R.readAddress(x.v, ".ctx.action.to"), ENTRY_ADDR, "the vector does not call GlauxEntry");
        assertEq(R.readAddress(x.v, ".pre.world.components.impl"), IMPL_ADDR, "vector impl address");
        assertEq(R.readAddress(x.v, ".pre.world.components.entry"), ENTRY_ADDR, "vector entry address");
        assertEq(R.readAddress(x.v, ".pre.world.components.p256Soft"), P256_SOFT_ADDR, "vector p256Soft address");
        assertEq(R.readAddress(x.v, ".pre.world.components.slhVerifier"), SLH_VERIFIER_ADDR, "vector slh address");
        x.sender = R.readAddress(x.v, ".ctx.action.sender");
        x.value = R.readUint(x.v, ".ctx.action.value", 256);
        x.gas = R.readUint(x.v, ".ctx.action.gas", 64);
        x.c = bytes32(x.data);
        x.acct = cloneAddress(x.c);
    }

    // =========================================================================================================
    // replay
    // =========================================================================================================

    /// @dev Block context, the sender's balance and the account of c. Idempotent: a second vector of the same group
    /// reuses the clone already created.
    function _applyPre(VecCase memory x) private {
        vm.chainId(R.readUint(x.v, ".ctx.context.chainId", 64));
        vm.roll(R.readUint(x.v, ".ctx.context.number", 64));
        vm.warp(R.readUint(x.v, ".ctx.context.timestamp", 64));
        string[] memory keys = vm.parseJsonKeys(x.v, ".pre.world.accounts");
        x.present = false;
        for (uint256 i = 0; i < keys.length; i++) {
            string memory p = string.concat(".pre.world.accounts.", keys[i]);
            address a = vm.parseAddress(keys[i]);
            if (a == x.sender) vm.deal(a, R.readUint(x.v, R.child(p, "balance"), 256));
            if (!_eq(R.readString(x.v, R.child(p, "kind")), "glaux_account")) continue;
            assertEq(a, x.acct, "the vector account is not create2Address(c)");
            x.present = _setAccount(x, p);
        }
        if (!x.present) assertEq(x.acct.code.length, 0, "account code present in an absent pre-world");
    }

    function _setAccount(VecCase memory x, string memory p) private returns (bool present) {
        uint256 size = R.readUint(x.v, R.child(p, "codeSize"), 64);
        present = size != 0;
        if (present) {
            bytes memory runtime = cloneRuntime(IMPL_ADDR);
            assertEq(size, runtime.length, "vector account code size");
            assertEq(R.readBytes32(x.v, R.child(p, "codeHash")), keccak256(runtime), "vector account code hash");
            if (x.acct.code.length == 0) createClone(x.c);
        }
        vm.deal(x.acct, R.readUint(x.v, R.child(p, "balance"), 256));
        string memory sp = R.child(p, "storage");
        string[] memory slots = vm.parseJsonKeys(x.v, sp);
        for (uint256 j = 0; j < slots.length; j++) {
            bytes32 slot = vm.parseBytes32(slots[j]);
            assertTrue(_isAccountSlot(slot), "vector storage slot outside the eight account slots");
            vm.store(x.acct, slot, bytes32(R.readUint(x.v, R.child(sp, slots[j]), 256)));
        }
    }

    function _run(VecCase memory x) private returns (bool ok, bytes memory ret) {
        uint256 senderBalance = x.sender.balance;
        uint256 entryBalance = ENTRY_ADDR.balance;

        vm.recordLogs();
        startDiff();
        vm.prank(x.sender);
        (ok, ret) = ENTRY_ADDR.call{value: x.value, gas: x.gas}(x.data);
        Vm.AccountAccess[] memory accesses = stopDiff();

        assertNoLogs(vm.getRecordedLogs());
        assertEq(x.sender.balance, senderBalance, "vector sender balance changed");
        assertEq(ENTRY_ADDR.balance, entryBalance, "vector Entry balance changed");
        if (!ok) assertEntryRejectedTrace(accesses, x.acct);
    }

    /// @dev Status, returndata and the post-state of the account as the vector states them.
    function _checkExpected(VecCase memory x, bool ok, bytes memory ret) private view {
        string memory status = R.readString(x.v, ".expected.status");
        assertTrue(_eq(status, "success") || _eq(status, "revert"), "vector status");
        assertEq(ok, _eq(status, "success"), string.concat(x.id, ": status differs from the vector"));
        assertEq(ret, R.readBytes(x.v, ".expected.returndata"), string.concat(x.id, ": returndata differs"));
        string[] memory keys = vm.parseJsonKeys(x.v, ".expected.post.accounts");
        bool seen;
        for (uint256 i = 0; i < keys.length; i++) {
            string memory p = string.concat(".expected.post.accounts.", keys[i]);
            if (!_eq(R.readString(x.v, R.child(p, "kind")), "glaux_account")) continue;
            assertEq(vm.parseAddress(keys[i]), x.acct, "post: the vector account is not create2Address(c)");
            seen = true;
            _checkPostAccount(x, p);
        }
        if (!seen) {
            assertAbsentAccount(x.acct);
            assertEq(x.acct.balance, 0, "post: absent account balance");
        }
    }

    function _checkPostAccount(VecCase memory x, string memory p) private view {
        assertEq(x.acct.code.length, R.readUint(x.v, R.child(p, "codeSize"), 64), "post: code size");
        assertEq(x.acct.codehash, R.readBytes32(x.v, R.child(p, "codeHash")), "post: code hash");
        assertEq(x.acct.balance, R.readUint(x.v, R.child(p, "balance"), 256), "post: balance");
        string memory sp = R.child(p, "storage");
        string[] memory slots = vm.parseJsonKeys(x.v, sp);
        for (uint256 j = 0; j < slots.length; j++) {
            bytes32 slot = vm.parseBytes32(slots[j]);
            assertTrue(_isAccountSlot(slot), "post storage slot outside the eight account slots");
            uint256 got = uint256(vm.load(x.acct, slot));
            assertEq(got, R.readUint(x.v, R.child(sp, slots[j]), 256), "post: storage slot");
        }
    }

    // =========================================================================================================
    // helpers
    // =========================================================================================================

    /// @dev The Entry calldata without its last `k` bytes inside birthLen: birthLen lowered by k. The vector must have
    /// no accountCallData (34 + birthLen == calldatasize).
    function _strip(bytes memory data, uint256 k) private pure returns (bytes memory out) {
        uint256 birthLen = (uint256(uint8(data[32])) << 8) | uint256(uint8(data[33]));
        assertEq(data.length, 34 + birthLen, "the vector has accountCallData");
        assertLe(k, birthLen, "strip longer than the segment");
        out = GlauxEncoder.prefix(data, data.length - k);
        out[32] = bytes1(uint8((birthLen - k) >> 8));
        out[33] = bytes1(uint8(birthLen - k));
    }

    function _isAccountSlot(bytes32 slot) private pure returns (bool) {
        uint256 s = uint256(slot);
        return s == STATE_SLOT || s == PQ_ROOT_SLOT || s == MODULE_SLOT || s == MODULE_HASH_SLOT || s == PUBLISHED_SLOT
            || s == PQ_SCHEME_SLOT || s == PQ_SCHEME_HASH_SLOT || s == INIT_POLICY_SLOT;
    }

    function _eq(string memory a, string memory b) private pure returns (bool) {
        return keccak256(bytes(a)) == keccak256(bytes(b));
    }
}
