// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {ENTRYPOINT} from "../../src/lib/GlauxConstants.sol";
import {ESig, GlauxEncoder, GlauxRef} from "../lib/GlauxEncoder.sol";
import {CurveSigner} from "../spend/CurveSigner.sol";
import {BBirth} from "../base/BirthKit.sol";
import {ChainCode} from "../base/ChainCode.sol";
import {WorldStateReader} from "../base/WorldStateReader.sol";
import {WorldActionRunner} from "../base/WorldActionRunner.sol";
import {WorldSwap} from "../base/WorldSwap.sol";

/// @notice The real birth of a glaux account as a world journal action, and the domain and context helpers that a
/// spend or configuration test needs to journal births in both worlds.
/// @dev A birth is one ordinary ACTION_CALL from `sender` to GlauxEntry with the Entry calldata
/// c(32) || birthLen(2) || BirthSegment and no accountCallData (spec §5.8, line 1227). It is applied with
/// WorldSwap.applyAction in each world that needs the account and is recreated by the replay of that world's
/// journal; no account slot is ever copied into the EVM. The oracle of a successful birth is the factory return
/// abi.encode(acct) (spec §5.8, line 1322) and exactly one Configured event of the account (spec §5.8, step 8,
/// lines 1267 and 1303). Only births with m = 0 are built here: a birth with fingerprints waits for
/// the post-quantum proof format. An internal library: every function runs in the frame of the test contract.
/// Every value below is written from the spec text; the qualification cross-checks it with the shared test base.
library WorldBirth {
    Vm private constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    // ---------------------------------------------------------------------------------------------------------------
    // Addresses (the fixed addresses of the shared test base)
    // ---------------------------------------------------------------------------------------------------------------

    /// @notice Nick's deployment proxy (spec §5.1, line 924).
    address internal constant NICK = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
    /// @notice GlauxAccount, the implementation of every clone.
    address internal constant IMPL = address(uint160(0xA001));
    /// @notice GlauxEntry. Place it with deployCodeTo(ENTRY_ARTIFACT, abi.encode(IMPL), ENTRY) before begin.
    address internal constant ENTRY = address(uint160(0xA002));
    /// @notice Artifact of GlauxEntry, reached by name only.
    string internal constant ENTRY_ARTIFACT = "GlauxEntry.sol:GlauxEntry";

    // ---------------------------------------------------------------------------------------------------------------
    // Account slots and state bits (spec §5.3 line 989, §5.4 lines 1015-1026 and 1057-1059)
    // ---------------------------------------------------------------------------------------------------------------

    bytes32 internal constant STATE_SLOT = bytes32(uint256(keccak256("glaux.account.state")) - 1);
    bytes32 internal constant PQ_ROOT_SLOT = bytes32(uint256(keccak256("glaux.account.pqRoot")) - 1);
    bytes32 internal constant MODULE_SLOT = bytes32(uint256(keccak256("glaux.account.module")) - 1);
    bytes32 internal constant MODULE_HASH_SLOT = bytes32(uint256(keccak256("glaux.account.moduleHash")) - 1);
    uint256 internal constant ROTATED = 1 << 58;
    uint256 internal constant ANCHORED = 1 << 60;
    uint256 internal constant LOW64 = 2 ** 64 - 1;

    // ---------------------------------------------------------------------------------------------------------------
    // Domains of the birth (spec §5.7 line 1174, §5.8 lines 1244-1246 and 1303)
    // ---------------------------------------------------------------------------------------------------------------

    bytes32 internal constant BIRTH_TYPEHASH = keccak256("GlauxBirth(bytes32 config,uint8 index,bytes32 subject)");
    bytes32 internal constant CONFIGURED_TOPIC = keccak256("Configured(uint8,bytes32[4],uint32,bytes32[4],bytes32)");

    // ---------------------------------------------------------------------------------------------------------------
    // Clone recipe (spec §5.1, line 918)
    // ---------------------------------------------------------------------------------------------------------------

    bytes internal constant CLONE_CONSTRUCTOR = hex"3d603480600a3d3981f3";
    bytes internal constant CLONE_HEAD = hex"3615603257363d3d373d3d3d363d73";
    bytes internal constant CLONE_TAIL = hex"5af43d82803e903d91603057fd5bf35b00";

    // ---------------------------------------------------------------------------------------------------------------
    // Gas of the actions (the oracle never models gas; these are limits only)
    // ---------------------------------------------------------------------------------------------------------------

    /// @notice Gas limit of a birth action: four software P-256 verifications fit with a wide margin.
    uint64 internal constant BIRTH_GAS = 10_000_000;
    /// @notice Gas limit of callAction.
    uint64 internal constant CALL_GAS = 5_000_000;

    // ---------------------------------------------------------------------------------------------------------------
    // Types
    // ---------------------------------------------------------------------------------------------------------------

    /// @notice One birth with m = 0, ready to journal.
    /// @dev `account` = create2(NICK, c, keccak256(cloneInitCode(IMPL))). `data` is the Entry calldata of the birth
    /// with no accountCallData. `slotHashes[j]` is zero for j >= n. The opening fields are those of the Configured
    /// event that the birth emits.
    struct Birth {
        address entry;
        address account;
        bytes32 c;
        bytes segment;
        bytes data;
        uint8 n;
        bytes32[4] slotHashes;
        uint32 pqEpoch;
        bytes32[4] keyIds;
        bytes32 salt;
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Building a birth
    // ---------------------------------------------------------------------------------------------------------------

    /// @notice The birth of the shared birth kit. `kitEntryCalldata` must be the kit's entryCalldata(b.c,
    /// b.segment, ""): the action sends exactly those bytes.
    /// @dev Reverts when the bytes are not the no-tail Entry calldata of b, or when b.acct is not create2(b.c).
    function fromKit(BBirth memory b, bytes memory kitEntryCalldata) internal pure returns (Birth memory w) {
        require(
            keccak256(kitEntryCalldata) == keccak256(entryData(b.c, b.segment)),
            "WorldBirth: not the Entry calldata of this birth without accountCallData"
        );
        require(b.acct == accountOf(b.c), "WorldBirth: the account is not create2(c)");
        w.entry = ENTRY;
        w.account = b.acct;
        w.c = b.c;
        w.segment = bytes.concat(b.segment);
        w.data = bytes.concat(kitEntryCalldata);
        w.n = b.h.n;
        for (uint256 j = 0; j < b.h.n && j < 4; j++) {
            w.slotHashes[j] = b.h.slotHashes[j];
        }
        w.pqEpoch = b.h.pqEpoch;
        for (uint256 j = 0; j < 4; j++) {
            w.keyIds[j] = b.h.keyIds[j];
        }
        w.salt = b.h.salt;
    }

    /// @notice A valid birth with m = 0 of the curve keys `sks` of `kinds` in slots 0..n-1, signed with CurveSigner
    /// (low s, WebAuthn with UP and UV): salt 0, pqEpoch 0, zero PQ vector (spec §5.8, lines 1218-1221).
    /// @dev For the curve spend and configuration tests: their account model with the same keys, salt 0 and no
    /// reserve has the same c and address. The key material must be distinct (Duplicate at step 5 otherwise).
    function fromCurveKeys(uint8 n, uint8[4] memory kinds, uint256[4] memory sks)
        internal
        pure
        returns (Birth memory w)
    {
        require(n == 3 || n == 4, "WorldBirth: n must be 3 or 4");
        bytes[4] memory keys;
        for (uint256 j = 0; j < n; j++) {
            keys[j] = CurveSigner.keyOf(kinds[j], sks[j]);
            w.slotHashes[j] = keccak256(abi.encodePacked(kinds[j], keys[j]));
        }
        w.n = n;
        w.c = commitmentOf(w);
        w.account = accountOf(w.c);
        w.entry = ENTRY;
        bytes memory seg = hashOpening(w);
        for (uint256 j = 0; j < n; j++) {
            bytes memory sig =
                GlauxEncoder.curveSig(signBirth(kinds[j], sks[j], w.account, w.c, uint8(j), w.slotHashes[j]));
            seg = abi.encodePacked(seg, kinds[j], keys[j], sig);
        }
        w.segment = seg;
        w.data = entryData(w.c, seg);
    }

    /// @notice A deep copy of `b` with another BirthSegment and its Entry calldata; c and the account stay.
    /// @dev For births of the same account with different proof bytes in the two worlds, or for a rejected segment.
    function withSegment(Birth memory b, bytes memory segment) internal pure returns (Birth memory w) {
        w = abi.decode(abi.encode(b), (Birth));
        w.segment = bytes.concat(segment);
        w.data = entryData(w.c, segment);
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Formulas
    // ---------------------------------------------------------------------------------------------------------------

    /// @notice Entry calldata without accountCallData: c(32) || birthLen(2) || segment (spec §5.8, line 1227).
    function entryData(bytes32 c, bytes memory segment) internal pure returns (bytes memory) {
        require(segment.length <= type(uint16).max, "WorldBirth: segment longer than 65535");
        return abi.encodePacked(c, uint16(segment.length), segment);
    }

    /// @notice HashOpening: n(1) || slotHash x n || pqEpoch(4) || keyId x 4 || salt(32) (spec §5.6, line 1098).
    function hashOpening(Birth memory b) internal pure returns (bytes memory out) {
        out = abi.encodePacked(b.n);
        for (uint256 j = 0; j < b.n; j++) {
            out = abi.encodePacked(out, b.slotHashes[j]);
        }
        out = abi.encodePacked(out, b.pqEpoch, b.keyIds[0], b.keyIds[1], b.keyIds[2], b.keyIds[3], b.salt);
    }

    /// @notice c of the opening of `b` (spec §5.3, lines 968-973).
    function commitmentOf(Birth memory b) internal pure returns (bytes32) {
        return GlauxRef.commitC(b.n, b.slotHashes, GlauxRef.commitX(GlauxRef.pqRoot(b.pqEpoch, b.keyIds), b.salt));
    }

    /// @notice The clone address of c: create2(NICK, c, keccak256(cloneInitCode(IMPL))) (spec §5.1, line 924).
    function accountOf(bytes32 c) internal pure returns (address) {
        bytes memory init = abi.encodePacked(CLONE_CONSTRUCTOR, CLONE_HEAD, IMPL, CLONE_TAIL);
        return GlauxRef.create2(NICK, c, keccak256(init));
    }

    /// @notice The 52-byte clone runtime of IMPL.
    function cloneRuntime() internal pure returns (bytes memory) {
        return abi.encodePacked(CLONE_HEAD, IMPL, CLONE_TAIL);
    }

    /// @notice Birth digest of slot j: keccak256(0x19 || 0x00 || account || keccak256(abi.encode(BIRTH_TYPEHASH, c,
    /// uint8 j, subject))), no chainId and no expiry (spec §5.7, lines 1161 and 1174; §5.8, lines 1244-1246).
    function birthDigest(address account, bytes32 c, uint8 j, bytes32 subject) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes1(0x19), bytes1(0x00), account, birthStructHash(c, j, subject)));
    }

    /// @notice keccak256(abi.encode(BIRTH_TYPEHASH, c, uint8 j, subject)): wrapped for kinds 1 to 3, the readable
    /// EIP-712 struct of a kind 4 seat.
    function birthStructHash(bytes32 c, uint8 j, bytes32 subject) internal pure returns (bytes32) {
        return keccak256(abi.encode(BIRTH_TYPEHASH, c, j, subject));
    }

    /// @notice The birth proof signature of seat j by key `sk` of `kind` for `account`: kinds 1 to 3 sign
    /// birthDigest, kind 4 signs the readable birth struct under the EIP-712 domain of `account`.
    function signBirth(uint8 kind, uint256 sk, address account, bytes32 c, uint8 j, bytes32 subject)
        internal
        pure
        returns (ESig memory)
    {
        if (kind == CurveSigner.KIND_SECP256K1_EIP712) {
            return CurveSigner.signTyped(sk, account, birthStructHash(c, j, subject));
        }
        return CurveSigner.sign(kind, sk, account, birthDigest(account, c, j, subject));
    }

    /// @notice The state word after a birth: withCommitment(ANCHORED, c) = ANCHORED | ROTATED | high192(c), both
    /// counters zero (spec §5.4, lines 1035 and 1047).
    function bornWord(bytes32 c) internal pure returns (uint256) {
        return ANCHORED | ROTATED | (uint256(c) & ~LOW64);
    }

    /// @notice The Configured event of the birth: emitter the account, one topic, data abi.encode(n, slotHashes padded
    /// to 4, pqEpoch, keyIds, salt) (spec §5.8, line 1303).
    function configuredLog(Birth memory b) internal pure returns (Vm.Log memory) {
        bytes32[] memory topics = new bytes32[](1);
        topics[0] = CONFIGURED_TOPIC;
        bytes32[4] memory sh;
        for (uint256 j = 0; j < b.n && j < 4; j++) {
            sh[j] = b.slotHashes[j];
        }
        return VmSafe.Log(topics, abi.encode(b.n, sh, b.pqEpoch, b.keyIds, b.salt), b.account);
    }

    function discoverLog(address account, bytes32 slotHash) internal pure returns (Vm.Log memory) {
        bytes32[] memory topics = new bytes32[](2);
        topics[0] = keccak256("Discover(bytes32)");
        topics[1] = slotHash;
        return VmSafe.Log(topics, "", account);
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Actions
    // ---------------------------------------------------------------------------------------------------------------

    /// @notice The birth action: ACTION_CALL from `sender` (tx.origin `origin`) to b.entry with value 0, gas
    /// BIRTH_GAS and data b.data. Oracle: success, returndata abi.encode(b.account), Configured plus n Discover events,
    /// no unmodelled word, no projection check (set one with expectPost).
    function birthAction(Birth memory b, WorldActionRunner.Context memory ctx, address sender, address origin)
        internal
        pure
        returns (WorldActionRunner.Action memory a)
    {
        a = _baseAction(ctx, sender, origin, b.entry, 0, b.data, BIRTH_GAS);
        Vm.Log[] memory events = new Vm.Log[](1 + b.n);
        events[0] = configuredLog(b);
        for (uint256 j = 0; j < b.n; j++) {
            events[1 + j] = discoverLog(b.account, b.slotHashes[j]);
        }
        expectOutcome(a, true, abi.encode(b.account), events);
    }

    /// @notice The same call as birthAction, with the oracle of a refused birth: revert with exactly `err`, no event.
    function rejectedBirthAction(
        Birth memory b,
        WorldActionRunner.Context memory ctx,
        address sender,
        address origin,
        bytes memory err
    ) internal pure returns (WorldActionRunner.Action memory a) {
        a = _baseAction(ctx, sender, origin, b.entry, 0, b.data, BIRTH_GAS);
        expectOutcome(a, false, err, new Vm.Log[](0));
    }

    /// @notice A plain ACTION_CALL with gas CALL_GAS. Oracle: success, empty returndata, no event, no projection.
    function callAction(
        WorldActionRunner.Context memory ctx,
        address sender,
        address origin,
        address to,
        uint256 value,
        bytes memory data
    ) internal pure returns (WorldActionRunner.Action memory a) {
        a = _baseAction(ctx, sender, origin, to, value, data, CALL_GAS);
        expectOutcome(a, true, "", new Vm.Log[](0));
    }

    /// @notice Sets the outcome oracle of `a`, with no unmodelled word in any event.
    function expectOutcome(
        WorldActionRunner.Action memory a,
        bool success,
        bytes memory returndata,
        Vm.Log[] memory events
    ) internal pure {
        a.expected.success = success;
        a.expected.returndata = returndata;
        a.expected.events = events;
        a.expected.unmodelledWords = new uint256[][](events.length);
    }

    /// @notice Turns on the projection check of `a` with a deep copy of `post`.
    function expectPost(WorldActionRunner.Action memory a, WorldStateReader.Projection memory post) internal pure {
        a.expected.checkProjection = true;
        a.expected.post = abi.decode(abi.encode(post), (WorldStateReader.Projection));
    }

    /// @notice Journals the birth `b` in `world` under that world's initial context, with the outcome oracle of
    /// birthAction. Reverts with the exact WorldSwap cause.
    function applyBirth(WorldSwap.Session memory s, uint8 world, Birth memory b, address sender, address origin)
        internal
        returns (WorldActionRunner.Outcome memory)
    {
        require(world < 2, "WorldBirth: world must be 0 or 1");
        WorldActionRunner.Context memory ctx = abi.decode(abi.encode(s.initial[world]), (WorldActionRunner.Context));
        return WorldSwap.applyAction(s, world, birthAction(b, ctx, sender, origin));
    }

    /// @notice applyBirth in world 0, then in world 1: the same account born in both worlds.
    function applyBirthInBoth(WorldSwap.Session memory s, Birth memory b, address sender, address origin) internal {
        applyBirth(s, 0, b, sender, origin);
        applyBirth(s, 1, b, sender, origin);
    }

    function _baseAction(
        WorldActionRunner.Context memory ctx,
        address sender,
        address origin,
        address to,
        uint256 value,
        bytes memory data,
        uint64 gas
    ) private pure returns (WorldActionRunner.Action memory a) {
        a.kind = WorldActionRunner.ACTION_CALL;
        a.ctx = abi.decode(abi.encode(ctx), (WorldActionRunner.Context));
        a.sender = sender;
        a.origin = origin;
        a.to = to;
        a.value = value;
        a.gas = gas;
        a.data = bytes.concat(data);
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Context
    // ---------------------------------------------------------------------------------------------------------------

    /// @notice A complete context (every field set, basefee and gasprice 0) with coinbase and prevrandao derived
    /// from the chain id. Fresh memory on every call.
    function context(uint64 chainId, uint64 number, uint64 timestamp)
        internal
        pure
        returns (WorldActionRunner.Context memory c)
    {
        c.setMask = WorldActionRunner.CTX_ALL;
        c.chainId = chainId;
        c.number = number;
        c.timestamp = timestamp;
        c.coinbase = address(uint160(uint256(keccak256(abi.encode("glaux.world.birth.coinbase", chainId)))));
        c.prevrandao = keccak256(abi.encode("glaux.world.birth.prevrandao", chainId));
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Domain
    // ---------------------------------------------------------------------------------------------------------------

    /// @notice The four account slots of the birth and curve worlds, sorted ascending: STATE_SLOT, PQ_ROOT_SLOT,
    /// MODULE_SLOT, MODULE_HASH_SLOT. The publication slot (spec §5.4) is not declared: these worlds never publish.
    /// A world whose action calls publishConfig adds that slot with withAccount.
    /// @dev A birth writes only the first two (spec §5.8, step 8); the module slots are observed, so a write there
    /// shows in the projection.
    function accountSlots() internal pure returns (bytes32[] memory s) {
        s = new bytes32[](4);
        s[0] = STATE_SLOT;
        s[1] = PQ_ROOT_SLOT;
        s[2] = MODULE_SLOT;
        s[3] = MODULE_HASH_SLOT;
        _sort(s);
    }

    /// @notice A deep copy of `d` with `account` declared and `slots` added to its slots. The account is inserted in
    /// ascending order when absent; present slots are merged, strictly ascending, without duplicates.
    /// @dev `d.accounts` and each slot list must already be strictly ascending (WorldStateReader.validateDomain).
    function withAccount(WorldStateReader.Domain memory d, address account, bytes32[] memory slots)
        internal
        pure
        returns (WorldStateReader.Domain memory out)
    {
        out = abi.decode(abi.encode(d), (WorldStateReader.Domain));
        bytes32[] memory add = _unique(slots);
        WorldStateReader.DomainAccount[] memory acc = out.accounts;
        for (uint256 i = 0; i < acc.length; i++) {
            if (acc[i].account == account) {
                acc[i].slots = _union(acc[i].slots, add);
                return out;
            }
        }
        out.accounts = _insert(acc, WorldStateReader.DomainAccount(account, add));
    }

    /// @dev A new account table with `e` inserted before the first entry of a higher address.
    function _insert(WorldStateReader.DomainAccount[] memory acc, WorldStateReader.DomainAccount memory e)
        private
        pure
        returns (WorldStateReader.DomainAccount[] memory next)
    {
        next = new WorldStateReader.DomainAccount[](acc.length + 1);
        uint256 k;
        bool placed;
        for (uint256 i = 0; i < acc.length; i++) {
            if (!placed && uint160(e.account) < uint160(acc[i].account)) {
                next[k++] = e;
                placed = true;
            }
            next[k++] = acc[i];
        }
        if (!placed) next[k] = e;
    }

    /// @notice A deep copy of `d` with every address and slot that a birth of `account` mutates: NICK (its nonce),
    /// ENTRY, IMPL, `origin` (the runner advances its nonce) and `account` with accountSlots().
    function withBirth(WorldStateReader.Domain memory d, address account, address origin)
        internal
        pure
        returns (WorldStateReader.Domain memory out)
    {
        bytes32[] memory none = new bytes32[](0);
        out = withAccount(d, NICK, none);
        out = withAccount(out, ENTRY, none);
        out = withAccount(out, IMPL, none);
        out = withAccount(out, origin, none);
        out = withAccount(out, account, accountSlots());
    }

    /// @notice A domain with ENTRYPOINT and SENDER_CREATOR (required by WorldStateReader) and withBirth for every
    /// account of `accounts`. The other tables are empty: add token or EntryPoint keys with their own raw slots.
    function birthDomain(address[] memory accounts, address origin)
        internal
        pure
        returns (WorldStateReader.Domain memory d)
    {
        bytes32[] memory none = new bytes32[](0);
        d = withAccount(d, ENTRYPOINT, none);
        d = withAccount(d, WorldStateReader.SENDER_CREATOR, none);
        for (uint256 i = 0; i < accounts.length; i++) {
            d = withBirth(d, accounts[i], origin);
        }
    }

    /// @dev A sorted copy of `s` without duplicates.
    function _unique(bytes32[] memory s) private pure returns (bytes32[] memory out) {
        bytes32[] memory c = new bytes32[](s.length);
        for (uint256 i = 0; i < s.length; i++) {
            c[i] = s[i];
        }
        _sort(c);
        uint256 n;
        for (uint256 i = 0; i < c.length; i++) {
            if (i == 0 || c[i] != c[i - 1]) c[n++] = c[i];
        }
        out = new bytes32[](n);
        for (uint256 i = 0; i < n; i++) {
            out[i] = c[i];
        }
    }

    /// @dev The strictly ascending union of two strictly ascending lists.
    function _union(bytes32[] memory a, bytes32[] memory b) private pure returns (bytes32[] memory out) {
        bytes32[] memory m = new bytes32[](a.length + b.length);
        uint256 i;
        uint256 j;
        uint256 n;
        while (i < a.length || j < b.length) {
            bytes32 x;
            if (j == b.length || (i < a.length && uint256(a[i]) < uint256(b[j]))) {
                x = a[i++];
            } else if (i == a.length || uint256(b[j]) < uint256(a[i])) {
                x = b[j++];
            } else {
                x = a[i++];
                j++;
            }
            m[n++] = x;
        }
        out = new bytes32[](n);
        for (uint256 k = 0; k < n; k++) {
            out[k] = m[k];
        }
    }

    function _sort(bytes32[] memory s) private pure {
        for (uint256 i = 1; i < s.length; i++) {
            bytes32 x = s[i];
            uint256 j = i;
            while (j > 0 && uint256(s[j - 1]) > uint256(x)) {
                s[j] = s[j - 1];
                j--;
            }
            s[j] = x;
        }
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Fixture
    // ---------------------------------------------------------------------------------------------------------------

    /// @notice Places the chain contracts that WorldSwap.begin requires and a birth uses, where they have no code:
    /// Nick, EntryPoint v0.7 (nonce raised to 1 first, so its SenderCreator is canonical) and SenderCreator.
    /// @dev For fixtures that do not derive from the shared test base. Call before WorldSwap.begin.
    function installChain() internal {
        if (NICK.code.length == 0) VM.etch(NICK, ChainCode.NICK_RUNTIME);
        if (ENTRYPOINT.code.length == 0) {
            if (VM.getNonce(ENTRYPOINT) == 0) VM.setNonce(ENTRYPOINT, 1);
            VM.etch(ENTRYPOINT, ChainCode.ENTRYPOINT_V07_RUNTIME);
        }
        address creator = WorldStateReader.SENDER_CREATOR;
        if (creator.code.length == 0) VM.etch(creator, ChainCode.SENDER_CREATOR_V07_RUNTIME);
    }
}
