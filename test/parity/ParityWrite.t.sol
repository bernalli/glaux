// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {console} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {VectorReader as R} from "../lib/VectorReader.sol";
import {ParityBase} from "./ParityRead.t.sol";

/// @notice Section 11.5: writes the Solidity result of every covered vector to `test/vectors/solidity_out/<run>/`
/// for the comparison by the Python gate. Excluded from the ordinary suite (`--no-match-contract ParityWrite`).
/// @dev The run nonce comes from `solidity_out/CURRENT.json`, written by the gate's `prepare` phase. Every result
/// is computed by the same harness calls as ParityRead, never copied from `expected`.
contract ParityWrite is ParityBase {
    string internal constant OUT = "test/vectors/solidity_out/";

    /// @dev Vectors whose result cannot be written, summed over the files.
    uint256 private unwritable;

    function test_writeSolidityResults() public {
        vm.pauseGasMetering();
        string memory run = _runNonce();
        string memory dir = string.concat(OUT, run);
        if (vm.exists(dir)) {
            Vm.DirEntry[] memory held = vm.readDir(dir, 8);
            require(held.length == 0, string.concat("the run directory already holds a result: ", dir));
        } else {
            vm.createDir(dir, true);
        }
        (string[] memory paths,, string[] memory ops,) = _manifestCovered();
        _requireCoverage(paths, ops);
        uint256 total;
        uint256 written;
        for (uint256 i; i < paths.length; ++i) {
            (uint256 count, uint256 bad) = this.writeOne(paths[i], run, dir);
            total += count;
            unwritable += bad;
            if (bad == 0) ++written;
        }
        console.log(
            string.concat(
                "WRITE run=",
                run,
                " files=",
                vm.toString(written),
                "/",
                vm.toString(paths.length),
                " vectors=",
                vm.toString(total),
                " unwritable=",
                vm.toString(unwritable)
            )
        );
        assertEq(unwritable, 0, "vectors whose Solidity result cannot be written");
    }

    /// @notice Writes the output file of one covered vector file; called by the test itself so that each file's
    /// memory is released. A file with a vector whose result cannot be written is not written.
    function writeOne(string calldata path, string calldata run, string calldata dir)
        external
        returns (uint256 count, uint256 bad)
    {
        require(msg.sender == address(this), "writeOne: internal");
        hashLong = true;
        VectorFile memory f = _openFile(path);
        string[] memory entries = new string[](f.count);
        for (uint256 i; i < f.count; ++i) {
            string memory v = R.slice(f.doc, f.starts[i], f.ends[i]);
            try this.parityVector(f.op, v, true) returns (string memory e) {
                entries[i] = e;
            } catch (bytes memory err) {
                ++bad;
                _log(string.concat("UNWRITABLE vector #", vm.toString(i), " of ", path, ": ", _reason(err)));
            }
        }
        count = f.count;
        if (bad != 0) return (count, bad);
        string memory target = string.concat(dir, "/", path);
        require(!vm.exists(target), string.concat("output exists: ", target));
        vm.createDir(_parent(target), true);
        string memory head = string.concat(
            '{"format":"glaux.solidity-out/1","run":"',
            run,
            '","op":"',
            f.op,
            '","source":{"path":"',
            path,
            '","sha256":"',
            R.hexBytes(abi.encodePacked(f.sha)),
            '"},"results":['
        );
        vm.writeFile(target, string.concat(head, _join(entries), "]}\n"));
    }

    /// @dev The run nonce of `CURRENT.json` (`{"format": "glaux.parity-run/1", "run": bytes16}`), as written there.
    function _runNonce() internal view returns (string memory run) {
        string memory cur = vm.readFile(string.concat(OUT, "CURRENT.json"));
        R.requireKeys(cur, "", "format,run");
        require(_eq(R.readString(cur, ".format"), "glaux.parity-run/1"), "CURRENT.json: format");
        run = R.hexBytes(R.readBytesK(cur, ".run", 16));
    }

    function _parent(string memory p) internal pure returns (string memory) {
        bytes memory b = bytes(p);
        uint256 i = b.length;
        while (i > 0 && b[i - 1] != "/") {
            --i;
        }
        return R.slice(p, 0, i == 0 ? 0 : i - 1);
    }

    /// @dev The entries joined with commas, copied once (a growing concatenation would copy quadratically).
    function _join(string[] memory parts) internal pure returns (string memory out) {
        uint256 len;
        for (uint256 i; i < parts.length; ++i) {
            len += bytes(parts[i]).length;
        }
        if (parts.length > 1) len += parts.length - 1;
        out = new string(len);
        uint256 at;
        for (uint256 i; i < parts.length; ++i) {
            bytes memory p = bytes(parts[i]);
            if (i > 0) {
                bytes(out)[at] = ",";
                ++at;
            }
            uint256 n = p.length;
            assembly ("memory-safe") {
                mcopy(add(add(out, 0x20), at), add(p, 0x20), n)
            }
            at += n;
        }
    }
}
