// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {VectorReader as R} from "../lib/VectorReader.sol";

/// @notice Artifact-deployed strict JSON reader shared by the parity runners and engines.
/// @dev These forwarders preserve VectorReader semantics while bounding each consumer's runtime size.
contract ParityJson {
    function at(string memory path) external pure returns (string memory) {
        return R.at(path);
    }

    function child(string memory path, string memory key) external pure returns (string memory) {
        return R.child(path, key);
    }

    function index(string memory path, uint256 i) external pure returns (string memory) {
        return R.index(path, i);
    }

    function requireKeys(string memory json, string memory path, string memory csv) external pure {
        R.requireKeys(json, path, csv);
    }

    function isNull(string memory json, string memory path) external pure returns (bool) {
        return R.isNull(json, path);
    }

    function readUint(string memory json, string memory path, uint256 bits) external pure returns (uint256 v) {
        return R.readUint(json, path, bits);
    }

    function readBytes(string memory json, string memory path) external pure returns (bytes memory out) {
        return R.readBytes(json, path);
    }

    function readBytesK(string memory json, string memory path, uint256 k) external pure returns (bytes memory out) {
        return R.readBytesK(json, path, k);
    }

    function readBytes32(string memory json, string memory path) external pure returns (bytes32) {
        return R.readBytes32(json, path);
    }

    function readAddress(string memory json, string memory path) external pure returns (address) {
        return R.readAddress(json, path);
    }

    function readBool(string memory json, string memory path) external pure returns (bool) {
        return R.readBool(json, path);
    }

    function readEnum(string memory json, string memory path, string memory csv) external pure returns (uint256) {
        return R.readEnum(json, path, csv);
    }

    function readString(string memory json, string memory path) external pure returns (string memory s) {
        return R.readString(json, path);
    }

    function readId(string memory json, string memory path) external pure returns (string memory s) {
        return R.readId(json, path);
    }

    function readBytes32Array(string memory json, string memory path, uint256 len)
        external
        pure
        returns (bytes32[] memory out)
    {
        return R.readBytes32Array(json, path, len);
    }

    function objectArrayLength(string memory json, string memory path) external view returns (uint256 n) {
        return R.objectArrayLength(json, path);
    }

    function hexUint(uint256 v) external pure returns (string memory) {
        return R.hexUint(v);
    }

    function hexBytes(bytes memory b) external pure returns (string memory) {
        return R.hexBytes(b);
    }

    function splitArray(string memory doc, string memory key)
        external
        pure
        returns (uint256[] memory starts, uint256[] memory ends)
    {
        return R.splitArray(doc, key);
    }

    function slice(string memory s, uint256 start, uint256 end) external pure returns (string memory out) {
        return R.slice(s, start, end);
    }

    function splitCsv(string memory csv) external pure returns (string[] memory out) {
        return R.splitCsv(csv);
    }
}
