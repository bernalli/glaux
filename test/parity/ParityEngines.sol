// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {ParityContext} from "./ParityContext.sol";
import {UpdateBlockOut} from "../harness/ILibHarness.sol";
import {ParitySig} from "./ParitySig.sol";

interface IParityCompute {
    function compute(bytes32 op, string memory vector, bytes memory data)
        external
        returns (ParityContext.Outcome memory);
}

interface IParityCompare {
    function compare(bytes32 op, ParityContext.Cmp memory comparison) external;
}

// Each engine shares the runner's storage layout and is invoked only by its artifact-bound delegatecall.
// No creation bytecode is embedded in the runners. Separate compute/compare artifacts keep each runner and engine
// smaller; test contracts are not bound to EIP-170 (the osaka gate runs tests with a raised --code-size-limit).

contract ParityComputeCodec is ParityContext, IParityCompute {
    function compute(bytes32 k, string memory v, bytes memory cd) external returns (Outcome memory) {
        return _computeElement(k, v, cd);
    }
}

contract ParityCompareCodec is ParityContext, IParityCompare {
    function compare(bytes32 k, Cmp memory c) external {
        _compareElement(k, c);
    }
}

contract ParityComputeOperation is ParityContext, IParityCompute {
    function compute(bytes32, string memory v, bytes memory cd) external returns (Outcome memory) {
        return _computeOperation(v, cd);
    }
}

contract ParityCompareOperation is ParityContext, IParityCompare {
    function compare(bytes32, Cmp memory c) external {
        _compareOperation(c);
    }
}

contract ParityComputeCommit is ParityContext, IParityCompute {
    function compute(bytes32 k, string memory v, bytes memory) external returns (Outcome memory) {
        return _computeCommit(k, v);
    }
}

contract ParityCompareCommit is ParityContext, IParityCompare {
    function compare(bytes32 k, Cmp memory c) external {
        _compareCommit(k, c);
    }
}

contract ParityComputeState is ParityContext, IParityCompute {
    function compute(bytes32 k, string memory v, bytes memory) external returns (Outcome memory) {
        return _computeState(k, v);
    }
}

contract ParityCompareState is ParityContext, IParityCompare {
    function compare(bytes32 k, Cmp memory c) external {
        _compareState(k, c);
    }
}

contract ParityComputeDigest is ParityContext, IParityCompute {
    function compute(bytes32 k, string memory v, bytes memory) external returns (Outcome memory) {
        return _computeDigest(k, v);
    }
}

contract ParityCompareDigest is ParityContext, IParityCompare {
    function compare(bytes32 k, Cmp memory c) external {
        _compareDigest(k, c);
    }
}

contract ParityComputeSig is ParitySig, IParityCompute {
    function compute(bytes32, string memory v, bytes memory) external returns (Outcome memory) {
        return _computeSig(v);
    }
}

contract ParityCompareSig is ParitySig, IParityCompare {
    function compare(bytes32, Cmp memory c) external {
        _compareSig(c);
    }
}

contract ParityComputeUpdate is ParityContext, IParityCompute {
    function compute(bytes32 k, string memory v, bytes memory cd) external returns (Outcome memory) {
        return _computeElement(k, v, cd);
    }

    function _elementValue(bytes4, bytes memory ret, bytes memory call)
        internal
        override
        returns (string memory value, uint256 end, string memory anomaly)
    {
        UpdateBlockOut memory x = abi.decode(ret, (UpdateBlockOut));
        (value, anomaly) = _jUpdate(x, call);
        return (value, x.end, anomaly);
    }
}

contract ParityCompareUpdate is ParityContext, IParityCompare {
    function compare(bytes32, Cmp memory c) external {
        _ck(c, "", "status,error,end,value");
        _cEnum(c, ".status", "ok,error");
        if (!_cNull(c, ".error")) _cEnum(c, ".error", "BadEncoding");
        if (!_cNull(c, ".end")) _cU(c, ".end", 32);
        if (!_cNull(c, ".value")) _cUpdate(c, ".value");
    }
}
