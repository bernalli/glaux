// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

/// @notice Small call targets of the world-tool qualification. None of them is a glaux contract: they give the
/// qualification real calls that create contracts, move ETH, write storage and emit events, so that world isolation
/// and rollback are proven on real EVM effects. No immutables, so `type(C).runtimeCode` equals the deployed code.

/// @notice An empty contract created by the other targets; its address and code are part of the observed state.
contract WorldChild {}

/// @notice The sentinel: an address outside every account slot whose storage, code, balance and EVM nonce a world
/// changes with real calls only.
contract WorldSentinel {
    uint256 internal mark;

    error SentinelRefused();

    /// @dev `initialMark == type(uint256).max` makes the creation revert, for the reverted-creation domain case.
    constructor(uint256 initialMark) payable {
        if (initialMark == type(uint256).max) revert SentinelRefused();
        mark = initialMark;
    }

    /// @notice Writes the mark slot, then CREATEs a child: the sentinel's EVM nonce rises from 1 to 2.
    function spawn() external returns (address child) {
        mark += 1;
        child = address(new WorldChild());
    }
}

/// @notice CREATE2 factory of the sentinel. Forwards the call value to the new sentinel.
contract WorldSentinelFactory {
    function deploy(bytes32 salt, uint256 initialMark) external payable returns (address sentinel) {
        sentinel = address(new WorldSentinel{salt: salt, value: msg.value}(initialMark));
    }
}

/// @notice The rollback test target: an aggregate call that writes its own storage, may CREATE2 a child, emits an
/// event and then runs a list of calls.
contract WorldBatchTarget {
    struct Call {
        address to;
        uint256 value;
        bytes data;
    }

    uint256 internal executions;

    event Batched(uint256 count);
    event Tolerated(uint256 index);

    /// @notice Runs `calls` in order and bubbles the first failure verbatim, which undoes the whole aggregate.
    function execute(bytes32 childSalt, Call[] calldata calls) external {
        _open(childSalt, calls.length);
        for (uint256 i = 0; i < calls.length; i++) {
            (bool ok, bytes memory ret) = calls[i].to.call{value: calls[i].value}(calls[i].data);
            if (!ok) {
                assembly ("memory-safe") {
                    revert(add(ret, 32), mload(ret))
                }
            }
        }
    }

    /// @notice Runs `calls` in order and keeps going after a failed call: the aggregate succeeds with a partial
    /// commit. Each failed call emits Tolerated(index).
    function executeTolerant(bytes32 childSalt, Call[] calldata calls) external {
        _open(childSalt, calls.length);
        for (uint256 i = 0; i < calls.length; i++) {
            (bool ok,) = calls[i].to.call{value: calls[i].value}(calls[i].data);
            if (!ok) emit Tolerated(i);
        }
    }

    function _open(bytes32 childSalt, uint256 count) internal {
        executions += 1;
        if (childSalt != bytes32(0)) new WorldChild{salt: childSalt}();
        emit Batched(count);
    }
}

/// @notice Emits one committed log, then one log inside a subframe that reverts and is swallowed.
contract WorldLogger {
    event Logged(uint256 tag);

    error SubframeSucceeded();

    function emitAndSwallow() external {
        emit Logged(0);
        (bool ok,) = address(this).call(abi.encodeCall(this.emitAndRevert, ()));
        if (ok) revert SubframeSucceeded();
    }

    function emitAndRevert() external {
        emit Logged(1);
        revert();
    }
}

/// @notice Writes the block context it runs under into storage, so a replay shows which context each action saw.
contract WorldRecorder {
    uint256 internal seenChainId;
    uint256 internal seenTimestamp;

    function record() external {
        seenChainId = block.chainid;
        seenTimestamp = block.timestamp;
    }

    function observe() external view returns (address sender, address origin, uint256 mark) {
        return (msg.sender, tx.origin, seenChainId);
    }
}
