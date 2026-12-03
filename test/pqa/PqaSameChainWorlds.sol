// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {WorldStateReader} from "../base/WorldStateReader.sol";
import {WorldActionRunner} from "../base/WorldActionRunner.sol";
import {WorldSwap} from "../base/WorldSwap.sol";
import {WorldBirth} from "../worlds/WorldBirth.sol";

/// @notice Two isolated EVM worlds that share one chain id: an extension of the world helpers for the one case that
/// WorldSwap refuses on purpose (WorldsShareChainId). Two networks or forks with the same chain id are one signing
/// domain; a birth carries no chain id at all, so the same birth must give the same account in both.
/// @dev Nothing of WorldSwap, WorldBirth, WorldActionRunner or WorldStateReader is changed: the action, its
/// oracle, the runner with its domain check, the projection and the two hashes are theirs. Isolation is the full
/// EVM snapshot, as in WorldSwap: each world runs from the same base state and is discarded before the next runs.
library PqaSameChainWorlds {
    Vm private constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    /// @notice What one isolated world holds after the birth action.
    /// @dev `outcomeHash` = WorldSwap.hashOutcome of the runner outcome, `projectionHash` =
    /// WorldStateReader.projectionHash of the projection over the domain; `projection` is that projection.
    struct World {
        bool success;
        bytes returndata;
        Vm.Log[] events;
        bytes32 outcomeHash;
        bytes32 projectionHash;
        WorldStateReader.Projection projection;
        uint256 chainId;
    }

    /// @notice Runs the birth `b` in a fresh world with context `ctx`, observes it over `d`, then discards the
    /// world. Reverts with the exact runner cause when the runner refuses the action.
    function runBirth(
        WorldBirth.Birth memory b,
        WorldActionRunner.Context memory ctx,
        WorldStateReader.Domain memory d,
        address sender
    ) internal returns (World memory w) {
        uint256 snapshot = VM.snapshotState();
        WorldActionRunner.Action memory a = WorldBirth.birthAction(b, ctx, sender, sender);
        _revertWith(WorldActionRunner.validateAction(a, 0));
        (WorldActionRunner.Outcome memory o, bytes memory cause) = WorldActionRunner.run(a, d, 0);
        _revertWith(cause);
        w.success = o.success;
        w.returndata = o.returndata;
        w.events = o.events;
        w.outcomeHash = WorldSwap.hashOutcome(o, new uint256[][](o.events.length));
        w.projection = WorldStateReader.read(d, 0);
        w.projectionHash = WorldStateReader.projectionHash(w.projection);
        w.chainId = block.chainid;
        require(VM.revertToStateAndDelete(snapshot), "PqaSameChainWorlds: restore failed");
    }

    function _revertWith(bytes memory cause) private pure {
        if (cause.length == 0) return;
        assembly ("memory-safe") {
            revert(add(cause, 32), mload(cause))
        }
    }
}
