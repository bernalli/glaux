// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {IPureSlhVerifier} from "./UpgradedMigraReferenceModule.sol";

/// @notice Stand-in for the SLH verifier in the windows that a test records call by call (a state diff or an
/// opcode trace): it repeats the verdicts that the real verifier gave earlier in the same test, so that the
/// recorded window stays short.
/// @dev Test fixture. `record` runs the real verifier on the same four arguments and stores its verdict, positive
/// or negative. `verifyPure` repeats the stored verdict and reverts with VerdictNotRecorded() for an input that
/// was never recorded: no signature is accepted that the real verifier did not accept, and a call that the test
/// did not foresee cannot pass for a refusal of the signature. Like the real verifier, `verifyPure` calls the
/// SHA-256 precompile, so the frame that called it resumes after a sub-call that itself resumed.
/// The verdicts are service data kept in the storage of the verifier address. No observation of a test reads the
/// storage of that address, and `record` is called before the recorded window opens.
contract RecordedSlhVerdicts is IPureSlhVerifier {
    /// @dev Verdict states of one input.
    uint8 private constant REFUSED = 1;
    uint8 private constant ACCEPTED = 2;

    address private immutable REAL;
    mapping(bytes32 => uint8) private _verdict;

    error VerdictNotRecorded();

    constructor(address real) {
        REAL = real;
    }

    function record(bytes calldata pk, bytes calldata ctx, bytes calldata m, bytes calldata sig)
        external
        returns (bool ok)
    {
        ok = IPureSlhVerifier(REAL).verifyPure(pk, ctx, m, sig);
        _verdict[_key(pk, ctx, m, sig)] = ok ? ACCEPTED : REFUSED;
    }

    function verifyPure(bytes calldata pk, bytes calldata ctx, bytes calldata m, bytes calldata sig)
        external
        view
        returns (bool)
    {
        sha256(m);
        uint8 verdict = _verdict[_key(pk, ctx, m, sig)];
        if (verdict == 0) revert VerdictNotRecorded();
        return verdict == ACCEPTED;
    }

    function _key(bytes calldata pk, bytes calldata ctx, bytes calldata m, bytes calldata sig)
        private
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(pk, ctx, m, sig));
    }
}
