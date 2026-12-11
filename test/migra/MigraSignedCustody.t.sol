// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {MigraKit, MigraWorld} from "./MigraKit.sol";

contract MigraReplyFilter {
    error Duplicate();

    address private immutable copy;
    uint256 private word;
    bytes private replacement;

    constructor(address canonicalCopy) {
        copy = canonicalCopy;
    }

    function select(uint256 index, bytes calldata alternate) external {
        word = index;
        replacement = alternate;
    }

    fallback(bytes calldata request) external returns (bytes memory result) {
        bool ok;
        (ok, result) = copy.delegatecall(request);
        // v0.6.0: the MigraReply is 26 words (832 bytes), word 25 is initPolicyHash.
        if (!ok || result.length != 832) revert Duplicate();
        if (replacement.length != 0) {
            (ok, result) = copy.delegatecall(replacement);
            if (!ok || result.length != 832) revert Duplicate();
        } else {
            result[32 * word + 31] ^= bytes1(uint8(1));
        }
    }
}

contract MigraSignedCustodyTest is MigraKit {
    MigraReplyFilter private filter;

    function setUp() public override {
        super.setUp();
        installEntry();
        installRealSlhVerifier();
        born(loadWorld());
        address copy = makeAddr("canonical checks copy");
        vm.etch(copy, CHECKS_ADDR.code);
        vm.etch(CHECKS_ADDR, address(new MigraReplyFilter(copy)).code);
        filter = MigraReplyFilter(CHECKS_ADDR);
    }

    function test_signedEveryWordWithoutCertificates() public {
        MigraWorld memory w = loadWorld();
        _everyWord(w.b.acct, signedPlainModule(w));
    }

    function test_signedEveryWordWithCertificates() public {
        MigraWorld memory w = loadWorld();
        _everyWord(w.b.acct, chainMigra(w, chainSigs(w)));
    }

    function _everyWord(address acct, bytes memory data) private {
        for (uint256 i; i < MIGRA_REPLY_WORDS; ++i) {
            filter.select(i, "");
            expectRefused(acct, data, errBadState(), vm.toString(i));
        }
    }

    function test_signedReplyFromAnotherValidRequest() public {
        MigraWorld memory w = loadWorld();
        // Same account and count. Words 2 and 3 differ.
        filter.select(0, migraRequest(w.root0, signedPlainNone(w)));
        expectRefused(w.b.acct, signedPlainModule(w), errBadState(), "other signed module pair");
    }
}
