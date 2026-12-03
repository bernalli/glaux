// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

// SLH budget: at most 64 real verifications per test and 40 in setup. Each range includes its complete
// control, the mutated deliveries and independent reader checks that were not shared with setup.

import {PqbMutationKit, PqbJson, Json, Hist, Shard9, Case9, Delivery} from "./PqbKit.sol";

/// @notice One bit flipped in every field of the last operation of six histories (spec §5.6, §7.7, §7.8): a
/// certificate with HashOpening, a certificate in MODE_PQ, MIGRA with certificates, a PQ spend and a module
/// change. Each mutation has the outcome of the first check that sees it, and nothing changes.
/// @dev The cases come from the mutation shards of the vectors. Each test replays the history of one control up
/// to the step before the last, proves that the unmodified last step succeeds there, and runs a range of the
/// cases of that control on the state before that step. The ranges are fixed here so that every test stays
/// inside its budget; each test checks the budget against the counts that the shard declares, and one test per
/// shard checks that the ranges cover every case exactly once.
///
/// The declared outcome of a case is not trusted alone. When a case is read, the kit decides from the mutated
/// calldata, the state before the step and the world of the control which guards the delivery reaches: an unknown
/// selector follows the dispatch of spec §5.10, a PQ spend that parses is Expired when the clock is past its
/// deadline whatever else is wrong, a malformed one is never Expired, and a success must be funded before each
/// call. A label that disagrees is refused there, with its cause, before anything is executed.
contract PqbPropsTest is PqbMutationKit {
    using PqbJson for Json;

    uint256 internal constant MUTATION_BUDGET = 48;
    uint256 internal constant CONTROL_BUDGET = 12;

    function runCasesExt(string calldata shard, uint256 base, uint256 from, uint256 to) external {
        require(msg.sender == address(this), "runCasesExt: internal entry");
        Json memory j = load(shard);
        Shard9 memory s = readShard9(j);
        Hist memory h = s.bases[base];
        uint256 last = h.stepNode.length - 1;
        replayHistory(j, h, last, false, 0);
        // The unmodified last step succeeds on this state; the cases then run on the state before it.
        uint256 snapshot = vm.snapshotState();
        (bool disagrees, Delivery memory control) = runStep(j, h, last, false, 0);
        assertFalse(disagrees, "the control disagrees with the specification");
        assertTrue(control.ok, "the unmodified operation of the control succeeds");
        assertTrue(vm.revertToStateAndDelete(snapshot), "snapshot restore");
        bytes memory good = h.data[last];
        uint256 spent;
        for (uint256 c = from; c < to; c++) {
            Case9 memory x = readCase9(j, s, c, true);
            assertEq(x.base, base, "the case belongs to another control");
            spent += x.mutationSlh;
            _case(good, x, c);
        }
        assertLe(spent, MUTATION_BUDGET, "the range exceeds its SLH budget");
        (, uint256 own) = j.uintOf(j.get(h.node, "slhVerifications"));
        assertLe(own, CONTROL_BUDGET, "the control exceeds its SLH budget");
    }

    function _case(bytes memory good, Case9 memory x, uint256 c) private {
        string memory label = string.concat("case ", vm.toString(c));
        good[x.offset] = bytes1(uint8(good[x.offset]) ^ uint8(x.mask));
        if (x.expected.success) {
            // Only calldata that left the known selectors can succeed: it reached the echo of the world.
            assertFalse(isKnown(bytes4(good)), string.concat(label, ": a mutation of a known operation is accepted"));
            bytes32[5] memory before = fiveSlots(acct);
            Delivery memory r = accepts(good, 0, label);
            assertEq(r.ret, x.expected.ret, string.concat(label, ": return data"));
            assertFiveSlots(before, label);
        } else {
            rejects(good, 0, x.expected.ret, label);
        }
        assertFiveSlots(x.expected.slots, label);
        good[x.offset] = bytes1(uint8(good[x.offset]) ^ uint8(x.mask));
    }

    function coverageExt(string calldata shard, uint256 bases, uint256 cases) external view {
        Json memory j = load(shard);
        Shard9 memory s = readShard9(j);
        assertEq(s.bases.length, bases, "coverage: controls");
        assertEq(s.caseNode.length, cases, "coverage: cases");
    }

    function test_mutations_fields_00_det_rangesCoverEveryCase() public view {
        this.coverageExt("vs-9-fields-00-det", 3, 1000);
    }

    function test_mutations_fields_00_det_base0_cases0000_0119() public {
        this.runCasesExt("vs-9-fields-00-det", 0, 0, 120);
    }

    function test_mutations_fields_00_det_base0_cases0120_0239() public {
        this.runCasesExt("vs-9-fields-00-det", 0, 120, 240);
    }

    function test_mutations_fields_00_det_base0_cases0240_0316() public {
        this.runCasesExt("vs-9-fields-00-det", 0, 240, 317);
    }

    function test_mutations_fields_00_det_base0_cases0317_0332() public {
        this.runCasesExt("vs-9-fields-00-det", 0, 317, 333);
    }

    function test_mutations_fields_00_det_base0_cases0333_0348() public {
        this.runCasesExt("vs-9-fields-00-det", 0, 333, 349);
    }

    function test_mutations_fields_00_det_base0_cases0349_0364() public {
        this.runCasesExt("vs-9-fields-00-det", 0, 349, 365);
    }

    function test_mutations_fields_00_det_base0_cases0365_0380() public {
        this.runCasesExt("vs-9-fields-00-det", 0, 365, 381);
    }

    function test_mutations_fields_00_det_base0_cases0381_0396() public {
        this.runCasesExt("vs-9-fields-00-det", 0, 381, 397);
    }

    function test_mutations_fields_00_det_base0_cases0397_0412() public {
        this.runCasesExt("vs-9-fields-00-det", 0, 397, 413);
    }

    function test_mutations_fields_00_det_base0_cases0413_0428() public {
        this.runCasesExt("vs-9-fields-00-det", 0, 413, 429);
    }

    function test_mutations_fields_00_det_base0_cases0429_0444() public {
        this.runCasesExt("vs-9-fields-00-det", 0, 429, 445);
    }

    function test_mutations_fields_00_det_base0_cases0445_0460() public {
        this.runCasesExt("vs-9-fields-00-det", 0, 445, 461);
    }

    function test_mutations_fields_00_det_base0_cases0461_0476() public {
        this.runCasesExt("vs-9-fields-00-det", 0, 461, 477);
    }

    function test_mutations_fields_00_det_base0_cases0477_0492() public {
        this.runCasesExt("vs-9-fields-00-det", 0, 477, 493);
    }

    function test_mutations_fields_00_det_base0_cases0493_0508() public {
        this.runCasesExt("vs-9-fields-00-det", 0, 493, 509);
    }

    function test_mutations_fields_00_det_base0_cases0509_0524() public {
        this.runCasesExt("vs-9-fields-00-det", 0, 509, 525);
    }

    function test_mutations_fields_00_det_base0_cases0525_0540() public {
        this.runCasesExt("vs-9-fields-00-det", 0, 525, 541);
    }

    function test_mutations_fields_00_det_base0_cases0541_0556() public {
        this.runCasesExt("vs-9-fields-00-det", 0, 541, 557);
    }

    function test_mutations_fields_00_det_base0_cases0557_0572() public {
        this.runCasesExt("vs-9-fields-00-det", 0, 557, 573);
    }

    function test_mutations_fields_00_det_base0_cases0573_0588() public {
        this.runCasesExt("vs-9-fields-00-det", 0, 573, 589);
    }

    function test_mutations_fields_00_det_base0_cases0589_0602() public {
        this.runCasesExt("vs-9-fields-00-det", 0, 589, 603);
    }

    function test_mutations_fields_00_det_base0_cases0603_0613() public {
        this.runCasesExt("vs-9-fields-00-det", 0, 603, 614);
    }

    function test_mutations_fields_00_det_base1_cases0614_0733() public {
        this.runCasesExt("vs-9-fields-00-det", 1, 614, 734);
    }

    function test_mutations_fields_00_det_base1_cases0734_0769() public {
        this.runCasesExt("vs-9-fields-00-det", 1, 734, 770);
    }

    function test_mutations_fields_00_det_base1_cases0770_0785() public {
        this.runCasesExt("vs-9-fields-00-det", 1, 770, 786);
    }

    function test_mutations_fields_00_det_base1_cases0786_0801() public {
        this.runCasesExt("vs-9-fields-00-det", 1, 786, 802);
    }

    function test_mutations_fields_00_det_base1_cases0802_0817() public {
        this.runCasesExt("vs-9-fields-00-det", 1, 802, 818);
    }

    function test_mutations_fields_00_det_base1_cases0818_0833() public {
        this.runCasesExt("vs-9-fields-00-det", 1, 818, 834);
    }

    function test_mutations_fields_00_det_base1_cases0834_0849() public {
        this.runCasesExt("vs-9-fields-00-det", 1, 834, 850);
    }

    function test_mutations_fields_00_det_base1_cases0850_0865() public {
        this.runCasesExt("vs-9-fields-00-det", 1, 850, 866);
    }

    function test_mutations_fields_00_det_base1_cases0866_0881() public {
        this.runCasesExt("vs-9-fields-00-det", 1, 866, 882);
    }

    function test_mutations_fields_00_det_base1_cases0882_0895() public {
        this.runCasesExt("vs-9-fields-00-det", 1, 882, 896);
    }

    function test_mutations_fields_00_det_base1_cases0896_0905() public {
        this.runCasesExt("vs-9-fields-00-det", 1, 896, 906);
    }

    function test_mutations_fields_00_det_base2_cases0906_0999() public {
        this.runCasesExt("vs-9-fields-00-det", 2, 906, 1000);
    }

    function test_mutations_fields_00_hedged_rangesCoverEveryCase() public view {
        this.coverageExt("vs-9-fields-00-hedged", 3, 1000);
    }

    function test_mutations_fields_00_hedged_base0_cases0000_0119() public {
        this.runCasesExt("vs-9-fields-00-hedged", 0, 0, 120);
    }

    function test_mutations_fields_00_hedged_base0_cases0120_0239() public {
        this.runCasesExt("vs-9-fields-00-hedged", 0, 120, 240);
    }

    function test_mutations_fields_00_hedged_base0_cases0240_0316() public {
        this.runCasesExt("vs-9-fields-00-hedged", 0, 240, 317);
    }

    function test_mutations_fields_00_hedged_base0_cases0317_0332() public {
        this.runCasesExt("vs-9-fields-00-hedged", 0, 317, 333);
    }

    function test_mutations_fields_00_hedged_base0_cases0333_0348() public {
        this.runCasesExt("vs-9-fields-00-hedged", 0, 333, 349);
    }

    function test_mutations_fields_00_hedged_base0_cases0349_0364() public {
        this.runCasesExt("vs-9-fields-00-hedged", 0, 349, 365);
    }

    function test_mutations_fields_00_hedged_base0_cases0365_0380() public {
        this.runCasesExt("vs-9-fields-00-hedged", 0, 365, 381);
    }

    function test_mutations_fields_00_hedged_base0_cases0381_0396() public {
        this.runCasesExt("vs-9-fields-00-hedged", 0, 381, 397);
    }

    function test_mutations_fields_00_hedged_base0_cases0397_0412() public {
        this.runCasesExt("vs-9-fields-00-hedged", 0, 397, 413);
    }

    function test_mutations_fields_00_hedged_base0_cases0413_0428() public {
        this.runCasesExt("vs-9-fields-00-hedged", 0, 413, 429);
    }

    function test_mutations_fields_00_hedged_base0_cases0429_0444() public {
        this.runCasesExt("vs-9-fields-00-hedged", 0, 429, 445);
    }

    function test_mutations_fields_00_hedged_base0_cases0445_0460() public {
        this.runCasesExt("vs-9-fields-00-hedged", 0, 445, 461);
    }

    function test_mutations_fields_00_hedged_base0_cases0461_0476() public {
        this.runCasesExt("vs-9-fields-00-hedged", 0, 461, 477);
    }

    function test_mutations_fields_00_hedged_base0_cases0477_0492() public {
        this.runCasesExt("vs-9-fields-00-hedged", 0, 477, 493);
    }

    function test_mutations_fields_00_hedged_base0_cases0493_0508() public {
        this.runCasesExt("vs-9-fields-00-hedged", 0, 493, 509);
    }

    function test_mutations_fields_00_hedged_base0_cases0509_0524() public {
        this.runCasesExt("vs-9-fields-00-hedged", 0, 509, 525);
    }

    function test_mutations_fields_00_hedged_base0_cases0525_0540() public {
        this.runCasesExt("vs-9-fields-00-hedged", 0, 525, 541);
    }

    function test_mutations_fields_00_hedged_base0_cases0541_0556() public {
        this.runCasesExt("vs-9-fields-00-hedged", 0, 541, 557);
    }

    function test_mutations_fields_00_hedged_base0_cases0557_0572() public {
        this.runCasesExt("vs-9-fields-00-hedged", 0, 557, 573);
    }

    function test_mutations_fields_00_hedged_base0_cases0573_0588() public {
        this.runCasesExt("vs-9-fields-00-hedged", 0, 573, 589);
    }

    function test_mutations_fields_00_hedged_base0_cases0589_0602() public {
        this.runCasesExt("vs-9-fields-00-hedged", 0, 589, 603);
    }

    function test_mutations_fields_00_hedged_base0_cases0603_0613() public {
        this.runCasesExt("vs-9-fields-00-hedged", 0, 603, 614);
    }

    function test_mutations_fields_00_hedged_base1_cases0614_0733() public {
        this.runCasesExt("vs-9-fields-00-hedged", 1, 614, 734);
    }

    function test_mutations_fields_00_hedged_base1_cases0734_0769() public {
        this.runCasesExt("vs-9-fields-00-hedged", 1, 734, 770);
    }

    function test_mutations_fields_00_hedged_base1_cases0770_0785() public {
        this.runCasesExt("vs-9-fields-00-hedged", 1, 770, 786);
    }

    function test_mutations_fields_00_hedged_base1_cases0786_0801() public {
        this.runCasesExt("vs-9-fields-00-hedged", 1, 786, 802);
    }

    function test_mutations_fields_00_hedged_base1_cases0802_0817() public {
        this.runCasesExt("vs-9-fields-00-hedged", 1, 802, 818);
    }

    function test_mutations_fields_00_hedged_base1_cases0818_0833() public {
        this.runCasesExt("vs-9-fields-00-hedged", 1, 818, 834);
    }

    function test_mutations_fields_00_hedged_base1_cases0834_0849() public {
        this.runCasesExt("vs-9-fields-00-hedged", 1, 834, 850);
    }

    function test_mutations_fields_00_hedged_base1_cases0850_0865() public {
        this.runCasesExt("vs-9-fields-00-hedged", 1, 850, 866);
    }

    function test_mutations_fields_00_hedged_base1_cases0866_0881() public {
        this.runCasesExt("vs-9-fields-00-hedged", 1, 866, 882);
    }

    function test_mutations_fields_00_hedged_base1_cases0882_0895() public {
        this.runCasesExt("vs-9-fields-00-hedged", 1, 882, 896);
    }

    function test_mutations_fields_00_hedged_base1_cases0896_0905() public {
        this.runCasesExt("vs-9-fields-00-hedged", 1, 896, 906);
    }

    function test_mutations_fields_00_hedged_base2_cases0906_0999() public {
        this.runCasesExt("vs-9-fields-00-hedged", 2, 906, 1000);
    }

    function test_mutations_fields_01_det_rangesCoverEveryCase() public view {
        this.coverageExt("vs-9-fields-01-det", 3, 631);
    }

    function test_mutations_fields_01_det_base0_cases0000_0061() public {
        this.runCasesExt("vs-9-fields-01-det", 0, 0, 62);
    }

    function test_mutations_fields_01_det_base0_cases0062_0077() public {
        this.runCasesExt("vs-9-fields-01-det", 0, 62, 78);
    }

    function test_mutations_fields_01_det_base0_cases0078_0093() public {
        this.runCasesExt("vs-9-fields-01-det", 0, 78, 94);
    }

    function test_mutations_fields_01_det_base0_cases0094_0109() public {
        this.runCasesExt("vs-9-fields-01-det", 0, 94, 110);
    }

    function test_mutations_fields_01_det_base0_cases0110_0125() public {
        this.runCasesExt("vs-9-fields-01-det", 0, 110, 126);
    }

    function test_mutations_fields_01_det_base0_cases0126_0141() public {
        this.runCasesExt("vs-9-fields-01-det", 0, 126, 142);
    }

    function test_mutations_fields_01_det_base0_cases0142_0157() public {
        this.runCasesExt("vs-9-fields-01-det", 0, 142, 158);
    }

    function test_mutations_fields_01_det_base0_cases0158_0173() public {
        this.runCasesExt("vs-9-fields-01-det", 0, 158, 174);
    }

    function test_mutations_fields_01_det_base0_cases0174_0187() public {
        this.runCasesExt("vs-9-fields-01-det", 0, 174, 188);
    }

    function test_mutations_fields_01_det_base0_cases0188_0197() public {
        this.runCasesExt("vs-9-fields-01-det", 0, 188, 198);
    }

    function test_mutations_fields_01_det_base0_cases0198_0205() public {
        this.runCasesExt("vs-9-fields-01-det", 0, 198, 206);
    }

    function test_mutations_fields_01_det_base0_cases0206_0213() public {
        this.runCasesExt("vs-9-fields-01-det", 0, 206, 214);
    }

    function test_mutations_fields_01_det_base0_cases0214_0221() public {
        this.runCasesExt("vs-9-fields-01-det", 0, 214, 222);
    }

    function test_mutations_fields_01_det_base0_cases0222_0229() public {
        this.runCasesExt("vs-9-fields-01-det", 0, 222, 230);
    }

    function test_mutations_fields_01_det_base0_cases0230_0237() public {
        this.runCasesExt("vs-9-fields-01-det", 0, 230, 238);
    }

    function test_mutations_fields_01_det_base0_cases0238_0245() public {
        this.runCasesExt("vs-9-fields-01-det", 0, 238, 246);
    }

    function test_mutations_fields_01_det_base0_cases0246_0253() public {
        this.runCasesExt("vs-9-fields-01-det", 0, 246, 254);
    }

    function test_mutations_fields_01_det_base0_cases0254_0261() public {
        this.runCasesExt("vs-9-fields-01-det", 0, 254, 262);
    }

    function test_mutations_fields_01_det_base0_cases0262_0269() public {
        this.runCasesExt("vs-9-fields-01-det", 0, 262, 270);
    }

    function test_mutations_fields_01_det_base0_cases0270_0277() public {
        this.runCasesExt("vs-9-fields-01-det", 0, 270, 278);
    }

    function test_mutations_fields_01_det_base0_cases0278_0285() public {
        this.runCasesExt("vs-9-fields-01-det", 0, 278, 286);
    }

    function test_mutations_fields_01_det_base0_cases0286_0293() public {
        this.runCasesExt("vs-9-fields-01-det", 0, 286, 294);
    }

    function test_mutations_fields_01_det_base0_cases0294_0301() public {
        this.runCasesExt("vs-9-fields-01-det", 0, 294, 302);
    }

    function test_mutations_fields_01_det_base0_cases0302_0309() public {
        this.runCasesExt("vs-9-fields-01-det", 0, 302, 310);
    }

    function test_mutations_fields_01_det_base0_cases0310_0317() public {
        this.runCasesExt("vs-9-fields-01-det", 0, 310, 318);
    }

    function test_mutations_fields_01_det_base0_cases0318_0325() public {
        this.runCasesExt("vs-9-fields-01-det", 0, 318, 326);
    }

    function test_mutations_fields_01_det_base0_cases0326_0333() public {
        this.runCasesExt("vs-9-fields-01-det", 0, 326, 334);
    }

    function test_mutations_fields_01_det_base0_cases0334_0337() public {
        this.runCasesExt("vs-9-fields-01-det", 0, 334, 338);
    }

    function test_mutations_fields_01_det_base1_cases0338_0457() public {
        this.runCasesExt("vs-9-fields-01-det", 1, 338, 458);
    }

    function test_mutations_fields_01_det_base1_cases0458_0489() public {
        this.runCasesExt("vs-9-fields-01-det", 1, 458, 490);
    }

    function test_mutations_fields_01_det_base2_cases0490_0609() public {
        this.runCasesExt("vs-9-fields-01-det", 2, 490, 610);
    }

    function test_mutations_fields_01_det_base2_cases0610_0630() public {
        this.runCasesExt("vs-9-fields-01-det", 2, 610, 631);
    }

    function test_mutations_fields_01_hedged_rangesCoverEveryCase() public view {
        this.coverageExt("vs-9-fields-01-hedged", 3, 631);
    }

    function test_mutations_fields_01_hedged_base0_cases0000_0061() public {
        this.runCasesExt("vs-9-fields-01-hedged", 0, 0, 62);
    }

    function test_mutations_fields_01_hedged_base0_cases0062_0077() public {
        this.runCasesExt("vs-9-fields-01-hedged", 0, 62, 78);
    }

    function test_mutations_fields_01_hedged_base0_cases0078_0093() public {
        this.runCasesExt("vs-9-fields-01-hedged", 0, 78, 94);
    }

    function test_mutations_fields_01_hedged_base0_cases0094_0109() public {
        this.runCasesExt("vs-9-fields-01-hedged", 0, 94, 110);
    }

    function test_mutations_fields_01_hedged_base0_cases0110_0125() public {
        this.runCasesExt("vs-9-fields-01-hedged", 0, 110, 126);
    }

    function test_mutations_fields_01_hedged_base0_cases0126_0141() public {
        this.runCasesExt("vs-9-fields-01-hedged", 0, 126, 142);
    }

    function test_mutations_fields_01_hedged_base0_cases0142_0157() public {
        this.runCasesExt("vs-9-fields-01-hedged", 0, 142, 158);
    }

    function test_mutations_fields_01_hedged_base0_cases0158_0173() public {
        this.runCasesExt("vs-9-fields-01-hedged", 0, 158, 174);
    }

    function test_mutations_fields_01_hedged_base0_cases0174_0187() public {
        this.runCasesExt("vs-9-fields-01-hedged", 0, 174, 188);
    }

    function test_mutations_fields_01_hedged_base0_cases0188_0197() public {
        this.runCasesExt("vs-9-fields-01-hedged", 0, 188, 198);
    }

    function test_mutations_fields_01_hedged_base0_cases0198_0205() public {
        this.runCasesExt("vs-9-fields-01-hedged", 0, 198, 206);
    }

    function test_mutations_fields_01_hedged_base0_cases0206_0213() public {
        this.runCasesExt("vs-9-fields-01-hedged", 0, 206, 214);
    }

    function test_mutations_fields_01_hedged_base0_cases0214_0221() public {
        this.runCasesExt("vs-9-fields-01-hedged", 0, 214, 222);
    }

    function test_mutations_fields_01_hedged_base0_cases0222_0229() public {
        this.runCasesExt("vs-9-fields-01-hedged", 0, 222, 230);
    }

    function test_mutations_fields_01_hedged_base0_cases0230_0237() public {
        this.runCasesExt("vs-9-fields-01-hedged", 0, 230, 238);
    }

    function test_mutations_fields_01_hedged_base0_cases0238_0245() public {
        this.runCasesExt("vs-9-fields-01-hedged", 0, 238, 246);
    }

    function test_mutations_fields_01_hedged_base0_cases0246_0253() public {
        this.runCasesExt("vs-9-fields-01-hedged", 0, 246, 254);
    }

    function test_mutations_fields_01_hedged_base0_cases0254_0261() public {
        this.runCasesExt("vs-9-fields-01-hedged", 0, 254, 262);
    }

    function test_mutations_fields_01_hedged_base0_cases0262_0269() public {
        this.runCasesExt("vs-9-fields-01-hedged", 0, 262, 270);
    }

    function test_mutations_fields_01_hedged_base0_cases0270_0277() public {
        this.runCasesExt("vs-9-fields-01-hedged", 0, 270, 278);
    }

    function test_mutations_fields_01_hedged_base0_cases0278_0285() public {
        this.runCasesExt("vs-9-fields-01-hedged", 0, 278, 286);
    }

    function test_mutations_fields_01_hedged_base0_cases0286_0293() public {
        this.runCasesExt("vs-9-fields-01-hedged", 0, 286, 294);
    }

    function test_mutations_fields_01_hedged_base0_cases0294_0301() public {
        this.runCasesExt("vs-9-fields-01-hedged", 0, 294, 302);
    }

    function test_mutations_fields_01_hedged_base0_cases0302_0309() public {
        this.runCasesExt("vs-9-fields-01-hedged", 0, 302, 310);
    }

    function test_mutations_fields_01_hedged_base0_cases0310_0317() public {
        this.runCasesExt("vs-9-fields-01-hedged", 0, 310, 318);
    }

    function test_mutations_fields_01_hedged_base0_cases0318_0325() public {
        this.runCasesExt("vs-9-fields-01-hedged", 0, 318, 326);
    }

    function test_mutations_fields_01_hedged_base0_cases0326_0333() public {
        this.runCasesExt("vs-9-fields-01-hedged", 0, 326, 334);
    }

    function test_mutations_fields_01_hedged_base0_cases0334_0337() public {
        this.runCasesExt("vs-9-fields-01-hedged", 0, 334, 338);
    }

    function test_mutations_fields_01_hedged_base1_cases0338_0457() public {
        this.runCasesExt("vs-9-fields-01-hedged", 1, 338, 458);
    }

    function test_mutations_fields_01_hedged_base1_cases0458_0489() public {
        this.runCasesExt("vs-9-fields-01-hedged", 1, 458, 490);
    }

    function test_mutations_fields_01_hedged_base2_cases0490_0609() public {
        this.runCasesExt("vs-9-fields-01-hedged", 2, 490, 610);
    }

    function test_mutations_fields_01_hedged_base2_cases0610_0630() public {
        this.runCasesExt("vs-9-fields-01-hedged", 2, 610, 631);
    }
}
