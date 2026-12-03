// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

// Raw-entry tags of the library harness: a raw call is `tag(4) || payload`, with tag = bytes4(keccak256("harness.<name>")).

bytes4 constant HTAG_U8 = bytes4(keccak256("harness.u8"));
bytes4 constant HTAG_U16 = bytes4(keccak256("harness.u16"));
bytes4 constant HTAG_U24 = bytes4(keccak256("harness.u24"));
bytes4 constant HTAG_U32 = bytes4(keccak256("harness.u32"));
bytes4 constant HTAG_U40 = bytes4(keccak256("harness.u40"));
bytes4 constant HTAG_B20 = bytes4(keccak256("harness.b20"));
bytes4 constant HTAG_B32 = bytes4(keccak256("harness.b32"));
bytes4 constant HTAG_VALID_UNTIL = bytes4(keccak256("harness.validUntil"));
bytes4 constant HTAG_HDR = bytes4(keccak256("harness.hdr"));
bytes4 constant HTAG_CURVE_OPENING = bytes4(keccak256("harness.curveOpening"));
bytes4 constant HTAG_CURVE_SIG = bytes4(keccak256("harness.curveSig"));
bytes4 constant HTAG_CALLS = bytes4(keccak256("harness.calls"));
bytes4 constant HTAG_CALLS_HASH = bytes4(keccak256("harness.callsHash"));
bytes4 constant HTAG_UPDATE_BLOCK = bytes4(keccak256("harness.updateBlock"));
bytes4 constant HTAG_UPDATE_HEAD = bytes4(keccak256("harness.updateHead"));
bytes4 constant HTAG_HASH_OPENING = bytes4(keccak256("harness.hashOpening"));
bytes4 constant HTAG_PQ_SIG = bytes4(keccak256("harness.pqSig"));
bytes4 constant HTAG_PQ_PAIR = bytes4(keccak256("harness.pqPair"));
bytes4 constant HTAG_K_UPDATE_SPEND = bytes4(keccak256("harness.kUpdateSpend"));
bytes4 constant HTAG_K_PQ_CERT = bytes4(keccak256("harness.kPqCert"));
bytes4 constant HTAG_K_MIGRA = bytes4(keccak256("harness.kMigra"));
bytes4 constant HTAG_OP = bytes4(keccak256("harness.op"));
bytes4 constant HTAG_PQ_OPENING = bytes4(keccak256("harness.pqOpening"));
// Same input as HTAG_OP, parsed with MODE_PQ on: only the CertOpening of SEL_PQ_CERT changes (PqOpening).
bytes4 constant HTAG_OP_MODE_PQ = bytes4(keccak256("harness.opModePq"));

// Raw-entry tags of LibHarnessExt: `tag(4) || off(4) || input`, or `tag(4) || off(4) || param(1) || input` for
// pqProof (expected index), pqProofs (mask), birthCurveProofs (n) and certificate (modePq).
bytes4 constant HTAG_RESERVE_TAIL = bytes4(keccak256("harness.reserveTail"));
bytes4 constant HTAG_PQ_PROOF = bytes4(keccak256("harness.pqProof"));
bytes4 constant HTAG_PQ_PROOFS = bytes4(keccak256("harness.pqProofs"));
bytes4 constant HTAG_BIRTH_CURVE_PROOFS = bytes4(keccak256("harness.birthCurveProofs"));
bytes4 constant HTAG_BIRTH_SEGMENT = bytes4(keccak256("harness.birthSegment"));
bytes4 constant HTAG_ENTRY_PREFIX = bytes4(keccak256("harness.entryPrefix"));
bytes4 constant HTAG_CERTIFICATE = bytes4(keccak256("harness.certificate"));
