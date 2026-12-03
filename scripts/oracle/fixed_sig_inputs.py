"""Fixed signature verifier inputs from the historical parity corpus."""

FIXED_SIG_INPUTS = {
    # sig-verify/kind1/forged-digest-zero (a9d869e).
    "sig-verify/kind1/forged-digest-zero": {
        "kind": "0x1",
        "key": (
            "0x0abac80f1c69981bafbba49773777e696a7152ae7b6ce43ad35119d0034931a2"
            "809be5078f0d7f0d8d53c369dde7fc0f0fdafaed417ecc3456053015b98425d4"
        ),
        "digest": "0x0000000000000000000000000000000000000000000000000000000000000000",
        "sig": {
            "kind": "0x1",
            "word0": "0x85f78004576faf699c7f02dd42db8b18f2ab6cbeec0e2437644592aa6a36f63a",
            "word1": "0x42fbc0022bb7d7b4ce3f816ea16dc58c7955b65f7607121bb222c955351b7b1d",
            "authenticatorData": "0x",
            "clientDataFields": "0x",
        },
        "account": "0x7777777777777777777777777777777777777777",
    },
    # sig-verify/kind1/forged-digest-order (a9d869e).
    "sig-verify/kind1/forged-digest-order": {
        "kind": "0x1",
        "key": (
            "0x0abac80f1c69981bafbba49773777e696a7152ae7b6ce43ad35119d0034931a2"
            "809be5078f0d7f0d8d53c369dde7fc0f0fdafaed417ecc3456053015b98425d4"
        ),
        "digest": "0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
        "sig": {
            "kind": "0x1",
            "word0": "0x85f78004576faf699c7f02dd42db8b18f2ab6cbeec0e2437644592aa6a36f63a",
            "word1": "0x42fbc0022bb7d7b4ce3f816ea16dc58c7955b65f7607121bb222c955351b7b1d",
            "authenticatorData": "0x",
            "clientDataFields": "0x",
        },
        "account": "0x7777777777777777777777777777777777777777",
    },
    # sig-verify/kind2/zero-account-digest (a9d869e).
    "sig-verify/kind2/zero-account-digest": {
        "kind": "0x2",
        "key": (
            "0x0998494871c3917b82e6f5d1fe64906b816517e22b536d1b1eda8bfc9cb660d4"
            "6bea47e3ccadc4c801c6cac6e493fd4359f92f024528468c920bcfa1964ccce8"
        ),
        "digest": "0x0000000000000000000000000000000000000000000000000000000000000000",
        "sig": {
            "kind": "0x2",
            "word0": "0x57b3566aad21369adc5abc13c4269156af1ff7bf6ae4d05c13fe485882383829",
            "word1": "0xd5ccb9754e46baf66056c64620cfbfed8c1285ed52f08393124ae518fe33c0e5",
            "authenticatorData": "0x26789e2036611e84aec65045a8506248a895e47fa7dfea50e4ad10c855cbf2b90500000000",
            "clientDataFields": "0x226f726967696e223a2268747470733a2f2f6578616d706c652e696e76616c696422",
        },
        "account": "0x7777777777777777777777777777777777777777",
    },
    # sig-verify/kind3/forged-digest-zero (a9d869e).
    "sig-verify/kind3/forged-digest-zero": {
        "kind": "0x3",
        "key": "0x803d6adfa98ce2f80e17d86abd72fb5372cc35bd",  # gitleaks:allow
        "digest": "0x0000000000000000000000000000000000000000000000000000000000000000",
        "sig": {
            "kind": "0x3",
            "word0": "0x0e45f11f1d69ed7d217c8c1271364173465b3dfde80a5509e055a7621e2da936",
            "word1": "0x8722f88f8eb4f6be90be4609389b20b9a32d9efef4052a84f02ad3b10f16d49b",
            "authenticatorData": "0x",
            "clientDataFields": "0x",
        },
        "account": "0x7777777777777777777777777777777777777777",
    },
    # sig-verify/kind3/forged-digest-order (a9d869e).
    "sig-verify/kind3/forged-digest-order": {
        "kind": "0x3",
        "key": "0x803d6adfa98ce2f80e17d86abd72fb5372cc35bd",  # gitleaks:allow
        "digest": "0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
        "sig": {
            "kind": "0x3",
            "word0": "0x0e45f11f1d69ed7d217c8c1271364173465b3dfde80a5509e055a7621e2da936",
            "word1": "0x8722f88f8eb4f6be90be4609389b20b9a32d9efef4052a84f02ad3b10f16d49b",
            "authenticatorData": "0x",
            "clientDataFields": "0x",
        },
        "account": "0x7777777777777777777777777777777777777777",
    },
    # sig-verify/kind4/zero-account-digest (a9d869e).
    "sig-verify/kind4/zero-account-digest": {
        "kind": "0x4",
        "key": "0xbe94bb19fcd323ee484bef219fcb826c2211c0e4",  # gitleaks:allow
        "digest": "0x0000000000000000000000000000000000000000000000000000000000000000",
        "sig": {
            "kind": "0x4",
            "word0": "0xdb47cc88269c15377be81248d3171145a5e689ccbc323ebc6347cca8d66302ea",
            "word1": "0x7ab95933d5c20f0fafa67f976d031785103a5177590ec27a3d6c5f054452f750",
            "authenticatorData": "0x",
            "clientDataFields": "0x",
        },
        "account": "0x7777777777777777777777777777777777777777",
    },
}


# Fixed second signature words for the two P-256 verdict cases in a9d869e.
FIXED_P256_N_MINUS_S = {
    # sig-verify/kind1/forged-digest-zero, n-minus-s (a9d869e).
    "sig-verify/kind1/forged-digest-zero": bytes.fromhex(
        "bd043ffcd448284c31c07e915e923a734391444e31108c694197016dc747aa34"
    ),
    # sig-verify/kind1/forged-digest-order, n-minus-s (a9d869e).
    "sig-verify/kind1/forged-digest-order": bytes.fromhex(
        "bd043ffcd448284c31c07e915e923a734391444e31108c694197016dc747aa34"
    ),
}
