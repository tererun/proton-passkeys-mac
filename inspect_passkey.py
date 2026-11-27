# verify_key.py
import json
import sys

import msgpack
from cryptography.hazmat.primitives.asymmetric import ec


def unpack(b):
    return msgpack.unpackb(b, raw=False, strict_map_key=False)


d = json.load(sys.stdin)
for pk in d["item"]["content"]["content"]["Login"]["passkeys"]:
    outer = unpack(bytes(pk["content"]))
    inner = unpack(bytes(outer["c"]))
    key = inner["key"]
    print("v:", outer["v"], "kty:", key["kty"]["c"], "alg:", key["alg"]["c"])

    params = {lab["c"]: val for lab, val in key["par"]}
    print(
        "labels:",
        sorted(params.keys()),
        "value types:",
        {k: v["t"] for k, v in params.items()},
    )

    x = bytes(params[-2]["c"])
    y = bytes(params[-3]["c"])
    dd = bytes(params[-4]["c"])
    priv = ec.derive_private_key(int.from_bytes(dd, "big"), ec.SECP256R1())
    pub = priv.public_key().public_numbers()
    print(
        "x match:",
        pub.x.to_bytes(32, "big") == x,
        "y match:",
        pub.y.to_bytes(32, "big") == y,
    )
    print("rp_id == item rid:", inner["rid"])  # ドメインは秘密情報ではないので表示
