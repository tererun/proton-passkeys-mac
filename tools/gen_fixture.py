#!/usr/bin/env python3
"""テスト用フィクスチャ生成スクリプト。

`pass-cli item list --output json --show-secrets` / `vault list --output json` と同じ形の JSON を、
テスト専用に生成した鍵で作る（実データの鍵は絶対にリポジトリに入れないこと）。

鍵は固定シードから決定的に導出するので、再実行しても差分は出ない。

    pip install msgpack cryptography
    python3 tools/gen_fixture.py
"""

import hashlib
import json
import pathlib

import msgpack
from cryptography.hazmat.primitives.asymmetric import ec

OUT_DIR = pathlib.Path(__file__).resolve().parent.parent / "Core/Tests/ProtonPasskeysCoreTests/Fixtures"
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def test_key(seed: str):
    d = int.from_bytes(hashlib.sha256(f"proton-passkeys-mac fixture {seed}".encode()).digest(), "big") % P256_N
    priv = ec.derive_private_key(d, ec.SECP256R1())
    pub = priv.public_key().public_numbers()
    return d.to_bytes(32, "big"), pub.x.to_bytes(32, "big"), pub.y.to_bytes(32, "big")


def det_bytes(seed: str, n: int) -> list[int]:
    return list(hashlib.sha256(seed.encode()).digest()[:n])


def cose_key(x: bytes, y: bytes, d: bytes, alg: str = "ES256") -> dict:
    """coset の CoseKey を serde で直列化した形（実データで確認済みの t 値）"""

    def label(n):
        return {"t": "int", "c": n}

    crv_inner = [1] + [0] * 15  # i128 リトルエンディアン = 1 (P-256)
    return {
        "kty": {"t": "assign", "c": "EC2"},
        "kid": [],
        "alg": {"t": "assign", "c": alg},
        "kops": [],
        "biv": [],
        "par": [
            [label(-1), {"t": "int", "c": {"inner": crv_inner}}],
            [label(-2), {"t": "bytes", "c": list(x)}],
            [label(-3), {"t": "bytes", "c": list(y)}],
            [label(-4), {"t": "bytes", "c": list(d)}],
        ],
    }


def passkey_content(*, rp: str, user: str, cid: list[int], uhd: list[int], key: dict, version: int = 1) -> list[int]:
    inner = {
        "key": key,
        "cid": cid,
        "rid": rp,
        "uhd": uhd,
        "cnt": None,
        "ext": {"hmac_secret": None},
        "udn": user.split("@")[0],
        "un": user,
    }
    inner_bytes = msgpack.packb(inner, use_bin_type=True)
    # rmp-serde の Vec<u8> 既定表現 = uint の配列
    outer = {"c": list(inner_bytes), "v": version}
    return list(msgpack.packb(outer, use_bin_type=True))


def passkey_entry(*, key_id: str, rp: str, user: str, seed: str, key: dict, version: int = 1) -> dict:
    cid = det_bytes(f"cid {seed}", 16)
    uhd = det_bytes(f"uhd {seed}", 32)
    return {
        "key_id": key_id,
        "content": passkey_content(rp=rp, user=user, cid=cid, uhd=uhd, key=key, version=version),
        "domain": rp,
        "rp_id": rp,
        "rp_name": rp,
        "user_name": user,
        "user_display_name": user.split("@")[0],
        "user_id": uhd,
        "create_time": 1700000000,
        "note": "",
        "credential_id": cid,
        "user_handle": uhd,
        "creation_data": {"os_name": "test", "os_version": "1", "device_name": "fixture", "app_version": "0"},
    }


def login_item(*, item_id: str, title: str, passkeys: list, state: str = "Active") -> dict:
    return {
        "id": item_id,
        "share_id": "SHARE_TEST",
        "vault_id": "VAULT_TEST",
        "content": {
            "title": title,
            "note": "",
            "item_uuid": item_id[:8],
            "content": {
                "Login": {
                    "email": "",
                    "username": "alice@example.com",
                    "password": "",
                    "urls": [],
                    "totp_uri": "",
                    "passkeys": passkeys,
                    "autofill_urls": [],
                }
            },
            "extra_fields": [],
            "platform_specific": None,
            "custom_icon": None,
        },
        "state": state,
        "flags": [],
        "create_time": "2025-01-01T00:00:00",
        "modify_time": "2025-01-01T00:00:00",
        "last_use_time": None,
    }


def main():
    d1, x1, y1 = test_key("1")
    d2, x2, y2 = test_key("2")
    _, x3, y3 = test_key("3")

    items = [
        # 正常
        login_item(item_id="ITEM_OK", title="webauthn.io", passkeys=[
            passkey_entry(key_id="KEY_OK", rp="webauthn.io", user="alice@example.com", seed="ok",
                          key=cose_key(x1, y1, d1)),
        ]),
        # d と x,y が不一致 → スキップされるべき
        login_item(item_id="ITEM_MISMATCH", title="mismatch", passkeys=[
            passkey_entry(key_id="KEY_MISMATCH", rp="mismatch.example", user="bob@example.com", seed="mismatch",
                          key=cose_key(x3, y3, d2)),
        ]),
        # 外側 v=2 → スキップされるべき
        login_item(item_id="ITEM_V2", title="v2", passkeys=[
            passkey_entry(key_id="KEY_V2", rp="v2.example", user="carol@example.com", seed="v2",
                          key=cose_key(x2, y2, d2), version=2),
        ]),
        # ES384 → スキップされるべき
        login_item(item_id="ITEM_ES384", title="es384", passkeys=[
            passkey_entry(key_id="KEY_ES384", rp="es384.example", user="dave@example.com", seed="es384",
                          key=cose_key(x2, y2, d2, alg="ES384")),
        ]),
        # ゴミ箱 → 除外されるべき
        login_item(item_id="ITEM_TRASHED", title="trashed", state="Trashed", passkeys=[
            passkey_entry(key_id="KEY_TRASHED", rp="trashed.example", user="eve@example.com", seed="trashed",
                          key=cose_key(x2, y2, d2)),
        ]),
        # パスキーなし
        login_item(item_id="ITEM_NOPK", title="no passkey", passkeys=[]),
        # 確認コード: 標準欄 + カスタム TOTP 欄 + Hidden 欄（テスト用の公開サンプル secret）
        {**login_item(item_id="ITEM_TOTP", title="totp", passkeys=[]),
         "content": {**login_item(item_id="ITEM_TOTP", title="totp", passkeys=[])["content"],
                     "content": {"Login": {"email": "", "username": "alice", "password": "",
                                           "urls": ["https://github.com/login"],
                                           "totp_uri": "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub",
                                           "passkeys": []}},
                     "extra_fields": [
                         {"name": "確認コード", "content": {"Totp": "otpauth://totp/Backup:alice?secret=GEZDGNBVGY3TQOJQ&issuer=Backup"}},
                         {"name": "PIN", "content": {"Hidden": "0000"}},
                         {"name": "メモ", "content": {"Text": "x"}},
                     ]}},
        # 想定外の形（Login 以外）→ 無視されるべき
        {"id": "ITEM_NOTE", "share_id": "SHARE_TEST", "vault_id": "VAULT_TEST",
         "content": {"title": "note", "content": {"Note": None}}, "state": "Active"},
    ]

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    (OUT_DIR / "item_list.json").write_text(json.dumps({"items": items, "folders": []}, indent=1) + "\n")
    (OUT_DIR / "vault_list.json").write_text(json.dumps({"vaults": [
        {"name": "Personal", "vault_id": "VAULT_TEST", "share_id": "SHARE_TEST"},
    ]}, indent=1) + "\n")
    print(f"wrote fixtures to {OUT_DIR}")


if __name__ == "__main__":
    main()
