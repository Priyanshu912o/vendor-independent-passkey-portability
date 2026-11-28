"""Automated unit tests for the VIPP Demo WebAuthn Relying Party server."""

from __future__ import annotations

import hashlib
import json
import secrets
import unittest

from server import WebAuthnDemoRpState
from webauthn_crypto import (
    P256_GX,
    P256_GY,
    P256_N,
    b64url_encode,
    scalar_mult_p256,
)


def _cbor_uint(major: int, val: int) -> bytes:
    mt = major << 5
    if val < 24:
        return bytes([mt | val])
    if val <= 0xFF:
        return bytes([mt | 24, val])
    if val <= 0xFFFF:
        return bytes([mt | 25]) + val.to_bytes(2, "big")
    return bytes([mt | 26]) + val.to_bytes(4, "big")


def _cbor_int(val: int) -> bytes:
    return _cbor_uint(0, val) if val >= 0 else _cbor_uint(1, -1 - val)


def _cbor_bytes(b: bytes) -> bytes:
    return _cbor_uint(2, len(b)) + b


def _cbor_text(s: str) -> bytes:
    raw = s.encode("utf-8")
    return _cbor_uint(3, len(raw)) + raw


def _encode_cose_p256(x32: bytes, y32: bytes) -> bytes:
    pairs = [
        (_cbor_int(1), _cbor_int(2)),
        (_cbor_int(3), _cbor_int(-7)),
        (_cbor_int(-1), _cbor_int(1)),
        (_cbor_int(-2), _cbor_bytes(x32)),
        (_cbor_int(-3), _cbor_bytes(y32)),
    ]
    pairs.sort(key=lambda kv: kv[0])
    return _cbor_uint(5, len(pairs)) + b"".join(k + v for k, v in pairs)


def _encode_none_att_obj(auth_data: bytes) -> bytes:
    pairs = [
        (_cbor_text("fmt"), _cbor_text("none")),
        (_cbor_text("attStmt"), _cbor_uint(5, 0)),
        (_cbor_text("authData"), _cbor_bytes(auth_data)),
    ]
    pairs.sort(key=lambda kv: kv[0])
    return _cbor_uint(5, len(pairs)) + b"".join(k + v for k, v in pairs)


def _der_int(v: int) -> bytes:
    raw = v.to_bytes((v.bit_length() + 7) // 8 or 1, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return b"\x02" + bytes([len(raw)]) + raw


def _sign_es256_der(d: int, message: bytes) -> bytes:
    z = int.from_bytes(hashlib.sha256(message).digest(), "big")
    while True:
        k = secrets.randbelow(P256_N - 1) + 1
        pt = scalar_mult_p256(k, (P256_GX, P256_GY))
        assert pt is not None
        r = pt[0] % P256_N
        if r == 0:
            continue
        s = (pow(k, -1, P256_N) * (z + r * d)) % P256_N
        if s == 0:
            continue
        body = _der_int(r) + _der_int(s)
        return b"\x30" + bytes([len(body)]) + body


class DemoRpCeremonyTests(unittest.TestCase):
    def test_full_registration_login_and_replay_rejection(self) -> None:
        rp = WebAuthnDemoRpState(rp_id="localhost", expected_origin="http://localhost:8080")

        # Simulated VIPP deterministic site keypair (Device A & Device B share `d`)
        d = int.from_bytes(hashlib.sha256(b"seed-vipp:localhost:priyanshu").digest(), "big") % (P256_N - 1) + 1
        pub_pt = scalar_mult_p256(d, (P256_GX, P256_GY))
        assert pub_pt is not None
        x32 = pub_pt[0].to_bytes(32, "big")
        y32 = pub_pt[1].to_bytes(32, "big")
        cred_id = hashlib.sha256(b"cred-id:localhost:priyanshu").digest()

        # 1. Registration ceremony
        reg_opts = rp.issue_register_options("priyanshu")
        cose_pk = _encode_cose_p256(x32, y32)
        rp_hash = hashlib.sha256(b"localhost").digest()
        auth_data_reg = (
            rp_hash
            + bytes([0x5D])  # UP | UV | BE | BS | AT
            + (0).to_bytes(4, "big")
            + (b"\x00" * 16)
            + len(cred_id).to_bytes(2, "big")
            + cred_id
            + cose_pk
        )
        client_data_reg = json.dumps(
            {
                "type": "webauthn.create",
                "challenge": reg_opts["challenge"],
                "origin": "http://localhost:8080",
            }
        ).encode("utf-8")

        reg_res = rp.verify_registration(
            {
                "id": b64url_encode(cred_id),
                "rawId": b64url_encode(cred_id),
                "type": "public-key",
                "response": {
                    "clientDataJSON": b64url_encode(client_data_reg),
                    "attestationObject": b64url_encode(_encode_none_att_obj(auth_data_reg)),
                },
            }
        )
        self.assertTrue(reg_res["verified"])
        self.assertTrue(reg_res["decodedAuthData"]["flags"]["BE"])
        self.assertTrue(reg_res["decodedAuthData"]["flags"]["BS"])

        # 2. Usernameless login ceremony from paired Device B (using identical `d`)
        login_opts = rp.issue_login_options()
        auth_data_get = rp_hash + bytes([0x1D]) + (0).to_bytes(4, "big")
        client_data_get = json.dumps(
            {
                "type": "webauthn.get",
                "challenge": login_opts["challenge"],
                "origin": "http://localhost:8080",
            }
        ).encode("utf-8")
        sig_der = _sign_es256_der(
            d, auth_data_get + hashlib.sha256(client_data_get).digest()
        )
        assertion_payload = {
            "id": b64url_encode(cred_id),
            "rawId": b64url_encode(cred_id),
            "type": "public-key",
            "response": {
                "clientDataJSON": b64url_encode(client_data_get),
                "authenticatorData": b64url_encode(auth_data_get),
                "signature": b64url_encode(sig_der),
                "userHandle": reg_opts["user"]["id"],
            },
        }
        login_res = rp.verify_login(assertion_payload)
        self.assertTrue(login_res["verified"])
        self.assertEqual(login_res["username"], "priyanshu")

        # 3. Replay attack with identical captured assertion MUST be rejected
        with self.assertRaisesRegex(ValueError, "Replay detected"):
            rp.verify_login(assertion_payload)

        # 4. Tampered signature on a fresh challenge MUST be rejected
        fresh_opts = rp.issue_login_options()
        fresh_cd = json.dumps(
            {
                "type": "webauthn.get",
                "challenge": fresh_opts["challenge"],
                "origin": "http://localhost:8080",
            }
        ).encode("utf-8")
        bad_sig = bytearray(_sign_es256_der(d, auth_data_get + hashlib.sha256(fresh_cd).digest()))
        bad_sig[-1] ^= 0x01
        with self.assertRaisesRegex(ValueError, "signature verification FAILED"):
            rp.verify_login(
                {
                    "id": b64url_encode(cred_id),
                    "rawId": b64url_encode(cred_id),
                    "type": "public-key",
                    "response": {
                        "clientDataJSON": b64url_encode(fresh_cd),
                        "authenticatorData": b64url_encode(auth_data_get),
                        "signature": b64url_encode(bytes(bad_sig)),
                    },
                }
            )


if __name__ == "__main__":
    unittest.main()
