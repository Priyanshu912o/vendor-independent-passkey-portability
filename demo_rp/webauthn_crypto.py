"""Pure-Python CBOR decoder, ASN.1 DER parser, and NIST P-256 (ES256) ECDSA verifier
for the VIPP Local Demo WebAuthn Relying Party.
"""

from __future__ import annotations

import base64
import hashlib
from typing import Any, Tuple

# NIST P-256 (secp256r1) parameters (FIPS 186-5)
P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P256_A = P256_P - 3
P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
P256_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
P256_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(value: str) -> bytes:
    cleaned = value.strip().replace("+", "-").replace("/", "_")
    pad = "=" * ((4 - len(cleaned) % 4) % 4)
    return base64.urlsafe_b64decode(cleaned + pad)


def cbor_decode_item(buf: bytes, offset: int = 0) -> Tuple[Any, int]:
    """Decodes one CBOR data item starting at `offset`, returning `(value, next_offset)`."""
    if offset >= len(buf):
        raise ValueError("Unexpected end of CBOR buffer")

    initial = buf[offset]
    offset += 1
    major = initial >> 5
    addl = initial & 0x1F

    if addl < 24:
        arg = addl
    elif addl == 24:
        arg = buf[offset]
        offset += 1
    elif addl == 25:
        arg = int.from_bytes(buf[offset : offset + 2], "big")
        offset += 2
    elif addl == 26:
        arg = int.from_bytes(buf[offset : offset + 4], "big")
        offset += 4
    elif addl == 27:
        arg = int.from_bytes(buf[offset : offset + 8], "big")
        offset += 8
    else:
        raise ValueError(f"Unsupported CBOR additional info: {addl}")

    if major == 0:  # unsigned int
        return arg, offset
    if major == 1:  # negative int
        return -1 - arg, offset
    if major == 2:  # byte string
        end = offset + arg
        if end > len(buf):
            raise ValueError("Truncated CBOR byte string")
        return buf[offset:end], end
    if major == 3:  # text string
        end = offset + arg
        if end > len(buf):
            raise ValueError("Truncated CBOR text string")
        return buf[offset:end].decode("utf-8"), end
    if major == 4:  # array
        arr = []
        for _ in range(arg):
            item, offset = cbor_decode_item(buf, offset)
            arr.append(item)
        return arr, offset
    if major == 5:  # map
        mp = {}
        for _ in range(arg):
            k, offset = cbor_decode_item(buf, offset)
            v, offset = cbor_decode_item(buf, offset)
            mp[k] = v
        return mp, offset
    if major == 7:  # simple / bool / null
        if addl == 20:
            return False, offset
        if addl == 21:
            return True, offset
        if addl == 22:
            return None, offset

    raise ValueError(f"Unsupported CBOR major type: {major}")


def parse_authenticator_data(auth_data: bytes) -> dict[str, Any]:
    """Parses binary WebAuthn `authenticatorData` including optional attestedCredentialData."""
    if len(auth_data) < 37:
        raise ValueError("authenticatorData shorter than 37 bytes")

    rp_id_hash = auth_data[0:32]
    flags = auth_data[32]
    sign_count = int.from_bytes(auth_data[33:37], "big")

    parsed: dict[str, Any] = {
        "rpIdHashHex": rp_id_hash.hex(),
        "flagsByteHex": f"0x{flags:02x}",
        "flags": {
            "UP": bool(flags & 0x01),
            "UV": bool(flags & 0x04),
            "BE": bool(flags & 0x08),
            "BS": bool(flags & 0x10),
            "AT": bool(flags & 0x40),
            "ED": bool(flags & 0x80),
        },
        "signCount": sign_count,
    }

    if flags & 0x40:
        if len(auth_data) < 55:
            raise ValueError("Truncated attestedCredentialData")
        aaguid = auth_data[37:53]
        cred_id_len = int.from_bytes(auth_data[53:55], "big")
        cred_end = 55 + cred_id_len
        cred_id = auth_data[55:cred_end]
        cose_key, _ = cbor_decode_item(auth_data, cred_end)
        if cose_key.get(1) != 2 or cose_key.get(3) != -7 or cose_key.get(-1) != 1:
            raise ValueError(f"Expected ES256 P-256 COSE_Key, got {cose_key}")
        x_bytes = cose_key[-2]
        y_bytes = cose_key[-3]
        if len(x_bytes) != 32 or len(y_bytes) != 32:
            raise ValueError("Invalid P-256 coordinate length in COSE_Key")

        parsed["aaguidHex"] = aaguid.hex()
        parsed["credentialIdB64Url"] = b64url_encode(cred_id)
        parsed["publicKeyXHex"] = x_bytes.hex()
        parsed["publicKeyYHex"] = y_bytes.hex()

    return parsed


def parse_der_ecdsa_signature(der: bytes) -> Tuple[int, int]:
    """Decodes an ASN.1 DER-encoded ECDSA `(r, s)` signature."""
    if len(der) < 8 or der[0] != 0x30:
        raise ValueError("Invalid DER ECDSA SEQUENCE header")

    idx = 1
    seq_len = der[idx]
    idx += 1
    if seq_len & 0x80:
        n_len = seq_len & 0x7F
        seq_len = int.from_bytes(der[idx : idx + n_len], "big")
        idx += n_len

    if idx + seq_len != len(der):
        raise ValueError("DER SEQUENCE length mismatch")

    if der[idx] != 0x02:
        raise ValueError("Expected DER INTEGER for r")
    r_len = der[idx + 1]
    r_bytes = der[idx + 2 : idx + 2 + r_len]
    idx += 2 + r_len

    if der[idx] != 0x02:
        raise ValueError("Expected DER INTEGER for s")
    s_len = der[idx + 1]
    s_bytes = der[idx + 2 : idx + 2 + s_len]
    idx += 2 + s_len

    if idx != len(der):
        raise ValueError("Trailing bytes after DER signature")

    r = int.from_bytes(r_bytes, "big")
    s = int.from_bytes(s_bytes, "big")
    return r, s


def is_on_p256_curve(x: int, y: int) -> bool:
    if not (0 <= x < P256_P and 0 <= y < P256_P):
        return False
    return (y * y - (pow(x, 3, P256_P) + P256_A * x + P256_B)) % P256_P == 0


def _point_add(
    p1: Tuple[int, int] | None,
    p2: Tuple[int, int] | None,
) -> Tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % P256_P == 0:
        return None
    if p1 == p2:
        lam = ((3 * x1 * x1 + P256_A) * pow(2 * y1, -1, P256_P)) % P256_P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, -1, P256_P)) % P256_P
    x3 = (lam * lam - x1 - x2) % P256_P
    y3 = (lam * (x1 - x3) - y1) % P256_P
    return (x3, y3)


def scalar_mult_p256(k: int, point: Tuple[int, int] | None) -> Tuple[int, int] | None:
    result: Tuple[int, int] | None = None
    addend = point
    while k > 0:
        if k & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return result


def verify_es256_signature(
    public_x_hex: str,
    public_y_hex: str,
    signed_message: bytes,
    signature_der: bytes,
) -> bool:
    """Verifies an ECDSA P-256 SHA-256 (`ES256`) DER signature."""
    try:
        qx = int(public_x_hex, 16)
        qy = int(public_y_hex, 16)
        if not is_on_p256_curve(qx, qy):
            return False

        r, s = parse_der_ecdsa_signature(signature_der)
        if not (1 <= r < P256_N and 1 <= s < P256_N):
            return False

        z = int.from_bytes(hashlib.sha256(signed_message).digest(), "big")
        w = pow(s, -1, P256_N)
        u1 = (z * w) % P256_N
        u2 = (r * w) % P256_N

        pt = _point_add(
            scalar_mult_p256(u1, (P256_GX, P256_GY)),
            scalar_mult_p256(u2, (qx, qy)),
        )
        if pt is None:
            return False
        return (pt[0] % P256_N) == r
    except Exception:
        return False
