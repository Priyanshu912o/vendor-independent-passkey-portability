#!/usr/bin/env python3
"""Self-contained Local Demo WebAuthn Relying Party Server for VIPP evaluation.

Usage with Android phone / emulator over USB or wireless ADB:
    python3 demo_rp/server.py
    adb reverse tcp:8080 tcp:8080
    # Open http://localhost:8080 in Chrome on Device A and Device B
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from webauthn_crypto import (
    b64url_decode,
    b64url_encode,
    cbor_decode_item,
    parse_authenticator_data,
    verify_es256_signature,
)

STATIC_DIR = Path(__file__).parent / "static"


class WebAuthnDemoRpState:
    """In-memory Relying Party state holding challenges and registered public keys."""

    def __init__(self, rp_id: str = "localhost", expected_origin: str = "http://localhost:8080") -> None:
        self.rp_id = rp_id
        self.expected_origin = expected_origin
        self.pending_challenges: dict[str, dict[str, Any]] = {}
        self.credentials_by_id: dict[str, dict[str, Any]] = {}

    def issue_register_options(self, username: str) -> dict[str, Any]:
        username = username.strip() or "priyanshu"
        challenge = b64url_encode(secrets.token_bytes(32))
        # Deterministic user.id per username on the RP side (mirrors GitHub account ID)
        user_id_bytes = hashlib.sha256(f"rp-user:{username}".encode("utf-8")).digest()[:16]
        user_id_b64 = b64url_encode(user_id_bytes)

        self.pending_challenges[challenge] = {
            "type": "webauthn.create",
            "username": username,
            "userIdB64Url": user_id_b64,
            "issuedAt": time.time(),
        }

        existing = [
            {"type": "public-key", "id": cred_id}
            for cred_id, rec in self.credentials_by_id.items()
            if rec["username"] == username
        ]

        return {
            "rp": {"id": self.rp_id, "name": "VIPP Demo Relying Party"},
            "user": {
                "id": user_id_b64,
                "name": username,
                "displayName": username,
            },
            "challenge": challenge,
            "pubKeyCredParams": [
                {"type": "public-key", "alg": -7},   # ES256 (NIST P-256)
                {"type": "public-key", "alg": -257}, # RS256 fallback in standard options
            ],
            "authenticatorSelection": {
                "residentKey": "required",
                "requireResidentKey": True,
                "userVerification": "required",
            },
            "attestation": "none",
            "excludeCredentials": existing,
            "timeout": 60000,
        }

    def verify_registration(self, credential_json: dict[str, Any]) -> dict[str, Any]:
        resp = credential_json.get("response") or {}
        client_data_bytes = b64url_decode(resp["clientDataJSON"])
        client_data = json.loads(client_data_bytes.decode("utf-8"))

        if client_data.get("type") != "webauthn.create":
            raise ValueError("Invalid clientDataJSON.type for registration")

        challenge = client_data.get("challenge", "")
        pending = self.pending_challenges.pop(challenge, None)
        if pending is None or pending["type"] != "webauthn.create":
            raise ValueError("Unknown, expired, or already-consumed registration challenge")

        if client_data.get("origin") != self.expected_origin:
            raise ValueError(
                f"Origin mismatch: expected {self.expected_origin}, got {client_data.get('origin')}"
            )

        att_obj_bytes = b64url_decode(resp["attestationObject"])
        att_obj, _ = cbor_decode_item(att_obj_bytes)
        fmt = att_obj.get("fmt")
        auth_data_bytes: bytes = att_obj["authData"]
        parsed_auth = parse_authenticator_data(auth_data_bytes)

        expected_rp_hash = hashlib.sha256(self.rp_id.encode("utf-8")).hexdigest()
        if parsed_auth["rpIdHashHex"] != expected_rp_hash:
            raise ValueError("rpIdHash mismatch in authenticatorData")

        if not parsed_auth["flags"]["UP"] or not parsed_auth["flags"]["UV"]:
            raise ValueError("User Presence (UP) and User Verification (UV) are required")

        cred_id = parsed_auth["credentialIdB64Url"]
        record = {
            "credentialId": cred_id,
            "username": pending["username"],
            "userIdB64Url": pending["userIdB64Url"],
            "publicKeyXHex": parsed_auth["publicKeyXHex"],
            "publicKeyYHex": parsed_auth["publicKeyYHex"],
            "attestationFmt": fmt,
            "flags": parsed_auth["flags"],
            "signCount": parsed_auth["signCount"],
            "registeredAt": int(time.time()),
        }
        self.credentials_by_id[cred_id] = record
        return {
            "verified": True,
            "credential": record,
            "decodedAuthData": parsed_auth,
        }

    def issue_login_options(self, username: str | None = None) -> dict[str, Any]:
        challenge = b64url_encode(secrets.token_bytes(32))
        self.pending_challenges[challenge] = {
            "type": "webauthn.get",
            "issuedAt": time.time(),
        }

        allow_credentials = []
        if username and username.strip():
            uname = username.strip()
            allow_credentials = [
                {"type": "public-key", "id": cid}
                for cid, rec in self.credentials_by_id.items()
                if rec["username"] == uname
            ]

        return {
            "rpId": self.rp_id,
            "challenge": challenge,
            "allowCredentials": allow_credentials,
            "userVerification": "required",
            "timeout": 60000,
        }

    def verify_login(self, assertion_json: dict[str, Any]) -> dict[str, Any]:
        cred_id = assertion_json.get("id", "")
        stored = self.credentials_by_id.get(cred_id)
        if stored is None:
            raise ValueError(f"Unknown credential ID: {cred_id}")

        resp = assertion_json.get("response") or {}
        client_data_bytes = b64url_decode(resp["clientDataJSON"])
        client_data = json.loads(client_data_bytes.decode("utf-8"))

        if client_data.get("type") != "webauthn.get":
            raise ValueError("Invalid clientDataJSON.type for authentication")

        challenge = client_data.get("challenge", "")
        pending = self.pending_challenges.pop(challenge, None)
        if pending is None or pending["type"] != "webauthn.get":
            raise ValueError("Replay detected: challenge is unknown or was already consumed!")

        if client_data.get("origin") != self.expected_origin:
            raise ValueError(
                f"Origin mismatch: expected {self.expected_origin}, got {client_data.get('origin')}"
            )

        auth_data_bytes = b64url_decode(resp["authenticatorData"])
        parsed_auth = parse_authenticator_data(auth_data_bytes)

        expected_rp_hash = hashlib.sha256(self.rp_id.encode("utf-8")).hexdigest()
        if parsed_auth["rpIdHashHex"] != expected_rp_hash:
            raise ValueError("rpIdHash mismatch in assertion authenticatorData")

        if not parsed_auth["flags"]["UP"] or not parsed_auth["flags"]["UV"]:
            raise ValueError("Assertion missing required UP / UV flags")

        signature_der = b64url_decode(resp["signature"])
        client_data_hash = hashlib.sha256(client_data_bytes).digest()
        signed_payload = auth_data_bytes + client_data_hash

        if not verify_es256_signature(
            stored["publicKeyXHex"],
            stored["publicKeyYHex"],
            signed_payload,
            signature_der,
        ):
            raise ValueError("ECDSA P-256 (ES256) signature verification FAILED")

        return {
            "verified": True,
            "username": stored["username"],
            "credentialId": cred_id,
            "decodedAuthData": parsed_auth,
            "publicKeyPreview": stored["publicKeyXHex"][:16] + "…",
        }


RP_STATE = WebAuthnDemoRpState()


class DemoRpRequestHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        if self.path in ("/", "/index.html"):
            content = (STATIC_DIR / "index.html").read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)
            return

        if self.path == "/api/credentials":
            self._send_json(HTTPStatus.OK, {"credentials": list(RP_STATE.credentials_by_id.values())})
            return

        self.send_error(HTTPStatus.NOT_FOUND)

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length > 0 else b"{}"
        try:
            body = json.loads(raw.decode("utf-8"))
            if self.path == "/webauthn/register/options":
                opts = RP_STATE.issue_register_options(body.get("username", "priyanshu"))
                self._send_json(HTTPStatus.OK, opts)
            elif self.path == "/webauthn/register/verify":
                res = RP_STATE.verify_registration(body)
                self._send_json(HTTPStatus.OK, res)
            elif self.path == "/webauthn/login/options":
                opts = RP_STATE.issue_login_options(body.get("username"))
                self._send_json(HTTPStatus.OK, opts)
            elif self.path == "/webauthn/login/verify":
                res = RP_STATE.verify_login(body)
                self._send_json(HTTPStatus.OK, res)
            else:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Unknown endpoint"})
        except Exception as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"verified": False, "error": str(exc)})

    def _send_json(self, status: HTTPStatus, payload: dict[str, Any]) -> None:
        encoded = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    RP_STATE.expected_origin = f"http://localhost:{port}"
    server = ThreadingHTTPServer(("127.0.0.1", port), DemoRpRequestHandler)
    print(f"VIPP Demo WebAuthn RP running at http://localhost:{port}")
    print(f"For Android phone/emulator testing, run: adb reverse tcp:{port} tcp:{port}")
    server.serve_forever()


if __name__ == "__main__":
    main()
