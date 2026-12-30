from __future__ import annotations
import base64
import hashlib
import json
from dataclasses import dataclass
from typing import Any, Dict
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat


def canonical_grant_bytes(
    grant_id: str, nonce: str, action: str, payload: Dict[str, Any],
    expires_at: float, tier: str,
) -> bytes:
    canonical_obj = {
        "grant_id": grant_id, "nonce": nonce, "action": action,
        "payload": payload, "expires_at": expires_at, "tier": tier,
    }
    return json.dumps(canonical_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def generate_keypair_b64() -> tuple[str, str]:
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    priv_b64 = base64.b64encode(
        priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    ).decode("ascii")
    pub_b64 = base64.b64encode(
        pub.public_bytes(Encoding.Raw, PublicFormat.Raw)
    ).decode("ascii")
    return priv_b64, pub_b64


def sign_grant_b64(
    private_key_b64: str, grant_id: str, nonce: str, action: str,
    payload: Dict[str, Any], expires_at: float, tier: str,
) -> str:
    raw_priv = base64.b64decode(private_key_b64, validate=True)
    priv = Ed25519PrivateKey.from_private_bytes(raw_priv)
    msg = canonical_grant_bytes(grant_id, nonce, action, payload, expires_at, tier)
    sig = priv.sign(msg)
    return base64.b64encode(sig).decode("ascii")


@dataclass(frozen=True)
class Ed25519GrantVerifier:
    pinned_public_key_b64: str

    def _load_key(self) -> Ed25519PublicKey:
        raw = base64.b64decode(self.pinned_public_key_b64, validate=True)
        return Ed25519PublicKey.from_public_bytes(raw)

    def verify(
        self, grant_id: str, nonce: str, action: str, payload: Dict[str, Any],
        expires_at: float, tier: str, signature_b64: str,
    ) -> bool:
        if not signature_b64:
            return False
        try:
            pub = self._load_key()
            sig = base64.b64decode(signature_b64, validate=True)
            msg = canonical_grant_bytes(grant_id, nonce, action, payload, expires_at, tier)
            pub.verify(sig, msg)
            return True
        except (ValueError, InvalidSignature):
            return False


def payload_sha256(payload: Dict[str, Any]) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()