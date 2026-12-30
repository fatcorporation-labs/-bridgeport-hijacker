from __future__ import annotations
import hashlib
import json
import os
import threading
import time
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Protocol, Set
from bridgeport_crypto import Ed25519GrantVerifier


class BrokerAdapter(Protocol):
    name: str
    def execute(self, action: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        ...


class EchoStubAdapter:
    name = "echo_stub"
    def execute(self, action: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        return {"adapter": self.name, "action": action, "echo": payload, "ok": True}


class AuditChain:
    """Crash-safe, thread-safe append-only hash-chained JSONL log."""
    GENESIS_HASH = "0" * 64

    def __init__(self, path: str = "bridgeport_audit.jsonl") -> None:
        self.path = Path(path)
        self._lock = threading.Lock()
        self.prev_hash = self._load_tail_hash()

    def _load_tail_hash(self) -> str:
        if not self.path.exists():
            return self.GENESIS_HASH
        last_hash = self.GENESIS_HASH
        with self.path.open("r", encoding="utf-8") as f:
            for raw in f:
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    obj = json.loads(raw)
                except Exception:
                    continue
                if "hash" in obj and isinstance(obj["hash"], str):
                    last_hash = obj["hash"]
        return last_hash

    def load_allowed_nonces(self, max_n: int = 4096):
        """Reload previously-allowed nonces from the audit log."""
        if not self.path.exists():
            return []
        seen = []
        with self.path.open("r", encoding="utf-8") as f:
            for raw in f:
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    obj = json.loads(raw)
                except Exception:
                    continue
                ev = obj.get("event") or {}
                if ev.get("status") == "ALLOW" and ev.get("nonce"):
                    seen.append(str(ev["nonce"]))
        return seen[-max_n:]

    def record(self, event: Dict[str, Any]) -> str:
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            entry: Dict[str, Any] = {
                "ts": round(time.time(), 3),
                "prev_hash": self.prev_hash,
                "event": event,
            }
            canonical = json.dumps(entry, sort_keys=True, separators=(",", ":")).encode("utf-8")
            entry_hash = hashlib.sha256(canonical).hexdigest()
            entry["hash"] = entry_hash
            line = (json.dumps(entry, separators=(",", ":")) + "\n").encode("utf-8")
            fd = os.open(str(self.path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                os.write(fd, line)
                os.fsync(fd)
            finally:
                os.close(fd)
            self.prev_hash = entry_hash
            return entry_hash


@dataclass
class GrantRequest:
    grant_id: str
    nonce: str
    action: str
    payload: Dict[str, Any]
    expires_at: float
    signature_b64: str
    tier: str = "tier1"


class BridgeportDispatcher:
    def __init__(
        self,
        adapter: BrokerAdapter,
        audit: AuditChain,
        verifier: Ed25519GrantVerifier | None = None,
        tier1_allowlist: Set[str] | None = None,
        tier2_allowlist: Set[str] | None = None,
        max_nonces: int = 4096,
        require_signature: bool = True,
    ) -> None:
        self.adapter = adapter
        self.audit = audit
        self.verifier = verifier
        self.require_signature = require_signature
        self.tier1_allowlist = tier1_allowlist if tier1_allowlist is not None else {"ping", "status"}
        self.tier2_allowlist = tier2_allowlist if tier2_allowlist is not None else set()
        self.seen_nonces: deque[str] = deque(self.audit.load_allowed_nonces(max_nonces), maxlen=max_nonces)
        self._lock = threading.Lock()

    def _is_allowed(self, tier: str, action: str) -> bool:
        if tier == "tier1":
            return action in self.tier1_allowlist
        if tier == "tier2":
            return action in (self.tier1_allowlist | self.tier2_allowlist)
        return False

    def handle(self, req: GrantRequest) -> Dict[str, Any]:
        with self._lock:
            now = time.time()
            # 1. signature — every tier
            if self.require_signature:
                if self.verifier is None or not self.verifier.verify(
                    grant_id=req.grant_id, nonce=req.nonce, action=req.action,
                    payload=req.payload, expires_at=req.expires_at, tier=req.tier,
                    signature_b64=req.signature_b64,
                ):
                    self.audit.record({"status": "REJECT_SIG", "grant_id": req.grant_id,
                                       "nonce": req.nonce, "tier": req.tier})
                    return {"ok": False, "error": "invalid_signature"}
            # 2. expiry — every tier
            if now > req.expires_at:
                self.audit.record({"status": "REJECT_EXPIRED", "grant_id": req.grant_id,
                                   "nonce": req.nonce, "tier": req.tier})
                return {"ok": False, "error": "grant_expired"}
            # 3. replay — every tier
            if req.nonce in self.seen_nonces:
                self.audit.record({"status": "REJECT_REPLAY", "grant_id": req.grant_id,
                                   "nonce": req.nonce, "tier": req.tier})
                return {"ok": False, "error": "replay_detected"}
            # 4. tier allowlist — every tier
            if not self._is_allowed(req.tier, req.action):
                self.audit.record({"status": "REJECT_POLICY", "grant_id": req.grant_id,
                                   "nonce": req.nonce, "tier": req.tier, "action": req.action})
                return {"ok": False, "error": "action_not_allowed"}
            self.seen_nonces.append(req.nonce)
            # 5. execute
            try:
                result = self.adapter.execute(req.action, req.payload)
                self.audit.record({"status": "ALLOW", "grant_id": req.grant_id,
                                   "nonce": req.nonce, "tier": req.tier, "action": req.action})
                return {"ok": True, "result": result}
            except Exception as exc:
                self.audit.record({"status": "REJECT_EXEC", "grant_id": req.grant_id,
                                   "nonce": req.nonce, "tier": req.tier, "action": req.action,
                                   "reason": str(exc)})
                return {"ok": False, "error": str(exc)}