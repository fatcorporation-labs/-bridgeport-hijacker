from __future__ import annotations
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path
from bridgeport_crypto import Ed25519GrantVerifier, generate_keypair_b64, sign_grant_b64
from bridgeport_daemon import serve_socket
from bridgeport_dispatcher import AuditChain, BridgeportDispatcher, EchoStubAdapter, GrantRequest
from bridgeport_socket_adapter import bind_loopback_tcp, recv_frame, send_frame
from verify_audit_chain import verify_chain


class BridgeportV1Tests(unittest.TestCase):
    def test_crypto_allowlist_replay_expiry_and_restart_chain(self) -> None:
        priv_b64, pub_b64 = generate_keypair_b64()
        verifier = Ed25519GrantVerifier(pinned_public_key_b64=pub_b64)
        with tempfile.TemporaryDirectory() as tmp:
            log_path = str(Path(tmp) / "audit.jsonl")
            dispatcher = BridgeportDispatcher(
                adapter=EchoStubAdapter(),
                audit=AuditChain(log_path),
                verifier=verifier,
                tier1_allowlist={"ping", "status"},
                tier2_allowlist={"restart_worker"},
            )
            exp = time.time() + 60

            # bad sig rejected before nonce recording
            bad = GrantRequest("g-bad", "n-1", "ping", {}, exp, "AAAA", "tier1")
            self.assertEqual(dispatcher.handle(bad)["error"], "invalid_signature")

            # valid tier1
            sig1 = sign_grant_b64(priv_b64, "g-1", "n-1", "ping", {"x": 1}, exp, "tier1")
            r1 = dispatcher.handle(GrantRequest("g-1", "n-1", "ping", {"x": 1}, exp, sig1, "tier1"))
            self.assertTrue(r1["ok"])

            # replay rejected
            r1_rep = dispatcher.handle(GrantRequest("g-1", "n-1", "ping", {"x": 1}, exp, sig1, "tier1"))
            self.assertEqual(r1_rep["error"], "replay_detected")

            # tier escalation rejected
            sig2 = sign_grant_b64(priv_b64, "g-2", "n-2", "restart_worker", {}, exp, "tier1")
            r2 = dispatcher.handle(GrantRequest("g-2", "n-2", "restart_worker", {}, exp, sig2, "tier1"))
            self.assertEqual(r2["error"], "action_not_allowed")

            # valid tier2
            sig3 = sign_grant_b64(priv_b64, "g-3", "n-3", "restart_worker", {}, exp, "tier2")
            r3 = dispatcher.handle(GrantRequest("g-3", "n-3", "restart_worker", {}, exp, sig3, "tier2"))
            self.assertTrue(r3["ok"])

            # expired rejected
            exp_old = time.time() - 5
            sig4 = sign_grant_b64(priv_b64, "g-4", "n-4", "ping", {}, exp_old, "tier1")
            r4 = dispatcher.handle(GrantRequest("g-4", "n-4", "ping", {}, exp_old, sig4, "tier1"))
            self.assertEqual(r4["error"], "grant_expired")

            # restart AuditChain and append -> chain must remain valid
            dispatcher2 = BridgeportDispatcher(
                adapter=EchoStubAdapter(),
                audit=AuditChain(log_path),
                verifier=verifier,
            )
            sig5 = sign_grant_b64(priv_b64, "g-5", "n-5", "status", {}, exp, "tier1")
            self.assertTrue(dispatcher2.handle(GrantRequest("g-5", "n-5", "status", {}, exp, sig5, "tier1"))["ok"])
            self.assertTrue(verify_chain(log_path))

    def test_loopback_socket_roundtrip(self) -> None:
        priv_b64, pub_b64 = generate_keypair_b64()
        verifier = Ed25519GrantVerifier(pinned_public_key_b64=pub_b64)
        with tempfile.TemporaryDirectory() as tmp:
            log_path = str(Path(tmp) / "sock_audit.jsonl")
            dispatcher = BridgeportDispatcher(
                adapter=EchoStubAdapter(),
                audit=AuditChain(log_path),
                verifier=verifier,
            )
            srv = bind_loopback_tcp("127.0.0.1", 0)
            host, port = srv.getsockname()
            stop = threading.Event()
            t = threading.Thread(target=serve_socket, args=(srv, dispatcher, stop), daemon=True)
            t.start()
            try:
                exp = time.time() + 60
                sig = sign_grant_b64(priv_b64, "g-sock", "n-sock", "ping", {"hello": "bridgeport"}, exp, "tier1")
                with socket.create_connection((host, port), timeout=5.0) as conn:
                    send_frame(conn, {
                        "grant_id": "g-sock",
                        "nonce": "n-sock",
                        "action": "ping",
                        "payload": {"hello": "bridgeport"},
                        "expires_at": exp,
                        "signature_b64": sig,
                        "tier": "tier1",
                    })
                    resp = recv_frame(conn)
                self.assertTrue(resp["ok"])
                self.assertTrue(verify_chain(log_path))
            finally:
                stop.set()
                srv.close()
                t.join(timeout=2.0)


if __name__ == "__main__":
    unittest.main()