from __future__ import annotations
import argparse
import json
import os
import signal
import socket
import threading
from pathlib import Path
from typing import Any, Dict
from bridgeport_crypto import Ed25519GrantVerifier
from bridgeport_dispatcher import AuditChain, BridgeportDispatcher, EchoStubAdapter, GrantRequest
from bridgeport_socket_adapter import bind_loopback_tcp, bind_unix_socket_0660, recv_frame, send_frame


def serve_socket(srv: socket.socket, dispatcher: BridgeportDispatcher, stop_event: threading.Event) -> None:
    srv.settimeout(0.5)
    while not stop_event.is_set():
        try:
            conn, _ = srv.accept()
        except TimeoutError:
            continue
        except OSError:
            break
        with conn:
            conn.settimeout(5.0)
            try:
                msg = recv_frame(conn)
                req = GrantRequest(
                    grant_id=str(msg["grant_id"]),
                    nonce=str(msg["nonce"]),
                    action=str(msg["action"]),
                    payload=dict(msg.get("payload") or {}),
                    expires_at=float(msg["expires_at"]),
                    signature_b64=str(msg.get("signature_b64") or ""),
                    tier=str(msg.get("tier") or "tier1"),
                )
                resp = dispatcher.handle(req)
            except Exception as exc:
                resp = {"ok": False, "error": f"bad_request:{exc}"}
            try:
                send_frame(conn, resp)
            except Exception:
                pass


def load_allowlist(path: str | None, default: set[str]) -> set[str]:
    if not path:
        return set(default)
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return {str(x) for x in data}


def main() -> int:
    parser = argparse.ArgumentParser(description="Fat Corp Bridgeport v1.0.0 daemon")
    parser.add_argument("--pubkey-file", required=True,
                        help="Path to pinned Ed25519 public key (base64, one line, 0600)")
    parser.add_argument("--audit-log", default="bridgeport_audit.jsonl")
    parser.add_argument("--unix-socket", default="", help="Path for 0660 AF_UNIX socket (POSIX/WSL2)")
    parser.add_argument("--tcp-bind", default="", help="Loopback host:port fallback (e.g. 127.0.0.1:9443)")
    parser.add_argument("--tier1-json", default="")
    parser.add_argument("--tier2-json", default="")
    args = parser.parse_args()

    pk_path = Path(args.pubkey_file)
    if not pk_path.is_file():
        raise SystemExit(f"pubkey file not found: {pk_path}")
    try:
        mode = pk_path.stat().st_mode & 0o777
        if os.name == "posix" and (mode & 0o077):
            raise SystemExit(f"pubkey file too open ({oct(mode)}); chmod 600")
    except SystemExit:
        raise
    except Exception:
        pass
    pubkey_b64 = pk_path.read_text(encoding="utf-8").strip().splitlines()[0].strip()
    verifier = Ed25519GrantVerifier(pinned_public_key_b64=pubkey_b64)

    audit = AuditChain(args.audit_log)
    dispatcher = BridgeportDispatcher(
        adapter=EchoStubAdapter(),
        audit=audit,
        verifier=verifier,
        tier1_allowlist=load_allowlist(args.tier1_json or None, {"ping", "status"}),
        tier2_allowlist=load_allowlist(args.tier2_json or None, set()),
        require_signature=True,
    )

    if args.unix_socket:
        srv = bind_unix_socket_0660(args.unix_socket)
    elif args.tcp_bind:
        host, port_s = args.tcp_bind.rsplit(":", 1)
        if host != "127.0.0.1":
            raise SystemExit("refusing_non_loopback_bind")
        srv = bind_loopback_tcp(host, int(port_s))
    else:
        raise SystemExit("specify --unix-socket or --tcp-bind")

    stop_event = threading.Event()
    def _on_sig(_signum: int, _frame: Any) -> None:
        stop_event.set()
    signal.signal(signal.SIGINT, _on_sig)
    signal.signal(signal.SIGTERM, _on_sig)

    try:
        serve_socket(srv, dispatcher, stop_event)
    finally:
        srv.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())