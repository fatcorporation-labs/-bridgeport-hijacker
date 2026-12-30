from __future__ import annotations
import hashlib
import json
import sys


def verify_chain(path: str) -> bool:
    prev_hash = "0" * 64
    with open(path, "r", encoding="utf-8") as f:
        for line_no, raw in enumerate(f, start=1):
            raw = raw.strip()
            if not raw:
                continue
            try:
                entry = json.loads(raw)
            except Exception:
                print(f"FAIL line {line_no}: invalid json")
                return False
            recorded_hash = entry.pop("hash", None)
            if entry.get("prev_hash") != prev_hash:
                print(f"FAIL line {line_no}: prev_hash mismatch")
                return False
            canonical = json.dumps(entry, sort_keys=True, separators=(",", ":")).encode("utf-8")
            expected_hash = hashlib.sha256(canonical).hexdigest()
            if recorded_hash != expected_hash:
                print(f"FAIL line {line_no}: hash mismatch")
                return False
            prev_hash = recorded_hash
    print("OK: audit chain verified")
    return True


def main() -> int:
    target = sys.argv[1] if len(sys.argv) > 1 else "bridgeport_audit.jsonl"
    return 0 if verify_chain(target) else 1


if __name__ == "__main__":
    raise SystemExit(main())