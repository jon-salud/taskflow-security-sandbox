#!/usr/bin/env python3
"""Preflight check for TaskFlow Security Sandbox."""
from __future__ import annotations

import importlib.util
import os
import socket
import sqlite3
import sys
from pathlib import Path

SANDBOX_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = SANDBOX_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))


def main() -> int:
    failures = []
    warnings = []

    print("TaskFlow Security Sandbox Doctor")
    print("=" * 40)

    py_ok = sys.version_info >= (3, 9)
    print(f"[{'PASS' if py_ok else 'FAIL'}] Python >= 3.9: {sys.version.split()[0]}")
    if not py_ok:
        failures.append("Python 3.9 or newer is required.")

    try:
        conn = sqlite3.connect(":memory:")
        conn.execute("SELECT 1").fetchone()
        conn.close()
        print(f"[PASS] SQLite3 available: {sqlite3.sqlite_version}")
    except Exception as exc:  # pragma: no cover
        print(f"[FAIL] SQLite3 error: {exc}")
        failures.append("SQLite3 failed to initialize.")

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        print(f"[PASS] Loopback bind check (127.0.0.1:{port})")
    except Exception as exc:
        print(f"[FAIL] Loopback bind failed: {exc}")
        failures.append("Cannot bind local loopback socket on 127.0.0.1.")

    try:
        from app import TaskFlowSecurityApp  # noqa: WPS433

        sandbox = TaskFlowSecurityApp()
        status, _, body = sandbox.handle_request("GET", "/health")
        assert status == 200 and body.get("status") == "ok"
        print("[PASS] TaskFlowSecurityApp in-process import and health check")
    except Exception as exc:
        print(f"[FAIL] Sandbox app import failed: {exc}")
        failures.append(f"Cannot import src/app.py: {exc}")

    if importlib.util.find_spec("pytest") is not None:
        print("[PASS] Optional runner pytest is installed")
    else:
        msg = "pytest not found (optional: python3 -m unittest discover -s tests works out of the box)"
        print(f"[WARN] {msg}")
        warnings.append(msg)

    active_mode = os.environ.get("TASKFLOW_VULN_MODE") or os.environ.get("TASKFLOW_VULN_MODES")
    if active_mode:
        print(f"[INFO] Active TASKFLOW_VULN_MODE(S): {active_mode}")

    print("-" * 40)
    if failures:
        print(f"Doctor failed ({len(failures)} error(s)): " + "; ".join(failures))
        return 1
    print(f"Doctor ready ({len(warnings)} optional warning(s)). Local-only target: 127.0.0.1")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
