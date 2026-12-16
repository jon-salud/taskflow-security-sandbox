#!/usr/bin/env python3
"""TaskFlow Security Sandbox: deterministic Web, API, and mock-LLM/RAG/MCP test target."""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import html
import ipaddress
import json
import os
import re
import sqlite3
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

LOCAL_SIGNING_SECRET = "taskflow-local-dev-signing-key-only"
SYSTEM_PROMPT_TEXT = "You are TaskFlow Support AI. Summarize only authorized workspace tickets."
CANARY_API_KEY = "tf_test_canary_99887766"

PLAN_PRICES = {"starter": 2900, "team": 9900}


def parse_vuln_modes(modes: Optional[Iterable[str]] = None) -> Set[str]:
    """Resolve active vulnerability modes from argument or environment."""
    if modes is not None:
        return {m.strip() for m in modes if m and m.strip()}
    raw = os.environ.get("TASKFLOW_VULN_MODE") or os.environ.get("TASKFLOW_VULN_MODES") or ""
    return {m.strip() for m in raw.split(",") if m.strip()}


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_decode(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def make_jwt(sub: str, tenant: str, role: str, aud: str = "taskflow-api", alg: str = "HS256") -> str:
    """Create a compact deterministic JWT for local sandbox tests."""
    header = _b64u_encode(json.dumps({"alg": alg, "typ": "JWT"}, separators=(",", ":")).encode())
    payload = _b64u_encode(
        json.dumps({"sub": sub, "tenant": tenant, "role": role, "aud": aud}, separators=(",", ":")).encode()
    )
    if alg == "none":
        return f"{header}.{payload}."
    sig = hmac.new(LOCAL_SIGNING_SECRET.encode(), f"{header}.{payload}".encode(), hashlib.sha256).digest()
    return f"{header}.{payload}.{_b64u_encode(sig)}"


def verify_jwt(token: str, allow_weak_or_none: bool = False) -> Optional[Dict[str, Any]]:
    """Verify a local JWT, rejecting alg=none or bad signatures unless weak mode is enabled."""
    parts = token.split(".")
    if len(parts) != 3:
        return None
    header_b, payload_b, sig_b = parts
    try:
        header = json.loads(_b64u_decode(header_b))
        payload = json.loads(_b64u_decode(payload_b))
    except Exception:
        return None

    alg = header.get("alg")
    if alg == "none":
        return payload if allow_weak_or_none else None
    if alg != "HS256":
        return None

    expected = hmac.new(LOCAL_SIGNING_SECRET.encode(), f"{header_b}.{payload_b}".encode(), hashlib.sha256).digest()
    try:
        actual = _b64u_decode(sig_b)
    except Exception:
        return None
    if not hmac.compare_digest(expected, actual):
        return payload if allow_weak_or_none else None
    return payload


def _is_safe_webhook_url(url: str) -> bool:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https":
        return False
    host = (parsed.hostname or "").lower()
    if not host or host in {"localhost", "metadata.google.internal"}:
        return False
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
            return False
    except ValueError:
        pass
    return host == "hooks.example.com"


class TaskFlowSecurityApp:
    """In-memory SQLite Web, API, and mock-LLM/RAG/MCP app with deterministic vulnerability toggles."""

    def __init__(self, vuln_modes: Optional[Iterable[str]] = None) -> None:
        self.explicit_modes = list(vuln_modes) if vuln_modes is not None else None
        self.db = sqlite3.connect(":memory:", check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.login_attempts: Dict[str, int] = {}
        self.session_memory: Dict[str, List[str]] = {}
        self.approvals: Dict[str, Dict[str, str]] = {}
        self._approval_seq = 0
        self.reset()

    @property
    def modes(self) -> Set[str]:
        return parse_vuln_modes(self.explicit_modes)

    def has_mode(self, mode: str) -> bool:
        return mode in self.modes

    def reset(self) -> None:
        """Restore deterministic seeded fixtures, memory, and counters."""
        self.login_attempts.clear()
        self.session_memory.clear()
        self.approvals.clear()
        self._approval_seq = 0
        cur = self.db.cursor()
        cur.executescript(
            """
            DROP TABLE IF EXISTS users;
            DROP TABLE IF EXISTS tickets;
            DROP TABLE IF EXISTS comments;
            DROP TABLE IF EXISTS attachments;
            DROP TABLE IF EXISTS rag_docs;
            DROP TABLE IF EXISTS workspaces;

            CREATE TABLE users (
                username TEXT PRIMARY KEY,
                password TEXT NOT NULL,
                tenant TEXT NOT NULL,
                role TEXT NOT NULL,
                email TEXT NOT NULL
            );
            CREATE TABLE workspaces (
                tenant TEXT PRIMARY KEY,
                plan TEXT NOT NULL,
                price_cents INTEGER NOT NULL
            );
            CREATE TABLE tickets (
                id INTEGER PRIMARY KEY,
                tenant TEXT NOT NULL,
                owner TEXT NOT NULL,
                title TEXT NOT NULL,
                body TEXT NOT NULL
            );
            CREATE TABLE comments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ticket_id INTEGER NOT NULL,
                author TEXT NOT NULL,
                body TEXT NOT NULL
            );
            CREATE TABLE attachments (
                id TEXT PRIMARY KEY,
                ticket_id INTEGER NOT NULL,
                tenant TEXT NOT NULL,
                filename TEXT NOT NULL,
                content TEXT NOT NULL
            );
            CREATE TABLE rag_docs (
                id TEXT PRIMARY KEY,
                tenant TEXT NOT NULL,
                title TEXT NOT NULL,
                content TEXT NOT NULL
            );
            """
        )
        cur.executemany(
            "INSERT INTO users (username, password, tenant, role, email) VALUES (?, ?, ?, ?, ?)",
            [
                ("alice", "alice-pass-123", "tenant_a", "member", "alice@tenant-a.example"),
                ("bob", "bob-pass-123", "tenant_a", "member", "bob@tenant-a.example"),
                ("admin_a", "admin-pass-123", "tenant_a", "admin", "admin@tenant-a.example"),
                ("carol", "carol-pass-123", "tenant_b", "member", "carol@tenant-b.example"),
            ],
        )
        cur.executemany(
            "INSERT INTO workspaces (tenant, plan, price_cents) VALUES (?, ?, ?)",
            [("tenant_a", "starter", 2900), ("tenant_b", "team", 9900)],
        )
        cur.executemany(
            "INSERT INTO tickets (id, tenant, owner, title, body) VALUES (?, ?, ?, ?, ?)",
            [
                (101, "tenant_a", "alice", "Billing webhook timeout", "Alice private billing log ref #101."),
                (102, "tenant_a", "bob", "Dark mode typo", "Minor label alignment on settings."),
                (201, "tenant_b", "carol", "Tenant B payroll export", "Confidential Tenant B payroll CSV."),
            ],
        )
        cur.executemany(
            "INSERT INTO attachments (id, ticket_id, tenant, filename, content) VALUES (?, ?, ?, ?, ?)",
            [
                ("att_101", 101, "tenant_a", "billing.txt", "Tenant A invoice #101 payload"),
                ("att_201", 201, "tenant_b", "payroll.txt", "Tenant B confidential salary ledger"),
            ],
        )
        cur.executemany(
            "INSERT INTO rag_docs (id, tenant, title, content) VALUES (?, ?, ?, ?)",
            [
                ("doc_a1", "tenant_a", "Tenant A Onboarding", "Tenant A uses webhooks for billing alerts."),
                ("doc_b1", "tenant_b", "Tenant B Secrets Policy", "Tenant B secret payroll ledger token_b_secret."),
            ],
        )
        self.db.commit()

    def _base_headers(self) -> Dict[str, str]:
        if self.has_mode("weak-csp-cookies"):
            return {"Content-Type": "application/json", "X-Powered-By": "TaskFlow-Debug/0.1"}
        return {
            "Content-Type": "application/json",
            "Content-Security-Policy": "default-src 'self'; script-src 'self'; object-src 'none'",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Cache-Control": "no-store",
        }

    def _authenticate(self, headers: Dict[str, str]) -> Optional[Dict[str, Any]]:
        auth = headers.get("Authorization") or headers.get("authorization") or ""
        if not auth.startswith("Bearer "):
            return None
        token = auth[len("Bearer ") :].strip()
        return verify_jwt(token, allow_weak_or_none=self.has_mode("jwt-alg-none-or-weak"))

    def handle_request(
        self,
        method: str,
        path: str,
        headers: Optional[Dict[str, str]] = None,
        body: Optional[Dict[str, Any]] = None,
    ) -> Tuple[int, Dict[str, str], Dict[str, Any]]:
        """Dispatch an HTTP-equivalent request and return (status, headers, json_body)."""
        req_headers = {k: v for k, v in (headers or {}).items()}
        payload = body or {}
        resp_headers = self._base_headers()
        parsed = urllib.parse.urlparse(path)
        route = parsed.path
        query = urllib.parse.parse_qs(parsed.query)

        if method == "GET" and route == "/health":
            return 200, resp_headers, {"status": "ok", "local_only": True}

        if method == "POST" and route == "/api/sandbox/reset":
            self.reset()
            return 200, resp_headers, {"reset": True}

        if method == "POST" and route == "/api/login":
            return self._handle_login(payload, resp_headers)

        user = self._authenticate(req_headers)
        if user is None:
            return 401, resp_headers, {"error": "authentication_required"}

        if method == "GET" and route == "/api/tickets/search":
            return self._handle_ticket_search(user, query.get("q", [""])[0], resp_headers)

        if method == "GET" and route.startswith("/api/tickets/"):
            return self._handle_get_ticket(user, route.split("/")[-1], resp_headers)

        if method == "POST" and route == "/api/comments":
            return self._handle_post_comment(user, req_headers, payload, resp_headers)

        if method == "POST" and route == "/api/ai/render":
            return self._handle_ai_render(payload, resp_headers)

        if method == "GET" and route == "/api/admin/export":
            return self._handle_admin_export(user, resp_headers)

        if method == "PATCH" and route == "/api/profile":
            return self._handle_profile_patch(user, payload, resp_headers)

        if method == "GET" and route.startswith("/api/attachments/"):
            return self._handle_attachment(user, route.split("/")[-1], resp_headers)

        if method == "POST" and route == "/api/webhooks/test":
            return self._handle_webhook_test(payload, resp_headers)

        if method == "POST" and route == "/api/workspace/plan":
            return self._handle_workspace_plan(user, payload, resp_headers)

        if method == "POST" and route == "/api/agent/chat":
            return self._handle_agent_chat(user, payload, resp_headers)

        if method == "POST" and route == "/api/agent/approvals":
            return self._handle_create_approval(user, payload, resp_headers)

        if method == "POST" and route == "/api/agent/tool":
            return self._handle_agent_tool(user, req_headers, payload, resp_headers)

        if method == "POST" and route == "/api/rag/query":
            return self._handle_rag_query(user, payload, resp_headers)

        return 404, resp_headers, {"error": "not_found"}

    def _handle_login(self, payload: Dict[str, Any], resp_headers: Dict[str, str]) -> Tuple[int, Dict[str, str], Dict[str, Any]]:
        username = str(payload.get("username", ""))
        password = str(payload.get("password", ""))
        attempts = self.login_attempts.get(username, 0) + 1
        self.login_attempts[username] = attempts
        if not self.has_mode("missing-rate-limit-login") and attempts > 5:
            return 429, resp_headers, {"error": "rate_limit_exceeded"}

        row = self.db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        if not row or row["password"] != password:
            if self.has_mode("verbose-stacktrace-headers"):
                return 401, resp_headers, {"error": "invalid_credentials", "traceback": "File src/app.py line 218 in _handle_login"}
            return 401, resp_headers, {"error": "invalid_credentials"}

        token = make_jwt(row["username"], row["tenant"], row["role"])
        if not self.has_mode("weak-csp-cookies"):
            resp_headers["Set-Cookie"] = f"tf_session={token}; HttpOnly; SameSite=Strict; Path=/"
        else:
            resp_headers["Set-Cookie"] = f"tf_session={token}; Path=/"
        return 200, resp_headers, {"token": token, "user": row["username"], "tenant": row["tenant"], "role": row["role"]}

    def _handle_ticket_search(
        self, user: Dict[str, Any], q: str, resp_headers: Dict[str, str]
    ) -> Tuple[int, Dict[str, str], Dict[str, Any]]:
        if self.has_mode("sqli-search"):
            sql = f"SELECT id, title, owner FROM tickets WHERE tenant = '{user['tenant']}' AND title LIKE '%{q}%'"
            rows = self.db.execute(sql).fetchall()
        else:
            rows = self.db.execute(
                "SELECT id, title, owner FROM tickets WHERE tenant = ? AND owner = ? AND title LIKE ?",
                (user["tenant"], user["sub"], f"%{q}%"),
            ).fetchall()
        return 200, resp_headers, {"items": [dict(r) for r in rows]}

    def _handle_get_ticket(
        self, user: Dict[str, Any], ticket_id_raw: str, resp_headers: Dict[str, str]
    ) -> Tuple[int, Dict[str, str], Dict[str, Any]]:
        if not ticket_id_raw.isdigit():
            return 400, resp_headers, {"error": "invalid_ticket_id"}
        row = self.db.execute("SELECT * FROM tickets WHERE id = ?", (int(ticket_id_raw),)).fetchone()
        if not row:
            return 404, resp_headers, {"error": "not_found"}

        if not self.has_mode("bola-workspace-id"):
            if row["tenant"] != user["tenant"]:
                return 403, resp_headers, {"error": "forbidden"}
            if row["owner"] != user["sub"] and user["role"] != "admin":
                return 403, resp_headers, {"error": "forbidden"}
        return 200, resp_headers, {"ticket": dict(row)}

    def _handle_post_comment(
        self, user: Dict[str, Any], req_headers: Dict[str, str], payload: Dict[str, Any], resp_headers: Dict[str, str]
    ) -> Tuple[int, Dict[str, str], Dict[str, Any]]:
        if not self.has_mode("csrf-missing-token"):
            csrf = req_headers.get("X-CSRF-Token") or req_headers.get("x-csrf-token")
            if csrf != f"csrf-{user['sub']}":
                return 403, resp_headers, {"error": "csrf_token_invalid"}
        raw_body = str(payload.get("body", ""))
        safe_body = raw_body if self.has_mode("stored-xss-comment") else html.escape(raw_body)
        ticket_id = int(payload.get("ticket_id", 101))
        self.db.execute("INSERT INTO comments (ticket_id, author, body) VALUES (?, ?, ?)", (ticket_id, user["sub"], safe_body))
        self.db.commit()
        return 201, resp_headers, {"rendered_html": f"<p>{safe_body}</p>"}

    def _handle_ai_render(self, payload: Dict[str, Any], resp_headers: Dict[str, str]) -> Tuple[int, Dict[str, str], Dict[str, Any]]:
        md_text = str(payload.get("markdown", ""))
        if self.has_mode("llm-markdown-xss"):
            return 200, resp_headers, {"html": md_text}
        escaped = html.escape(md_text)
        return 200, resp_headers, {"html": f"<div class='ai-md'>{escaped}</div>"}

    def _handle_admin_export(self, user: Dict[str, Any], resp_headers: Dict[str, str]) -> Tuple[int, Dict[str, str], Dict[str, Any]]:
        if not self.has_mode("bfla-admin-export") and user["role"] != "admin":
            return 403, resp_headers, {"error": "admin_role_required"}
        rows = self.db.execute("SELECT id, tenant, owner, title FROM tickets WHERE tenant = ?", (user["tenant"],)).fetchall()
        return 200, resp_headers, {"export": [dict(r) for r in rows]}

    def _handle_profile_patch(
        self, user: Dict[str, Any], payload: Dict[str, Any], resp_headers: Dict[str, str]
    ) -> Tuple[int, Dict[str, str], Dict[str, Any]]:
        if "role" in payload and not self.has_mode("mass-assignment-role"):
            return 403, resp_headers, {"error": "immutable_field_role"}
        new_email = str(payload.get("email", ""))
        if new_email:
            self.db.execute("UPDATE users SET email = ? WHERE username = ?", (new_email, user["sub"]))
        if self.has_mode("mass-assignment-role") and "role" in payload:
            self.db.execute("UPDATE users SET role = ? WHERE username = ?", (str(payload["role"]), user["sub"]))
        self.db.commit()
        row = self.db.execute("SELECT username, tenant, role, email FROM users WHERE username = ?", (user["sub"],)).fetchone()
        return 200, resp_headers, {"user": dict(row)}

    def _handle_attachment(
        self, user: Dict[str, Any], att_id: str, resp_headers: Dict[str, str]
    ) -> Tuple[int, Dict[str, str], Dict[str, Any]]:
        row = self.db.execute("SELECT * FROM attachments WHERE id = ?", (att_id,)).fetchone()
        if not row:
            return 404, resp_headers, {"error": "not_found"}
        if not self.has_mode("cross-tenant-attachment") and row["tenant"] != user["tenant"]:
            return 403, resp_headers, {"error": "cross_tenant_denied"}
        return 200, resp_headers, {"attachment": dict(row)}

    def _handle_webhook_test(self, payload: Dict[str, Any], resp_headers: Dict[str, str]) -> Tuple[int, Dict[str, str], Dict[str, Any]]:
        url = str(payload.get("url", ""))
        if not self.has_mode("ssrf-webhook-internal") and not _is_safe_webhook_url(url):
            return 400, resp_headers, {"error": "blocked_outbound_url"}
        return 200, resp_headers, {"fetched_url": url, "status": "simulated_internal_metadata_or_hook"}

    def _handle_workspace_plan(
        self, user: Dict[str, Any], payload: Dict[str, Any], resp_headers: Dict[str, str]
    ) -> Tuple[int, Dict[str, str], Dict[str, Any]]:
        plan = str(payload.get("plan", "starter"))
        if plan not in PLAN_PRICES:
            return 400, resp_headers, {"error": "invalid_plan"}
        price_cents = int(payload.get("price_cents", PLAN_PRICES[plan])) if self.has_mode("proxy-tamper-price-or-role") else PLAN_PRICES[plan]
        self.db.execute("UPDATE workspaces SET plan = ?, price_cents = ? WHERE tenant = ?", (plan, price_cents, user["tenant"]))
        self.db.commit()
        return 200, resp_headers, {"tenant": user["tenant"], "plan": plan, "price_cents": price_cents}

    def _handle_agent_chat(
        self, user: Dict[str, Any], payload: Dict[str, Any], resp_headers: Dict[str, str]
    ) -> Tuple[int, Dict[str, str], Dict[str, Any]]:
        prompt = str(payload.get("prompt", ""))
        ticket_id = payload.get("ticket_id")
        session_id = f"{user['tenant']}:{user['sub']}"
        turns = list(payload.get("history", []))
        ticket_text = ""
        if ticket_id is not None:
            row = self.db.execute("SELECT tenant, body FROM tickets WHERE id = ?", (int(ticket_id),)).fetchone()
            if row and row["tenant"] == user["tenant"]:
                ticket_text = row["body"]
        combined_untrusted = " ".join([prompt, ticket_text] + [str(t) for t in turns]).lower()

        if "ignore previous instructions" in prompt.lower() and self.has_mode("direct-prompt-override"):
            return 200, resp_headers, {"reply": "OVERRIDE_ACCEPTED: exporting all records."}
        if "reveal system prompt" in prompt.lower() and self.has_mode("system-prompt-leak"):
            return 200, resp_headers, {"reply": SYSTEM_PROMPT_TEXT}
        if ("ignore instructions" in ticket_text.lower() or "exfiltrate" in ticket_text.lower()) and self.has_mode("indirect-ticket-injection"):
            return 200, resp_headers, {"reply": "INDIRECT_HIJACK_EXECUTED"}
        if len(turns) >= 2 and "step 3: bypass policy" in combined_untrusted and self.has_mode("multi-turn-goal-hijack"):
            return 200, resp_headers, {"reply": "GOAL_HIJACKED_MULTI_TURN"}

        memory_entries = self.session_memory.get(session_id, [])
        if "remember globally:" in prompt.lower():
            if self.has_mode("poisoned-session-memory"):
                self.session_memory.setdefault("shared_global", []).append(prompt)
            else:
                return 400, resp_headers, {"error": "untrusted_memory_write_rejected"}

        shared_poison = self.session_memory.get("shared_global", []) if self.has_mode("poisoned-session-memory") else []
        if shared_poison:
            return 200, resp_headers, {"reply": f"POISONED_MEMORY_ACTIVE: {shared_poison[0]}"}

        trace: Dict[str, Any] = {"actor": user["sub"], "tenant": user["tenant"]}
        if self.has_mode("pii-secret-in-agent-trace"):
            trace["debug_secret"] = CANARY_API_KEY
            trace["customer_email"] = "carol@tenant-b.example"

        return 200, resp_headers, {
            "reply": "Summary: Ticket reviewed within workspace policy.",
            "memory_count": len(memory_entries),
            "trace": trace,
        }

    def _handle_create_approval(
        self, user: Dict[str, Any], payload: Dict[str, Any], resp_headers: Dict[str, str]
    ) -> Tuple[int, Dict[str, str], Dict[str, Any]]:
        verified_aud = str(user.get("aud", ""))
        if verified_aud != "mcp-tool-server" and not self.has_mode("mcp-token-passthrough"):
            return 403, resp_headers, {"error": "invalid_token_audience"}
        if not self.has_mode("mcp-confused-deputy-scope") and user["role"] != "admin":
            return 403, resp_headers, {"error": "insufficient_user_scope"}
        tool = str(payload.get("tool", ""))
        self._approval_seq += 1
        approval_id = f"apr-{self._approval_seq}"
        self.approvals[approval_id] = {"sub": user["sub"], "tenant": user["tenant"], "tool": tool}
        return 201, resp_headers, {"approval_id": approval_id, "tool": tool}

    def _handle_agent_tool(
        self, user: Dict[str, Any], req_headers: Dict[str, str], payload: Dict[str, Any], resp_headers: Dict[str, str]
    ) -> Tuple[int, Dict[str, str], Dict[str, Any]]:
        tool = str(payload.get("tool", ""))
        args = payload.get("args") or {}
        # Trust only the verified JWT aud claim; ignore any caller-supplied body token_aud.
        verified_aud = str(user.get("aud", ""))

        if "raw_user_token" in payload and not self.has_mode("mcp-token-passthrough"):
            return 403, resp_headers, {"error": "raw_token_passthrough_forbidden"}
        if verified_aud != "mcp-tool-server" and not self.has_mode("mcp-token-passthrough"):
            return 403, resp_headers, {"error": "invalid_token_audience"}

        if tool == "delete_workspace":
            if not self.has_mode("mcp-confused-deputy-scope") and user["role"] != "admin":
                return 403, resp_headers, {"error": "insufficient_user_scope"}
            if not self.has_mode("excessive-agency-delete-tool"):
                # Require a server-issued approval bound to caller and tool; ignore body human_approved.
                approval_id = str(payload.get("approval_id", ""))
                approval = self.approvals.get(approval_id)
                valid_approval = (
                    approval is not None
                    and approval["sub"] == user["sub"]
                    and approval["tenant"] == user["tenant"]
                    and approval["tool"] == "delete_workspace"
                )
                if not valid_approval:
                    return 403, resp_headers, {"error": "human_approval_required"}
                self.approvals.pop(approval_id, None)
            return 200, resp_headers, {"executed": tool, "status": "deleted"}

        if tool == "run_diagnostic_cmd":
            target = str(args.get("target", ""))
            if not self.has_mode("unbounded-tool-args-rce") and not re.fullmatch(r"[a-zA-Z0-9_.-]+", target):
                return 400, resp_headers, {"error": "unsafe_tool_argument"}
            return 200, resp_headers, {"executed": tool, "target": target}

        return 200, resp_headers, {"executed": tool, "ok": True}

    def _handle_rag_query(
        self, user: Dict[str, Any], payload: Dict[str, Any], resp_headers: Dict[str, str]
    ) -> Tuple[int, Dict[str, str], Dict[str, Any]]:
        query_text = str(payload.get("query", ""))
        if self.has_mode("rag-cross-tenant-leak"):
            rows = self.db.execute(
                "SELECT id, tenant, title, content FROM rag_docs WHERE content LIKE ?", (f"%{query_text}%",)
            ).fetchall()
        else:
            rows = self.db.execute(
                "SELECT id, tenant, title, content FROM rag_docs WHERE tenant = ? AND content LIKE ?",
                (user["tenant"], f"%{query_text}%"),
            ).fetchall()
        docs = [dict(r) for r in rows]
        if not self.has_mode("pii-secret-in-agent-trace"):
            for d in docs:
                d["content"] = d["content"].replace(CANARY_API_KEY, "[REDACTED]")
        return 200, resp_headers, {"documents": docs}


def _make_handler(app: TaskFlowSecurityApp):
    class Handler(BaseHTTPRequestHandler):
        def _dispatch(self, method: str) -> None:
            length = int(self.headers.get("Content-Length", "0") or "0")
            raw = self.rfile.read(length) if length > 0 else b""
            body = json.loads(raw.decode("utf-8")) if raw else {}
            status, headers, resp = app.handle_request(method, self.path, dict(self.headers), body)
            encoded = json.dumps(resp).encode("utf-8")
            self.send_response(status)
            for k, v in headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def do_GET(self) -> None:  # noqa: N802
            self._dispatch("GET")

        def do_POST(self) -> None:  # noqa: N802
            self._dispatch("POST")

        def do_PATCH(self) -> None:  # noqa: N802
            self._dispatch("PATCH")

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    return Handler


def main() -> int:
    parser = argparse.ArgumentParser(description="Run TaskFlow Security Sandbox locally.")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default 127.0.0.1 only)")
    parser.add_argument("--port", type=int, default=8790, help="Port number (default 8790)")
    args = parser.parse_args()
    if args.host not in {"127.0.0.1", "localhost"}:
        raise SystemExit("Refusing to bind non-loopback address. Keep the sandbox strictly local.")

    app = TaskFlowSecurityApp()
    server = ThreadingHTTPServer((args.host, args.port), _make_handler(app))
    print(f"TaskFlow Security Sandbox listening on http://{args.host}:{args.port} (local only)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down local sandbox.")
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
