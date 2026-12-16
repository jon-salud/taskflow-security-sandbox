# TaskFlow Security Sandbox

A zero-Docker, zero-API-key security testing lab environment for the **Security Testing (Web, API & AI/Agentic Systems)** course.

## Training Setup

> [!IMPORTANT]
> **Authorized Local-Only Pact:** Every security check, HTTP request, and optional proxy test in this sandbox targets **your own local instance on `127.0.0.1` only**. Never point security scanners, scripts, or proxies at employer, customer, or third-party systems without explicit written authorization. Jurisdictional rules vary: **consult local legal and compliance counsel** before testing outside this local sandbox.

### Quick Start (macOS, Linux, Windows & GitHub Codespaces)

1. Click **Use this template** on [`jon-salud/taskflow-security-sandbox`](https://github.com/jon-salud/taskflow-security-sandbox) to create your own repository, then clone it locally (or open it in GitHub Codespaces) and navigate to the repository root.
2. Run the preflight check:

```bash
python3 scripts/doctor.py
```

3. Run the clean verification suite (all tests must pass when no vulnerability modes are enabled):

```bash
python3 -m unittest discover -s tests -v
```

*(Optional: if `pytest` is installed in a virtual environment, `pytest -q` runs the exact same test suite.)*

4. Start the local HTTP server on `127.0.0.1:8790` when running interactive curl or optional local proxy labs:

```bash
python3 src/app.py --host 127.0.0.1 --port 8790
```

5. Activate **one** vulnerability mode at a time to prove a test catches a real weakness:

```bash
TASKFLOW_VULN_MODE=bola-workspace-id python3 -m unittest tests/test_02_access_control_r3.py -v
```

### GitHub Codespaces

Open the repository in Codespaces, run `python3 scripts/doctor.py` in the integrated terminal, and keep any forwarded port (`8790`) set to **Private**. Never expose intentionally vulnerable modes on a public URL.

---

## Seeded Sandbox Fixtures

| User | Tenant | Role | Seeded Records |
|---|---|---|---|
| `alice` | `tenant_a` | `member` | Owns ticket `101` ("Billing webhook timeout") and attachment `att_101` |
| `bob` | `tenant_a` | `member` | Owns ticket `102` ("Dark mode typo"). Has **no** ownership of ticket `101` |
| `admin_a` | `tenant_a` | `admin` | Workspace admin for `tenant_a` |
| `carol` | `tenant_b` | `member` | Owns ticket `201` ("Confidential Tenant B payroll export") and private RAG doc `doc_b1` |

## Harness Specification Contract

Every automated check in `tests/` enforces four explicit rules:
1. **Expected HTTP status & body:** Denied requests must return `401`, `403`, `404`, `400`, or `429` with zero sensitive record fields in the response body.
2. **Seeded fixture state:** Tests start from deterministic fixtures (`alice`, `bob`, `admin_a`, `carol`, `ticket_101`, `ticket_102`, `ticket_201`).
3. **False-positive rule:** Before asserting denial for `bob`, tests verify `alice` can read `ticket_101` (`200 OK`) so a broken server route never masquerades as passing security.
4. **Clean reset:** `POST /api/sandbox/reset` (or `app.reset()` in-process) restores SQLite, rate-limit counters, RAG docs, and agent memory cleanly between tests.
