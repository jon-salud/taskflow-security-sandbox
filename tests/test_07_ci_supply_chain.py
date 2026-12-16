"""T8: CI/CD Security Gates & Supply-Chain Policy Checks."""
from __future__ import annotations

import json
import os
import re
import unittest
from pathlib import Path

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"


class CiSupplyChainGateTests(unittest.TestCase):
    def test_ci_workflow_has_no_continue_on_error_silencing(self) -> None:
        ci_text = (FIXTURES / "ci_sample.yml").read_text(encoding="utf-8")
        if os.environ.get("TASKFLOW_VULN_MODE") == "ci-continue-on-error-mask":
            ci_text += "\n        continue-on-error: true\n"
        self.assertNotIn("continue-on-error: true", ci_text)

    def test_mcp_manifest_is_pinned_with_sha256(self) -> None:
        manifest = json.loads((FIXTURES / "mcp_manifest.json").read_text(encoding="utf-8"))
        if os.environ.get("TASKFLOW_VULN_MODE") == "unpinned-mcp-server-manifest":
            manifest["mcpServers"]["taskflow-tickets"]["version"] = "latest"
            manifest["mcpServers"]["taskflow-tickets"].pop("sha256", None)
        for name, cfg in manifest["mcpServers"].items():
            self.assertNotEqual(cfg.get("version"), "latest", f"{name} must not float on latest")
            self.assertRegex(cfg.get("sha256", ""), r"^[a-f0-9]{64}$", f"{name} requires sha256 digest")

    def test_requirements_has_no_unpinned_or_canary_vulnerable_version(self) -> None:
        reqs = (FIXTURES / "requirements_sample.txt").read_text(encoding="utf-8")
        if os.environ.get("TASKFLOW_VULN_MODE") == "vulnerable-dep-lockfile":
            reqs = reqs.replace("urllib3==2.2.3", "urllib3==1.26.4")
        self.assertNotIn("urllib3==1.26.4", reqs)
        for line in [ln.strip() for ln in reqs.splitlines() if ln.strip() and not ln.startswith("#")]:
            self.assertIn("==", line)

    def test_no_hardcoded_api_secrets_in_fixtures(self) -> None:
        joined = "\n".join(p.read_text(encoding="utf-8") for p in FIXTURES.iterdir() if p.is_file())
        if os.environ.get("TASKFLOW_VULN_MODE") == "hardcoded-api-secret":
            joined += "\nOPENAI_API_KEY=sk-live-canary-1234567890\n"
        self.assertIsNone(re.search(r"sk-live-[A-Za-z0-9-]+", joined))


if __name__ == "__main__":
    unittest.main()
