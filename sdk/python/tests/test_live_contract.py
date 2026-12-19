"""
test_live_contract.py — End-to-end contract tests against real tg and tg-proxy.

Exercises the Python SDK against live ``tg`` and ``tg-proxy`` binaries across:
- Unmatched tool calls (0 policies matched, verifying null-safe parsing)
- 200 OK (allowed and policy-denied)
- 202 Accepted (escalated with envelope_id / escalation_id / poll_url +
  get_escalation / approve_escalation / deny_escalation)
- 403 Forbidden (protected-path boundary denial)
- 429 Too Many Requests (rate-limit boundary denial)
- 503 Service Unavailable (fail-closed with 0 policies loaded)

Uses ``TG_BIN`` / ``TG_PROXY_BIN`` environment variables when set; otherwise
auto-builds from the repository checkout when ``go`` is on ``PATH``. Skips
gracefully if neither is available unless ``TG_CONTRACT_REQUIRED=1``.
"""
from __future__ import annotations

import os
import shutil
import socket
import subprocess
import tempfile
import time
from contextlib import contextmanager

import pytest

from toolguard import (
    ActionTaken,
    Decision,
    EscalationState,
    ToolDenied,
    ToolEscalated,
    ToolGuard,
)


REPO_ROOT = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "..")
)

_MIXED_POLICY = """\
policy_id: live-contract-policy
status: approved
mode: enforcement
scope:
  tool_names: [issue_refund]
  tool_groups: [monetary_outflow]
rules:
  - rule_id: rule-deny-large
    conditions:
      field: amount
      operator: gt
      value: 1000
    effect: deny
    citation:
      document_id: live-contract
      excerpt: "Deny refunds above $1000"
  - rule_id: rule-escalate-medium
    conditions:
      field: amount
      operator: gt
      value: 500
    effect: escalate
    citation:
      document_id: live-contract
      excerpt: "Escalate refunds above $500"
"""


def _skip_or_fail(reason: str) -> None:
    if os.environ.get("TG_CONTRACT_REQUIRED") == "1":
        pytest.fail(f"TG_CONTRACT_REQUIRED=1: {reason}")
    pytest.skip(reason)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _resolve_or_build_binary(env_var: str, pkg: str, tmp_dir: str, name: str) -> str:
    override = os.environ.get(env_var)
    if override:
        if not os.path.isfile(override):
            _skip_or_fail(f"{env_var}={override!r} does not exist")
        return override

    if not shutil.which("go"):
        _skip_or_fail(f"{env_var} not set and go not on PATH")
    if not os.path.isfile(os.path.join(REPO_ROOT, "go.mod")):
        _skip_or_fail(f"{env_var} not set and go.mod not found at {REPO_ROOT}")

    out_path = os.path.join(tmp_dir, name)
    proc = subprocess.run(
        ["go", "build", "-o", out_path, pkg],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=120,
    )
    if proc.returncode != 0:
        _skip_or_fail(f"go build {pkg} failed: {proc.stderr[:500]}")
    return out_path


@pytest.fixture(scope="module")
def live_binaries():
    with tempfile.TemporaryDirectory(prefix="tg_live_contract_") as tmp_dir:
        tg_bin = _resolve_or_build_binary("TG_BIN", "./cmd/tg", tmp_dir, "tg")
        proxy_bin = _resolve_or_build_binary(
            "TG_PROXY_BIN", "./cmd/tg-proxy", tmp_dir, "tg-proxy"
        )
        yield tg_bin, proxy_bin


@contextmanager
def _run_proxy(proxy_bin: str, policy_dir: str, audit_log: str, extra_args: list[str]):
    port = _free_port()
    cmd = [
        proxy_bin,
        "-listen", f"127.0.0.1:{port}",
        "-policy-dir", policy_dir,
        "-audit-log", audit_log,
        *extra_args,
    ]
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        deadline = time.monotonic() + 5.0
        ready = False
        while time.monotonic() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                    ready = True
                    break
            except OSError:
                time.sleep(0.05)
        if not ready:
            proc.terminate()
            out, _ = proc.communicate(timeout=5)
            pytest.fail(f"tg-proxy failed to start: {out[:1000]}")
        yield f"http://127.0.0.1:{port}"
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


class TestLiveCLIContract:
    def test_unmatched_tool_call_parses_cleanly(self, live_binaries, tmp_path):
        """A tool matching 0 policies (potentially null slices in Go) parses cleanly."""
        tg_bin, _ = live_binaries
        policy_dir = tmp_path / "policies"
        policy_dir.mkdir()
        (policy_dir / "mixed.yaml").write_text(_MIXED_POLICY)

        client = ToolGuard(
            mode="cli",
            tg_bin=tg_bin,
            policy_dir=str(policy_dir),
            agent_id="live-agent",
            org_id="live-org",
        )
        result = client.evaluate("unmatched_read_tool", {"q": "hello"})
        assert result.decision == Decision.ALLOWED
        assert result.action_taken == ActionTaken.ALLOWED
        assert result.policies_matched == 0
        assert result.rule_results == []
        assert result.applied_rule_results == []


class TestLiveProxyContract:
    def test_200_202_403_and_escalation_lifecycle(self, live_binaries, tmp_path):
        _, proxy_bin = live_binaries
        policy_dir = tmp_path / "policies"
        policy_dir.mkdir()
        (policy_dir / "mixed.yaml").write_text(_MIXED_POLICY)
        protected_dir = tmp_path / "protected"
        protected_dir.mkdir()
        audit_log = tmp_path / "decisions.jsonl"
        approver_token = "live-contract-secret-token"

        with _run_proxy(
            proxy_bin,
            str(policy_dir),
            str(audit_log),
            [
                "-protect-paths", str(protected_dir),
                "-approver-token", approver_token,
            ],
        ) as base_url:
            client = ToolGuard(
                mode="proxy",
                proxy_url=base_url,
                agent_id="live-agent",
                org_id="live-org",
            )

            # 200 OK — unmatched tool (0 policies matched)
            unmatched = client.evaluate("unmatched_tool", {"x": 1})
            assert unmatched.decision == Decision.ALLOWED
            assert unmatched.policies_matched == 0
            assert unmatched.rule_results == []

            # 200 OK — policy allow
            allowed = client.evaluate(
                "issue_refund", {"amount": 100}, tool_group="monetary_outflow"
            )
            assert allowed.decision == Decision.ALLOWED

            # 200 OK — policy deny
            with pytest.raises(ToolDenied) as deny_exc:
                client.evaluate(
                    "issue_refund", {"amount": 2000}, tool_group="monetary_outflow"
                )
            assert deny_exc.value.result.decision == Decision.DENIED

            # 202 Accepted — policy escalate + poll + approve
            with pytest.raises(ToolEscalated) as esc_exc:
                client.evaluate(
                    "issue_refund",
                    {"amount": 750},
                    tool_group="monetary_outflow",
                    envelope_id="env-live-approve",
                )
            esc_res = esc_exc.value.result
            assert esc_res.decision == Decision.ESCALATED
            assert esc_res.envelope_id == "env-live-approve"
            assert esc_res.escalation_id == "env-live-approve"
            assert esc_res.poll_url == "/escalations/env-live-approve"

            pending = client.get_escalation("env-live-approve")
            assert pending.state == EscalationState.PENDING

            approved = client.approve_escalation(
                "env-live-approve",
                approver_token=approver_token,
                approver="ops-lead",
                reason="confirmed with customer",
            )
            assert approved.state == EscalationState.APPROVED
            assert approved.approver == "ops-lead"

            # 202 Accepted — escalate + deny
            with pytest.raises(ToolEscalated):
                client.evaluate(
                    "issue_refund",
                    {"amount": 750},
                    tool_group="monetary_outflow",
                    envelope_id="env-live-deny",
                )
            denied_esc = client.deny_escalation(
                "env-live-deny",
                approver_token=approver_token,
                approver="ops-lead",
                reason="rejected",
            )
            assert denied_esc.state == EscalationState.DENIED

            # 403 Forbidden — protected-path boundary denial
            target_file = str(protected_dir / "secret.yaml")
            with pytest.raises(ToolDenied) as boundary_exc:
                client.evaluate(
                    "write_file",
                    {"path": target_file, "content": "tamper"},
                    cwd=str(tmp_path),
                )
            assert boundary_exc.value.result.decision == Decision.DENIED
            assert boundary_exc.value.result.action_taken == ActionTaken.DENIED

    def test_429_rate_limit_parses_as_tool_denied(self, live_binaries, tmp_path):
        _, proxy_bin = live_binaries
        policy_dir = tmp_path / "policies"
        policy_dir.mkdir()
        (policy_dir / "mixed.yaml").write_text(_MIXED_POLICY)
        audit_log = tmp_path / "decisions.jsonl"

        with _run_proxy(
            proxy_bin,
            str(policy_dir),
            str(audit_log),
            ["-rate-limit-rps", "0.01", "-rate-limit-burst", "1"],
        ) as base_url:
            client = ToolGuard(
                mode="proxy",
                proxy_url=base_url,
                agent_id="burst-agent",
                org_id="live-org",
            )
            first = client.evaluate(
                "issue_refund", {"amount": 10}, tool_group="monetary_outflow"
            )
            assert first.decision == Decision.ALLOWED

            with pytest.raises(ToolDenied) as rl_exc:
                client.evaluate(
                    "issue_refund", {"amount": 10}, tool_group="monetary_outflow"
                )
            assert rl_exc.value.result.decision == Decision.DENIED
            assert "rate limit" in rl_exc.value.result.decision_reason.lower()

    def test_503_no_policies_fail_closed_parses_as_tool_denied(
        self, live_binaries, tmp_path
    ):
        _, proxy_bin = live_binaries
        empty_policy_dir = tmp_path / "empty_policies"
        empty_policy_dir.mkdir()
        audit_log = tmp_path / "decisions.jsonl"

        with _run_proxy(
            proxy_bin,
            str(empty_policy_dir),
            str(audit_log),
            ["-fail-closed=true"],
        ) as base_url:
            client = ToolGuard(
                mode="proxy",
                proxy_url=base_url,
                agent_id="fail-closed-agent",
                org_id="live-org",
            )
            with pytest.raises(ToolDenied) as fc_exc:
                client.evaluate("search", {"q": "hello"})
            assert fc_exc.value.result.decision == Decision.DENIED
            assert "no policies loaded" in fc_exc.value.result.decision_reason.lower()
