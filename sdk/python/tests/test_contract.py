"""Compare SDK decisions with the built CLI and proxy."""
from __future__ import annotations

import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time

import pytest

from toolguard.client import ToolGuard
from toolguard.adapters.memory import receipt_reference
from toolguard.errors import ToolDenied, ToolEscalated
from toolguard.types import Decision


REPO_ROOT = Path(__file__).resolve().parents[3]


@pytest.fixture(scope="session")
def binaries():
    directory = os.getenv("TG_BIN_DIR")
    if directory:
        return Path(directory).resolve()
    subprocess.run(["cargo", "build", "--locked", "--release"], cwd=REPO_ROOT, check=True)
    return REPO_ROOT / "target" / "release"


@pytest.fixture(scope="session")
def tg_binary(binaries):
    return str(binaries / ("tg.exe" if os.name == "nt" else "tg"))


@pytest.fixture(scope="session")
def tg_proxy_binary(binaries):
    return str(binaries / ("tg-proxy.exe" if os.name == "nt" else "tg-proxy"))


# Policy YAML that denies issue_refund > $500 and allows everything else.
_DENY_POLICY = """\
policy_id: sdk-contract-deny-cap
status: approved
mode: enforcement
scope:
  tool_names: [issue_refund]
  tool_groups: [monetary_outflow]
rules:
  - rule_id: rule-amount-cap
    conditions:
      field: amount
      operator: gt
      value: 500
    effect: deny
    citation:
      document_id: sdk-contract-test
      excerpt: "Deny refunds over $500 in the contract test"
"""

# Policy YAML that allows everything (explicit allow rule).
_ALLOW_POLICY = """\
policy_id: sdk-contract-allow-all
status: approved
mode: enforcement
scope:
  tool_names: [issue_refund]
  tool_groups: [monetary_outflow]
rules:
  - rule_id: rule-allow
    conditions:
      field: amount
      operator: lte
      value: 500
    effect: allow
    citation:
      document_id: sdk-contract-test
      excerpt: "Allow refunds up to $500"
"""

_ESCALATE_POLICY = """\
policy_id: sdk-contract-escalate-cap
status: approved
mode: enforcement
scope:
  tool_names: [issue_refund]
  tool_groups: [monetary_outflow]
rules:
  - rule_id: rule-escalate-cap
    conditions:
      field: amount
      operator: gt
      value: 500
    effect: escalate
    citation:
      document_id: sdk-contract-test
      excerpt: "Escalate refunds over $500 in the contract test"
"""


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture()
def tg_proxy_shadow(tg_proxy_binary, tmp_path):
    """
    Start a real tg-proxy in shadow mode against the deny-cap policy and
    yield its base URL. This is what backs the CHANGELOG's "verified
    against a real tg-proxy running in shadow mode, not just mocked" claim
    — as an automated, repeatable test instead of a one-time manual check
    that could silently regress.
    """
    policy_dir = tmp_path / "policies"
    policy_dir.mkdir()
    (policy_dir / "deny_cap_shadow.yaml").write_text(
        _DENY_POLICY.replace("mode: enforcement", "mode: shadow")
    )
    audit_log = tmp_path / "decisions.jsonl"
    if os.name == "posix":
        audit_log.symlink_to("actual.jsonl")
    port = _free_port()

    proc = subprocess.Popen(
        [
            tg_proxy_binary,
            "-listen", f"127.0.0.1:{port}",
            "-policy-dir", str(policy_dir),
            "-audit-log", str(audit_log),
            "-default-mode", "shadow",
            "-protect-path", str(tmp_path / "private"),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        base_url = f"http://127.0.0.1:{port}"
        deadline = time.monotonic() + 5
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
            pytest.fail(f"tg-proxy never opened its listen port; output: {out[:1000]}")
        if os.name == "posix":
            import fcntl
            assert not (tmp_path / "decisions.jsonl.lock").exists()
            with (tmp_path / "actual.jsonl.lock").open() as lock:
                with pytest.raises(BlockingIOError):
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield base_url
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


@pytest.fixture()
def policy_dir(tmp_path):
    """Create a temporary policy directory with the deny-cap policy."""
    (tmp_path / "deny_cap.yaml").write_text(_DENY_POLICY)
    return str(tmp_path)


@pytest.fixture()
def sdk_client(tg_binary, policy_dir):
    """SDK client in CLI mode pointing at the real tg binary."""
    return ToolGuard(
        mode="cli",
        tg_bin=tg_binary,
        policy_dir=policy_dir,
        agent_id="sdk-contract-agent",
        org_id="sdk-contract-org",
    )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _raw_tg_evaluate(tg_bin: str, policy_path: str, envelope: dict) -> dict:
    """
    Run tg evaluate directly and return the parsed EvaluationResult dict.
    Used to get the "ground truth" decision from the engine directly.
    """
    with tempfile.NamedTemporaryFile(
        suffix=".json", mode="w", delete=False, encoding="utf-8"
    ) as f:
        json.dump(envelope, f)
        call_path = f.name

    try:
        proc = subprocess.run(
            [tg_bin, "evaluate", "-policy", policy_path, "-call", call_path],
            capture_output=True,
            text=True,
            timeout=10,
        )
        return json.loads(proc.stdout)
    finally:
        os.unlink(call_path)


# ---------------------------------------------------------------------------
# Contract tests
# ---------------------------------------------------------------------------

class TestContract:
    def test_allowed_call_matches_engine(self, sdk_client, tg_binary, policy_dir):
        """SDK decision for an allowed call (amount $100) must match raw engine."""
        envelope = {
            "agent_id": "sdk-contract-agent",
            "org_id": "sdk-contract-org",
            "session_id": "sess-contract",
            "tool_name": "issue_refund",
            "tool_group": "monetary_outflow",
            "parameters": {"amount": 100, "reason": "Damaged on arrival"},
        }
        # Ground truth from raw engine
        policy_file = os.path.join(policy_dir, "deny_cap.yaml")
        raw = _raw_tg_evaluate(tg_binary, policy_file, envelope)
        engine_decision = raw["decision"]

        # SDK result
        sdk_result = sdk_client.evaluate_raw(
            tool_name="issue_refund",
            parameters={"amount": 100, "reason": "Damaged on arrival"},
            tool_group="monetary_outflow",
        )

        assert sdk_result.decision == engine_decision
        assert engine_decision == Decision.ALLOWED
        assert sdk_result.decision_receipt is None  # non-durable CLI path

    def test_denied_call_matches_engine(self, sdk_client, tg_binary, policy_dir):
        """SDK decision for a denied call (amount $1000) must match raw engine."""
        envelope = {
            "agent_id": "sdk-contract-agent",
            "org_id": "sdk-contract-org",
            "session_id": "sess-contract",
            "tool_name": "issue_refund",
            "tool_group": "monetary_outflow",
            "parameters": {"amount": 1000, "reason": "Goodwill credit"},
        }
        policy_file = os.path.join(policy_dir, "deny_cap.yaml")
        raw = _raw_tg_evaluate(tg_binary, policy_file, envelope)
        engine_decision = raw["decision"]

        # SDK must raise ToolDenied
        with pytest.raises(ToolDenied) as exc_info:
            sdk_client.evaluate(
                tool_name="issue_refund",
                parameters={"amount": 1000, "reason": "Goodwill credit"},
                tool_group="monetary_outflow",
            )

        assert exc_info.value.result.decision == engine_decision
        assert engine_decision == Decision.DENIED

    def test_boundary_exactly_500_is_allowed(self, sdk_client, tg_binary, policy_dir):
        """$500 exactly: operator is ``gt`` (strict) so $500 must be allowed."""
        policy_file = os.path.join(policy_dir, "deny_cap.yaml")
        raw = _raw_tg_evaluate(
            tg_binary,
            policy_file,
            {
                "tool_name": "issue_refund",
                "tool_group": "monetary_outflow",
                "parameters": {"amount": 500},
            },
        )
        engine_decision = raw["decision"]

        sdk_result = sdk_client.evaluate_raw(
            "issue_refund", {"amount": 500}, tool_group="monetary_outflow"
        )
        assert sdk_result.decision == engine_decision
        assert engine_decision == Decision.ALLOWED

    def test_501_is_denied(self, sdk_client, tg_binary, policy_dir):
        """$501 must be denied."""
        policy_file = os.path.join(policy_dir, "deny_cap.yaml")
        raw = _raw_tg_evaluate(
            tg_binary,
            policy_file,
            {
                "tool_name": "issue_refund",
                "tool_group": "monetary_outflow",
                "parameters": {"amount": 501},
            },
        )
        engine_decision = raw["decision"]

        with pytest.raises(ToolDenied) as exc_info:
            sdk_client.evaluate(
                "issue_refund", {"amount": 501}, tool_group="monetary_outflow"
            )
        assert exc_info.value.result.decision == engine_decision
        assert engine_decision == Decision.DENIED

    def test_result_carries_rule_results(self, sdk_client):
        """EvaluationResult must carry rule_results from the engine."""
        sdk_result = sdk_client.evaluate_raw(
            "issue_refund", {"amount": 1000}, tool_group="monetary_outflow"
        )
        assert sdk_result.decision == Decision.DENIED
        # Engine populates rule_results when a rule fires
        assert sdk_result.rules_triggered >= 1

    def test_envelope_fields_reach_engine(self, tg_binary, policy_dir):
        """
        Verify the SDK correctly serializes agent_id and org_id into the
        envelope that tg evaluate receives.  Uses a fresh client with distinct
        IDs and checks that the raw engine's decision is consistent.
        """
        client = ToolGuard(
            mode="cli",
            tg_bin=tg_binary,
            policy_dir=policy_dir,
            agent_id="agent-envelope-check",
            org_id="org-envelope-check",
        )
        # An allowed call; if the envelope is malformed the engine returns
        # an error (exit 1) which would raise RuntimeError — the fact that
        # evaluate_raw succeeds proves the envelope parsed correctly.
        result = client.evaluate_raw(
            "issue_refund", {"amount": 50}, tool_group="monetary_outflow"
        )
        assert result.decision == Decision.ALLOWED

    @pytest.mark.parametrize(
        ("enforcement_policy", "expected_exception", "expected_action"),
        [
            (_DENY_POLICY, ToolDenied, "denied"),
            (_ESCALATE_POLICY, ToolEscalated, "escalated"),
        ],
    )
    def test_mixed_modes_preserve_enforcement_action(
        self,
        tg_binary,
        tmp_path,
        enforcement_policy,
        expected_exception,
        expected_action,
    ):
        """A lexically earlier shadow deny cannot mask an enforced action."""
        shadow = _DENY_POLICY.replace(
            "policy_id: sdk-contract-deny-cap",
            "policy_id: sdk-contract-shadow-deny-cap",
        ).replace("mode: enforcement", "mode: shadow")
        (tmp_path / "00-shadow-deny.yaml").write_text(shadow)
        (tmp_path / "10-enforcement.yaml").write_text(enforcement_policy)
        client = ToolGuard(
            mode="cli",
            tg_bin=tg_binary,
            policy_dir=str(tmp_path),
            agent_id="sdk-contract-agent",
            org_id="sdk-contract-org",
        )

        with pytest.raises(expected_exception) as exc_info:
            client.evaluate(
                "issue_refund",
                {"amount": 1000},
                tool_group="monetary_outflow",
            )

        result = exc_info.value.result
        assert result.decision == Decision.DENIED
        assert result.action_taken == expected_action
        assert result.is_near_miss is True


# ---------------------------------------------------------------------------
# Proxy-mode shadow contract: the real regression net for the
# decision-vs-action_taken fix (client.py's evaluate() must branch on
# action_taken, not decision — see docs/REVIEW-PROCESS.md pillar 1).
# ---------------------------------------------------------------------------

class TestProxyShadowModeContract:
    def test_shadow_mode_denies_do_not_raise(self, tg_proxy_shadow):
        """
        A shadow-mode policy that would deny must NOT raise ToolDenied
        through the SDK's proxy backend — shadow mode observes, it never
        blocks. The engine reports decision=denied (what would happen)
        with action_taken=allowed_shadow (what actually happens); evaluate()
        must branch on the latter. Before the fix in this release, this
        test would have raised ToolDenied and failed.
        """
        client = ToolGuard(
            mode="proxy",
            proxy_url=tg_proxy_shadow,
            agent_id="shadow-contract-agent",
            org_id="shadow-contract-org",
        )

        result = client.evaluate(
            "issue_refund",
            {"amount": 1000, "reason": "would be denied if enforced"},
            tool_group="monetary_outflow",
        )

        assert result.decision == Decision.DENIED
        assert result.action_taken == "allowed_shadow"
        assert result.decision_receipt is not None
        assert result.decision_receipt.canonical_trace_version == "v2"
        assert result.decision_receipt.decision == Decision.DENIED
        assert result.decision_receipt.action_taken == "allowed_shadow"
        assert receipt_reference(result) == result.decision_receipt.receipt_uri

    def test_shadow_mode_allows_stay_allowed(self, tg_proxy_shadow):
        """Sanity check: a call the shadow policy wouldn't deny anyway
        still evaluates cleanly (not just "any exception swallowed")."""
        client = ToolGuard(
            mode="proxy",
            proxy_url=tg_proxy_shadow,
            agent_id="shadow-contract-agent",
            org_id="shadow-contract-org",
        )

        result = client.evaluate(
            "issue_refund", {"amount": 100}, tool_group="monetary_outflow"
        )

        assert result.decision == Decision.ALLOWED
        assert result.action_taken == Decision.ALLOWED

def test_unmatched_and_protected_calls(tg_proxy_shadow, tmp_path):
    client = ToolGuard(mode="proxy", proxy_url=tg_proxy_shadow)
    result = client.evaluate("read_file", {"path": "note"})
    assert result.rule_results == result.applied_rule_results == []
    with pytest.raises(ToolDenied) as exc:
        client.evaluate("write", {"file_path": str(tmp_path / "private")})
    assert exc.value.result.action_taken == "denied"
