"""
toolguard.client — ToolGuard client: CLI and proxy backends.

CLI mode  — shells out to ``tg evaluate -policy|-policy-dir ... -call <tmpfile>``.
            A policy directory is evaluated as one set by the Go engine so
            mixed shadow/enforcement semantics match the proxy exactly.
            Exit-code contract (from cmd/tg/main.go):
              0 → allowed / allowed_shadow
              3 → denied
              4 → escalated
              1 → internal error  (raises RuntimeError)
              2 → usage error     (raises RuntimeError)

Proxy mode — POSTs the ActionEnvelope JSON to tg-proxy ``/evaluate`` via
             httpx and parses the EvaluationResult from the response body.

In both modes the envelope is stamped with ``framework="sdk"`` and
``integration_type="sdk"`` by default. Adapters override these fields
before calling the client.
"""
from __future__ import annotations

import glob
import json
import os
import subprocess
import tempfile
import urllib.parse
import uuid
from datetime import datetime, timezone
from typing import Any, Optional

from toolguard.errors import ToolDenied, ToolEscalated
from toolguard.types import (
    ActionEnvelope,
    ActionTaken,
    Decision,
    EnvelopeContext,
    Escalation,
    EvaluationResult,
    Framework,
    IntegrationType,
    PolicyMode,
)


# Exit code → Decision (cmd/tg/main.go, cmdEvaluate)
_EXITCODE_DECISION: dict[int, str] = {
    0: Decision.ALLOWED,
    3: Decision.DENIED,
    4: Decision.ESCALATED,
}

# HTTP status codes on POST /evaluate that carry a structured EvaluationResult
# body (allowed/denied/flagged 200, escalated 202, protected-path 403,
# rate-limited 429, evaluator panic fail-closed 500, no-policies fail-closed 503).
_EVALUATION_STATUS_CODES: tuple[int, ...] = (200, 202, 403, 429, 500, 503)

# Required enum fields of EvaluationResult (api/openapi.yaml).
_EVALUATION_ENUMS: dict[str, tuple[str, ...]] = {
    "decision": (
        Decision.ALLOWED,
        Decision.FLAGGED,
        Decision.ESCALATED,
        Decision.DENIED,
    ),
    "action_taken": (
        ActionTaken.ALLOWED,
        ActionTaken.FLAGGED,
        ActionTaken.ESCALATED,
        ActionTaken.DENIED,
        ActionTaken.ALLOWED_SHADOW,
    ),
    "effective_mode": (PolicyMode.SHADOW, PolicyMode.ENFORCEMENT),
}

# Extra required fields of the 202 EscalatedEvaluation body.
_ESCALATION_FIELDS: tuple[str, ...] = ("envelope_id", "escalation_id", "poll_url")


def _parse_evaluation(resp: Any) -> EvaluationResult:
    """Parse a tg-proxy evaluation body; raise ValueError if it is malformed."""
    if resp.status_code not in _EVALUATION_STATUS_CODES:
        raise ValueError(f"unexpected /evaluate status {resp.status_code}")
    data = resp.json()  # invalid JSON raises a ValueError subclass
    if not isinstance(data, dict):
        raise ValueError(
            f"malformed EvaluationResult: expected dict, got {type(data).__name__}"
        )
    for key, allowed in _EVALUATION_ENUMS.items():
        if data.get(key) not in allowed:
            raise ValueError(
                f"malformed EvaluationResult: {key}={data.get(key)!r}, "
                f"expected one of {allowed}"
            )
    if resp.status_code >= 400 and (
        data["decision"] != Decision.DENIED or data["action_taken"] != ActionTaken.DENIED
    ):
        raise ValueError("malformed EvaluationResult: expected a denial on error")
    if resp.status_code == 202:
        if data["action_taken"] != ActionTaken.ESCALATED:
            raise ValueError("malformed EvaluationResult: expected escalation on 202")
        for key in _ESCALATION_FIELDS:
            if not isinstance(data.get(key), str) or not data[key]:
                raise ValueError(
                    f"malformed EvaluationResult: 202 requires non-empty {key}"
                )
    try:
        return EvaluationResult.from_dict(data)
    except (AttributeError, KeyError, TypeError) as exc:
        raise ValueError(f"malformed EvaluationResult: {exc}") from exc


class ToolGuard:
    """
    Policy decision client for AI agent tool calls.

    Parameters
    ----------
    mode : "cli" | "proxy"
        Transport to use:
        - ``"cli"``   — runs the ``tg`` binary locally (default).
        - ``"proxy"`` — calls a running ``tg-proxy`` over HTTP.
    tg_bin : str
        Path to (or name of) the ``tg`` binary.  Resolved via ``PATH``
        when given as a bare name.  CLI mode only.
    proxy_url : str
        Base URL of the ``tg-proxy`` service.  Proxy mode only.
    policy_dir : str, optional
        Directory of ``*.yaml`` / ``*.yml`` policy files. All files are
        evaluated together as one policy set. CLI mode only.
    policy_file : str, optional
        Path to a single policy YAML.  Used when ``policy_dir`` is not
        set.  CLI mode only.
    agent_id : str
        Stamped on every envelope as ``agent_id``.
    org_id : str
        Stamped on every envelope as ``org_id``.
    session_id : str, optional
        Default session ID.  Callers can override per-call.
    framework : str
        Value stamped as ``framework`` on every envelope.  Adapters
        override this; leave at the default (``"sdk"``) for direct use.
    integration_type : str
        Value stamped as ``integration_type``.  Adapters override this.
    """

    def __init__(
        self,
        mode: str = "cli",
        tg_bin: str = "tg",
        proxy_url: str = "http://localhost:9090",
        policy_dir: Optional[str] = None,
        policy_file: Optional[str] = None,
        agent_id: str = "",
        org_id: str = "",
        session_id: Optional[str] = None,
        framework: str = Framework.SDK,
        integration_type: str = IntegrationType.SDK,
    ) -> None:
        if mode not in ("cli", "proxy"):
            raise ValueError(f"mode must be 'cli' or 'proxy', got {mode!r}")
        self.mode = mode
        self.tg_bin = tg_bin
        self.proxy_url = proxy_url.rstrip("/")
        self.policy_dir = policy_dir
        self.policy_file = policy_file
        self.agent_id = agent_id
        self.org_id = org_id
        self.session_id = session_id or str(uuid.uuid4())
        self.framework = framework
        self.integration_type = integration_type

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def evaluate(
        self,
        tool_name: str,
        parameters: Any,
        tool_group: str = "",
        tool_server: str = "",
        session_id: Optional[str] = None,
        context: Optional[EnvelopeContext] = None,
        envelope_id: Optional[str] = None,
        framework: Optional[str] = None,
        integration_type: Optional[str] = None,
        cwd: str = "",
    ) -> EvaluationResult:
        """
        Evaluate a tool call against all configured policies.

        Returns the :class:`~toolguard.types.EvaluationResult` when the
        decision is ``"allowed"`` or ``"flagged"`` (flagged = recorded
        near-miss, execution proceeds).

        Raises
        ------
        ToolDenied
            When ``action_taken == "denied"``.
        ToolEscalated
            When ``action_taken == "escalated"`` (wait for human approval).
        RuntimeError
            When the engine returns an unrecoverable error (CLI exit 1/2).
        """
        result = self.evaluate_raw(
            tool_name=tool_name,
            parameters=parameters,
            tool_group=tool_group,
            tool_server=tool_server,
            session_id=session_id,
            context=context,
            envelope_id=envelope_id,
            framework=framework,
            integration_type=integration_type,
            cwd=cwd,
        )
        # Branch on action_taken, NOT decision. In shadow mode the engine
        # keeps decision="denied"/"escalated" (what WOULD have happened)
        # but action_taken="allowed_shadow" (what actually happened —
        # shadow mode never enforces) — see pkg/engine/effects.go. Branching
        # on `decision` made a shadow-mode deployment enforce through the
        # SDK when it should only observe; in enforcement mode action_taken
        # mirrors decision for denied/escalated anyway, so this doesn't
        # change enforcement-mode behavior.
        #
        # Allowlist, not denylist: only these three action_taken values
        # let the call proceed; anything else — including a future engine
        # value this SDK version doesn't recognize yet — raises ToolDenied.
        # A denylist (raise only on the values we know about, proceed on
        # everything else) would silently allow an unrecognized value
        # through, which is exactly backwards for a governance layer.
        # adapters/native.py already used an allowlist here; this brings
        # evaluate() — and therefore autogen.py/mcp.py, which call it — to
        # the same posture instead of leaving them on the weaker one.
        if result.action_taken in (
            ActionTaken.ALLOWED,
            ActionTaken.ALLOWED_SHADOW,
            ActionTaken.FLAGGED,
        ):
            return result
        if result.action_taken == ActionTaken.ESCALATED:
            raise ToolEscalated(
                result.decision_reason or "Tool call requires human escalation",
                result=result,
            )
        raise ToolDenied(
            result.decision_reason or "Tool call denied by policy",
            result=result,
        )

    def evaluate_raw(
        self,
        tool_name: str,
        parameters: Any,
        tool_group: str = "",
        tool_server: str = "",
        session_id: Optional[str] = None,
        context: Optional[EnvelopeContext] = None,
        envelope_id: Optional[str] = None,
        framework: Optional[str] = None,
        integration_type: Optional[str] = None,
        cwd: str = "",
    ) -> EvaluationResult:
        """
        Like :meth:`evaluate` but never raises — always returns the result.
        Use this when you want to inspect the decision yourself.
        """
        envelope = self._build_envelope(
            tool_name=tool_name,
            parameters=parameters,
            tool_group=tool_group,
            tool_server=tool_server,
            session_id=session_id,
            context=context,
            envelope_id=envelope_id,
            framework=framework,
            integration_type=integration_type,
            cwd=cwd,
        )
        if self.mode == "cli":
            return self._evaluate_cli(envelope)
        return self._evaluate_proxy(envelope)

    def get_escalation(self, escalation_id: str) -> Escalation:
        """Fetch an escalation record from tg-proxy (proxy mode only)."""
        self._require_proxy_mode("get_escalation")
        if not escalation_id:
            raise ValueError("escalation_id must be non-empty")
        httpx = self._import_httpx()
        quoted_id = urllib.parse.quote(escalation_id, safe="")
        resp = httpx.get(
            f"{self.proxy_url}/escalations/{quoted_id}",
            timeout=5.0,
        )
        resp.raise_for_status()
        return Escalation.from_dict(resp.json())

    def approve_escalation(
        self,
        escalation_id: str,
        approver_token: str,
        approver: str = "",
        reason: str = "",
    ) -> Escalation:
        """Approve a pending escalation on tg-proxy (proxy mode only)."""
        return self._resolve_escalation(
            escalation_id=escalation_id,
            action="approve",
            approver_token=approver_token,
            approver=approver,
            reason=reason,
        )

    def deny_escalation(
        self,
        escalation_id: str,
        approver_token: str,
        approver: str = "",
        reason: str = "",
    ) -> Escalation:
        """Deny a pending escalation on tg-proxy (proxy mode only)."""
        return self._resolve_escalation(
            escalation_id=escalation_id,
            action="deny",
            approver_token=approver_token,
            approver=approver,
            reason=reason,
        )

    def _require_proxy_mode(self, method_name: str) -> None:
        if self.mode != "proxy":
            raise ValueError(f"{method_name}() is only supported in proxy mode")

    def _resolve_escalation(
        self,
        escalation_id: str,
        action: str,
        approver_token: str,
        approver: str = "",
        reason: str = "",
    ) -> Escalation:
        self._require_proxy_mode(f"{action}_escalation")
        if not escalation_id:
            raise ValueError("escalation_id must be non-empty")
        if not approver_token:
            raise ValueError("approver_token must be non-empty")
        httpx = self._import_httpx()
        quoted_id = urllib.parse.quote(escalation_id, safe="")
        body: dict[str, str] = {}
        if approver:
            body["approver"] = approver
        if reason:
            body["reason"] = reason
        resp = httpx.post(
            f"{self.proxy_url}/escalations/{quoted_id}/{action}",
            headers={"Authorization": f"Bearer {approver_token}"},
            json=body,
            timeout=5.0,
        )
        resp.raise_for_status()
        return Escalation.from_dict(resp.json())

    # ------------------------------------------------------------------
    # Envelope builder
    # ------------------------------------------------------------------

    def _build_envelope(
        self,
        tool_name: str,
        parameters: Any,
        tool_group: str = "",
        tool_server: str = "",
        session_id: Optional[str] = None,
        context: Optional[EnvelopeContext] = None,
        envelope_id: Optional[str] = None,
        framework: Optional[str] = None,
        integration_type: Optional[str] = None,
        cwd: str = "",
    ) -> ActionEnvelope:
        return ActionEnvelope(
            envelope_id=envelope_id or str(uuid.uuid4()),
            timestamp=datetime.now(timezone.utc).isoformat(),
            agent_id=self.agent_id,
            session_id=session_id or self.session_id,
            org_id=self.org_id,
            framework=self.framework if framework is None else framework,
            tool_name=tool_name,
            tool_group=tool_group,
            tool_server=tool_server,
            parameters=parameters,
            context=context or EnvelopeContext(),
            integration_type=(
                self.integration_type if integration_type is None else integration_type
            ),
            cwd=cwd,
        )

    # ------------------------------------------------------------------
    # CLI backend  (tg evaluate -policy|-policy-dir ... -call FILE)
    # ------------------------------------------------------------------

    def _evaluate_cli(self, envelope: ActionEnvelope) -> EvaluationResult:
        policy_files = self._resolve_policy_files()

        with tempfile.NamedTemporaryFile(
            suffix=".json", mode="w", delete=False, encoding="utf-8"
        ) as f:
            json.dump(envelope.to_dict(), f)
            call_path = f.name

        try:
            if self.policy_dir:
                policy_args = ["-policy-dir", self.policy_dir]
            else:
                policy_args = ["-policy", policy_files[0]]
            return self._run_tg_evaluate(policy_args, call_path)
        finally:
            try:
                os.unlink(call_path)
            except OSError:
                pass

    def _resolve_policy_files(self) -> list[str]:
        """Return sorted list of policy YAML paths to evaluate against.

        Fails closed when no policy source is configured, a configured path
        does not exist, or a configured policy directory contains zero YAML
        files.
        """
        if self.policy_dir:
            if not os.path.exists(self.policy_dir):
                raise FileNotFoundError(
                    f"policy_dir does not exist: {self.policy_dir!r}"
                )
            if not os.path.isdir(self.policy_dir):
                raise ValueError(
                    f"policy_dir is not a directory: {self.policy_dir!r}"
                )
            files = sorted(
                glob.glob(os.path.join(self.policy_dir, "*.yaml"))
                + glob.glob(os.path.join(self.policy_dir, "*.yml"))
            )
            if not files:
                raise ValueError(
                    f"policy_dir contains no *.yaml or *.yml policy files: "
                    f"{self.policy_dir!r}"
                )
            return files
        if self.policy_file:
            if not os.path.isfile(self.policy_file):
                raise FileNotFoundError(
                    f"policy_file does not exist: {self.policy_file!r}"
                )
            return [self.policy_file]
        raise ValueError(
            "CLI mode requires policy_file or policy_dir (fail-closed)"
        )

    def _run_tg_evaluate(
        self, policy_args: list[str], call_path: str
    ) -> EvaluationResult:
        """
        Shell out to ``tg evaluate <policy_args> -call <call_path>``.

        Returns an EvaluationResult parsed from stdout JSON.
        Falls back to mapping the exit code when stdout is empty or
        unparseable (e.g. engine compiled without a matching policy).
        """
        cmd = [self.tg_bin, "evaluate", *policy_args, "-call", call_path]
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
        )

        # 1 = internal error, 2 = usage error — propagate as RuntimeError
        if proc.returncode in (1, 2):
            raise RuntimeError(
                f"tg evaluate exited {proc.returncode}: {proc.stderr.strip()}"
            )

        # Parse the JSON result printed to stdout
        stdout = proc.stdout.strip()
        if stdout:
            try:
                data = json.loads(stdout)
                return EvaluationResult.from_dict(data)
            except (json.JSONDecodeError, TypeError) as exc:
                if proc.returncode not in _EXITCODE_DECISION:
                    # Unparseable stdout AND an exit code we don't
                    # recognize — no principled decision to fall back to.
                    # Fail closed: raise, don't guess ALLOWED. See the
                    # comment below for why this branch exists at all.
                    raise RuntimeError(
                        f"tg evaluate exited {proc.returncode} with "
                        f"unparseable stdout — cannot determine a decision "
                        f"(fail-closed): {stdout[:500]!r}"
                    ) from exc
                # Known exit code, just no/bad stdout for it — fall through
                # to the exit-code fallback below, same as the empty-stdout
                # case.

        # Fallback: map exit code → decision. Only trusted for the exit
        # codes cmd/tg/main.go's cmdEvaluate actually documents (0/3/4;
        # 1/2 already raised above). Any OTHER code — a signal kill, OOM,
        # a future new exit code the Go CLI adds that this dict doesn't
        # know about yet — has no principled decision to fall back to, so
        # this fails closed (raises) instead of defaulting to ALLOWED.
        # This used to default unknown codes to ALLOWED, which is exactly
        # the class of bug the 0.5.0 Go-side work ("fail-closed evaluator
        # errors") was about closing — the SDK reintroduced it in Python.
        if proc.returncode not in _EXITCODE_DECISION:
            raise RuntimeError(
                f"tg evaluate exited unexpected code {proc.returncode} "
                f"(not 0, 1, 2, 3, or 4) — fail-closed: cannot determine "
                f"a decision. stderr: {proc.stderr.strip()!r}"
            )
        decision = _EXITCODE_DECISION[proc.returncode]
        return EvaluationResult(decision=decision, action_taken=decision)

    # ------------------------------------------------------------------
    # Proxy backend  (POST /evaluate)
    # ------------------------------------------------------------------

    @staticmethod
    def _import_httpx() -> Any:
        try:
            import httpx
        except ImportError as exc:
            raise ImportError(
                'httpx is required: pip install "tool-guard-core" '
                "(it ships as a core dependency)"
            ) from exc
        return httpx

    def _evaluate_proxy(self, envelope: ActionEnvelope) -> EvaluationResult:
        httpx = self._import_httpx()

        payload = envelope.to_dict()
        resp = httpx.post(
            f"{self.proxy_url}/evaluate",
            json=payload,
            timeout=5.0,
        )
        try:
            return _parse_evaluation(resp)
        except ValueError:
            # Error statuses surface as httpx.HTTPStatusError. A malformed
            # success body has no decision to fall back to, so fail closed.
            resp.raise_for_status()
            raise
