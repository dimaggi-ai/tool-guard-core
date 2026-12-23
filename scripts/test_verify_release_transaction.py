#!/usr/bin/env python3
"""Mutation tests for static release-workflow wiring guardrails."""

from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
HARNESS_GATE = (
    "      - name: Bind harness evidence to release source\n"
    '        run: bash scripts/rebuild-measured-tg.sh "${RUNNER_TEMP}/measured" && '
    'python3 scripts/check-harness-evidence.py --tg "${RUNNER_TEMP}/measured/tg"\n')


class VerifyReleaseTransactionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tempdir = tempfile.TemporaryDirectory()
        self.repo = Path(self.tempdir.name)
        (self.repo / "scripts").mkdir()
        (self.repo / ".github" / "workflows").mkdir(parents=True)
        for relative in (
            "scripts/verify-release-transaction.py",
            ".github/workflows/release.yml",
            ".github/workflows/local-validation.yml",
            ".github/workflows/ci.yml",
            ".github/workflows/policy-protection.yml",
            ".goreleaser.yaml",
            "RELEASING.md",
        ):
            destination = self.repo / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / relative, destination)

    def tearDown(self) -> None:
        self.tempdir.cleanup()

    @property
    def workflow_path(self) -> Path:
        return self.repo / ".github" / "workflows" / "release.yml"

    def run_guard(self) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["python3", str(self.repo / "scripts" / "verify-release-transaction.py")],
            cwd=self.repo,
            capture_output=True,
            text=True,
        )

    def test_release_requires_local_confirmation(self):
        before = self.workflow_path.read_text()
        self.workflow_path.write_text(before.replace("    needs: local-validation\n", ""))
        result = self.run_guard()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("local confirmation", result.stderr)

    def test_current_wiring_passes(self) -> None:
        result = self.run_guard()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_runbook_measures_before_pr_and_reverifies_main_before_tag(self) -> None:
        runbook = (self.repo / "RELEASING.md").read_text(encoding="utf-8")
        lines = [line.strip() for line in runbook.splitlines()]
        self.assertFalse([line for line in lines if line.startswith("git push origin main")])
        # One paid measurement: a single runnable line.
        self.assertEqual(lines.count("make verify-harnesses"), 1)
        position = -1
        for marker in (
            "scripts/snapshot-policies.sh vX.Y.Z HEAD",
            "make verify-harnesses",
            'git commit -m "docs: harness evidence for vX.Y.Z"',
            "make release-binding",
            "Use **Create a merge commit**. A squash or rebase merge removes the measured",
            "git switch --detach origin/main",
            'bash scripts/rebuild-measured-tg.sh "$measured"',
            'make release-binding TG="$measured/tg"',
            'git tag -a vX.Y.Z -m "Tool Guard Core vX.Y.Z"',
            "bash scripts/verify-release-tag-head.sh vX.Y.Z origin/main",
            "git push origin vX.Y.Z",
        ):
            self.assertIn(marker, lines[position + 1:])
            position = lines.index(marker, position + 1)

    def test_harness_source_gate_cannot_be_omitted_or_weakened(self) -> None:
        original = self.workflow_path.read_text()
        gate = HARNESS_GATE
        check = 'python3 scripts/check-harness-evidence.py --tg "${RUNNER_TEMP}/measured/tg"'
        mutations = (
            "",
            gate.replace(check, check + " || true"),
            # --source-only does not check the measured binary.
            gate.replace(check, "python3 scripts/check-harness-evidence.py --source-only"),
            gate.replace(check, check + " --source-only"),
            gate.replace('bash scripts/rebuild-measured-tg.sh "${RUNNER_TEMP}/measured" && ', ""),
            gate.replace("        run:", "        if: false\n        run:"),
            gate.replace("        run:", "        continue-on-error: true\n        run:"),
        )
        for replacement in mutations:
            with self.subTest(replacement=replacement):
                self.workflow_path.write_text(original.replace(gate, replacement))
                result = self.run_guard()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("harness evidence", result.stderr)

    def test_release_requires_policy_protection(self) -> None:
        original = self.workflow_path.read_text()
        needs = "    needs: [local-validation, preflight, verify, policy-protection, python-package]\n"
        call = "    uses: ./.github/workflows/policy-protection.yml\n"
        for old, new in (
            (needs, "    needs: [local-validation, preflight, verify, python-package]\n"),
            (call, "    uses: ./.github/workflows/ci.yml\n"),
        ):
            with self.subTest(old=old):
                self.assertIn(old, original)
                self.workflow_path.write_text(original.replace(old, new))
                result = self.run_guard()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("harness evidence", result.stderr)

    def test_harness_source_gate_after_publication_is_rejected(self) -> None:
        original = self.workflow_path.read_text()
        gate = HARNESS_GATE
        workflow = original.replace(gate, "")
        workflow = workflow.replace("      - name: Attest build provenance\n",
                                    gate + "      - name: Attest build provenance\n")
        self.workflow_path.write_text(workflow)
        result = self.run_guard()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("harness evidence", result.stderr)

    def test_missing_upload_archive_gate_is_rejected(self) -> None:
        config = self.repo / ".goreleaser.yaml"
        config.write_text(config.read_text().replace(
            "../scripts/verify-go-release-archive.py", "../scripts/no-check.py"
        ))
        result = self.run_guard()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("checks upload archives", result.stderr)

    def test_missing_go_rebuild_gate_is_rejected(self) -> None:
        workflow = self.workflow_path.read_text(encoding="utf-8").replace(
            "run: bash scripts/verify-go-reproducible.sh .git/go-reproducible --release",
            "run: true",
        )
        self.workflow_path.write_text(workflow, encoding="utf-8")
        result = self.run_guard()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Go release requires clean rebuilds", result.stderr)

    def test_masked_go_rebuild_gate_is_rejected(self) -> None:
        workflow = self.workflow_path.read_text(encoding="utf-8").replace(
            "run: bash scripts/verify-go-reproducible.sh .git/go-reproducible --release",
            "run: bash scripts/verify-go-reproducible.sh .git/go-reproducible --release || true",
        )
        self.workflow_path.write_text(workflow, encoding="utf-8")
        result = self.run_guard()
        self.assertNotEqual(result.returncode, 0)

    def test_go_rebuild_continue_on_error_is_rejected(self) -> None:
        workflow = self.workflow_path.read_text(encoding="utf-8").replace(
            "      - name: Compare clean tagged builds\n",
            "      - name: Compare clean tagged builds\n        continue-on-error: true\n",
        )
        self.workflow_path.write_text(workflow, encoding="utf-8")
        result = self.run_guard()
        self.assertNotEqual(result.returncode, 0)

    def test_exit_before_preflight_verifier_is_rejected(self) -> None:
        workflow = self.workflow_path.read_text(encoding="utf-8")
        workflow = workflow.replace(
            "          bash scripts/verify-release-workflow-state.sh",
            "          exit 0\n          bash scripts/verify-release-workflow-state.sh",
            1,
        )
        self.workflow_path.write_text(workflow, encoding="utf-8")
        result = self.run_guard()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("preflight verifier is an exact unguarded final command", result.stderr)

    def test_masked_preflight_verifier_is_rejected(self) -> None:
        workflow = self.workflow_path.read_text(encoding="utf-8")
        workflow = workflow.replace(
            '            refs/remotes/origin/release-preflight-tag',
            '            refs/remotes/origin/release-preflight-tag || true',
            1,
        )
        self.workflow_path.write_text(workflow, encoding="utf-8")
        result = self.run_guard()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("preflight verifier is an exact unguarded final command", result.stderr)

    def test_backgrounded_preflight_verifier_is_rejected(self) -> None:
        workflow = self.workflow_path.read_text(encoding="utf-8")
        workflow = workflow.replace(
            '            refs/remotes/origin/release-preflight-tag',
            '            refs/remotes/origin/release-preflight-tag &',
            1,
        )
        self.workflow_path.write_text(workflow, encoding="utf-8")
        result = self.run_guard()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("preflight verifier is an exact unguarded final command", result.stderr)

    def test_replaced_preflight_tag_fetch_is_rejected(self) -> None:
        workflow = self.workflow_path.read_text(encoding="utf-8")
        workflow = workflow.replace(
            '          git fetch origin "refs/tags/${GITHUB_REF_NAME}:refs/remotes/origin/release-preflight-tag" --force --quiet',
            "          echo skipped-tag-fetch",
            1,
        )
        self.workflow_path.write_text(workflow, encoding="utf-8")
        result = self.run_guard()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("preflight verifier is an exact unguarded final command", result.stderr)

    def test_replaced_release_draft_query_is_rejected(self) -> None:
        workflow = self.workflow_path.read_text(encoding="utf-8")
        workflow = workflow.replace(
            '            if release_draft="$(gh release view "${GITHUB_REF_NAME}" --json isDraft --jq \'.isDraft\' 2>/dev/null)"; then',
            "            if release_draft=true; then",
            1,
        )
        self.workflow_path.write_text(workflow, encoding="utf-8")
        result = self.run_guard()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("preflight resolves draft state in an exact guarded step", result.stderr)

    def test_release_state_override_is_rejected(self) -> None:
        workflow = self.workflow_path.read_text(encoding="utf-8")
        workflow = workflow.replace(
            '          echo "state=${release_state}" >> "${GITHUB_OUTPUT}"',
            '          release_state=draft\n'
            '          echo "state=${release_state}" >> "${GITHUB_OUTPUT}"',
            1,
        )
        self.workflow_path.write_text(workflow, encoding="utf-8")
        result = self.run_guard()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("preflight resolves draft state in an exact guarded step", result.stderr)

    def test_tag_check_after_publication_is_rejected(self) -> None:
        workflow = self.workflow_path.read_text(encoding="utf-8")
        workflow = workflow.replace(
            '          bash scripts/verify-release-tag-immutable.sh \\\n'
            '            "${GITHUB_SHA}" refs/remotes/origin/release-tag-check "${TAG}"',
            "          echo deferred-tag-check",
            1,
        )
        workflow = workflow.replace(
            '            gh release edit "${TAG}" --draft=false',
            '            gh release edit "${TAG}" --draft=false\n'
            "            bash scripts/verify-release-tag-immutable.sh",
            1,
        )
        self.workflow_path.write_text(workflow, encoding="utf-8")
        result = self.run_guard()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("finalizer immutable-tag gate is unguarded and adjacent to publication", result.stderr)

    def test_masked_final_tag_verifier_is_rejected(self) -> None:
        workflow = self.workflow_path.read_text(encoding="utf-8")
        workflow = workflow.replace(
            '            "${GITHUB_SHA}" refs/remotes/origin/release-tag-check "${TAG}"',
            '            "${GITHUB_SHA}" refs/remotes/origin/release-tag-check "${TAG}" || true',
            1,
        )
        self.workflow_path.write_text(workflow, encoding="utf-8")
        result = self.run_guard()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("finalizer immutable-tag gate is unguarded and adjacent to publication", result.stderr)

    def test_replaced_final_tag_fetch_is_rejected(self) -> None:
        workflow = self.workflow_path.read_text(encoding="utf-8")
        workflow = workflow.replace(
            '          git fetch origin "refs/tags/${TAG}:refs/remotes/origin/release-tag-check" --force --quiet',
            "          echo skipped-tag-fetch",
            1,
        )
        self.workflow_path.write_text(workflow, encoding="utf-8")
        result = self.run_guard()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("finalizer immutable-tag gate is unguarded", result.stderr)

    def test_promotion_outside_finalizer_is_rejected(self) -> None:
        workflow = self.workflow_path.read_text(encoding="utf-8")
        workflow = workflow.replace(
            "  publish-python:\n",
            '          gh release edit "${TAG}" --draft=false\n\n  publish-python:\n',
            1,
        )
        self.workflow_path.write_text(workflow, encoding="utf-8")
        result = self.run_guard()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("only finalizer actively promotes the release", result.stderr)

    def test_masked_pypi_tag_verifier_is_rejected(self) -> None:
        workflow = self.workflow_path.read_text(encoding="utf-8")
        workflow = workflow.replace(
            '            "${GITHUB_SHA}" refs/remotes/origin/release-pypi-tag-check "${TAG}"',
            '            "${GITHUB_SHA}" refs/remotes/origin/release-pypi-tag-check "${TAG}" || true',
            1,
        )
        self.workflow_path.write_text(workflow, encoding="utf-8")
        result = self.run_guard()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("PyPI publication has an exact adjacent immutable-tag gate", result.stderr)

    def test_intervening_step_before_pypi_publication_is_rejected(self) -> None:
        workflow = self.workflow_path.read_text(encoding="utf-8")
        publisher = "      - name: Publish with PyPI trusted publishing\n"
        workflow = workflow.replace(
            publisher,
            "      - name: Intervening mutation\n"
            "        run: echo changed-after-verification\n"
            + publisher,
            1,
        )
        self.workflow_path.write_text(workflow, encoding="utf-8")
        result = self.run_guard()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("PyPI publication has an exact adjacent immutable-tag gate", result.stderr)

    def test_second_pypi_publisher_is_rejected(self) -> None:
        workflow = self.workflow_path.read_text(encoding="utf-8")
        marker = "      - name: Verify release tag before PyPI publication\n"
        bypass = (
            "      - name: Bypassing PyPI publisher\n"
            "        uses: pypa/gh-action-pypi-publish@dc37677b2e1c63e2034f94d8a5b11f265b73ba33\n"
        )
        workflow = workflow.replace(marker, bypass + marker, 1)
        self.workflow_path.write_text(workflow, encoding="utf-8")
        result = self.run_guard()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("PyPI publication has an exact adjacent immutable-tag gate", result.stderr)

    def test_pypi_publisher_always_condition_is_rejected(self) -> None:
        workflow = self.workflow_path.read_text(encoding="utf-8")
        workflow = workflow.replace(
            "      - name: Publish with PyPI trusted publishing\n",
            "      - name: Publish with PyPI trusted publishing\n"
            "        if: ${{ always() }}\n",
            1,
        )
        self.workflow_path.write_text(workflow, encoding="utf-8")
        result = self.run_guard()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("PyPI publication has an exact adjacent immutable-tag gate", result.stderr)

    def test_pypi_publisher_quoted_if_is_rejected(self) -> None:
        workflow = self.workflow_path.read_text(encoding="utf-8")
        workflow = workflow.replace(
            "      - name: Publish with PyPI trusted publishing\n",
            '      - name: Publish with PyPI trusted publishing\n'
            '        "if": ${{ always() }}\n',
            1,
        )
        self.workflow_path.write_text(workflow, encoding="utf-8")
        result = self.run_guard()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("PyPI publication has an exact adjacent immutable-tag gate", result.stderr)

    def test_pypi_publisher_continue_on_error_is_rejected(self) -> None:
        workflow = self.workflow_path.read_text(encoding="utf-8")
        workflow = workflow.replace(
            "      - name: Publish with PyPI trusted publishing\n",
            "      - name: Publish with PyPI trusted publishing\n"
            "        continue-on-error: true\n",
            1,
        )
        self.workflow_path.write_text(workflow, encoding="utf-8")
        result = self.run_guard()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("PyPI publication has an exact adjacent immutable-tag gate", result.stderr)

    def test_duplicate_pypi_verifier_is_rejected(self) -> None:
        workflow = self.workflow_path.read_text(encoding="utf-8")
        publisher = "      - name: Publish with PyPI trusted publishing\n"
        decoy = (
            "      - name: Verify release tag before PyPI publication\n"
            "        run: true\n"
        )
        workflow = workflow.replace(publisher, decoy + publisher, 1)
        self.workflow_path.write_text(workflow, encoding="utf-8")
        result = self.run_guard()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("PyPI publication has an exact adjacent immutable-tag gate", result.stderr)

    def test_masked_artifact_tag_verifier_is_rejected(self) -> None:
        workflow = self.workflow_path.read_text(encoding="utf-8")
        workflow = workflow.replace(
            '            "${GITHUB_SHA}" refs/remotes/origin/release-artifact-tag-check "${TAG}"',
            '            "${GITHUB_SHA}" refs/remotes/origin/release-artifact-tag-check "${TAG}" || true',
            1,
        )
        self.workflow_path.write_text(workflow, encoding="utf-8")
        result = self.run_guard()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("GoReleaser publication has an exact adjacent immutable-tag gate", result.stderr)

    def test_intervening_step_before_goreleaser_is_rejected(self) -> None:
        workflow = self.workflow_path.read_text(encoding="utf-8")
        publisher = "      - name: Run GoReleaser\n"
        workflow = workflow.replace(
            publisher,
            "      - name: Intervening artifact mutation\n"
            "        run: echo changed-after-verification\n"
            + publisher,
            1,
        )
        self.workflow_path.write_text(workflow, encoding="utf-8")
        result = self.run_guard()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("GoReleaser publication has an exact adjacent immutable-tag gate", result.stderr)

    def test_goreleaser_always_condition_is_rejected(self) -> None:
        workflow = self.workflow_path.read_text(encoding="utf-8")
        workflow = workflow.replace(
            "      - name: Run GoReleaser\n",
            "      - name: Run GoReleaser\n        if: ${{ always() }}\n",
            1,
        )
        self.workflow_path.write_text(workflow, encoding="utf-8")
        result = self.run_guard()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("GoReleaser publication has an exact adjacent immutable-tag gate", result.stderr)

    def test_goreleaser_quoted_continue_on_error_is_rejected(self) -> None:
        workflow = self.workflow_path.read_text(encoding="utf-8")
        workflow = workflow.replace(
            "      - name: Run GoReleaser\n",
            '      - name: Run GoReleaser\n        "continue-on-error": true\n',
            1,
        )
        self.workflow_path.write_text(workflow, encoding="utf-8")
        result = self.run_guard()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("GoReleaser publication has an exact adjacent immutable-tag gate", result.stderr)

    def test_duplicate_artifact_verifier_is_rejected(self) -> None:
        workflow = self.workflow_path.read_text(encoding="utf-8")
        publisher = "      - name: Run GoReleaser\n"
        decoy = (
            "      - name: Verify release tag before artifact publication\n"
            "        run: true\n"
        )
        workflow = workflow.replace(publisher, decoy + publisher, 1)
        self.workflow_path.write_text(workflow, encoding="utf-8")
        result = self.run_guard()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("GoReleaser publication has an exact adjacent immutable-tag gate", result.stderr)

    def test_second_goreleaser_publisher_is_rejected(self) -> None:
        workflow = self.workflow_path.read_text(encoding="utf-8")
        marker = "      - name: Verify release tag before artifact publication\n"
        bypass = (
            "      - name: Bypassing GoReleaser\n"
            "        uses: goreleaser/goreleaser-action@e435ccd777264be153ace6237001ef4d979d3a7a\n"
        )
        workflow = workflow.replace(marker, bypass + marker, 1)
        self.workflow_path.write_text(workflow, encoding="utf-8")
        result = self.run_guard()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("GoReleaser publication has an exact adjacent immutable-tag gate", result.stderr)

    def test_pypi_tag_gate_after_publication_is_rejected(self) -> None:
        workflow = self.workflow_path.read_text(encoding="utf-8")
        marker = "      - name: Verify release tag before PyPI publication\n"
        start = workflow.index(marker)
        end = workflow.index("      - name: Publish with PyPI trusted publishing\n", start)
        gate = workflow[start:end]
        workflow = workflow[:start] + workflow[end:]
        insert = workflow.index("  finalize-release:\n")
        workflow = workflow[:insert] + gate + workflow[insert:]
        self.workflow_path.write_text(workflow, encoding="utf-8")
        result = self.run_guard()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("PyPI publication has an exact adjacent immutable-tag gate", result.stderr)

    def test_missing_job_boundary_is_rejected(self) -> None:
        workflow = self.workflow_path.read_text(encoding="utf-8")
        workflow = workflow.replace("\n  verify:\n", "\n  verify-ci:\n", 1)
        self.workflow_path.write_text(workflow, encoding="utf-8")
        result = self.run_guard()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("release workflow job boundaries are structurally present", result.stderr)

    def test_unpinned_unnamed_release_action_is_rejected(self) -> None:
        workflow = self.workflow_path.read_text(encoding="utf-8")
        old = "      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0"
        self.assertIn(old, workflow)
        self.workflow_path.write_text(
            workflow.replace(old, "      - uses: actions/setup-python@v7", 1),
            encoding="utf-8",
        )
        result = self.run_guard()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("every third-party release action is SHA-pinned", result.stderr)

    def test_unpinned_transitive_ci_action_is_rejected(self) -> None:
        ci_path = self.repo / ".github" / "workflows" / "ci.yml"
        ci_text = ci_path.read_text(encoding="utf-8")
        old = "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1"
        self.assertIn(old, ci_text)
        ci_path.write_text(
            ci_text.replace(old, "      - uses: actions/checkout@v7", 1),
            encoding="utf-8",
        )
        result = self.run_guard()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("every third-party release action is SHA-pinned", result.stderr)

    def test_unpinned_transitive_policy_protection_action_is_rejected(self) -> None:
        pp_path = self.repo / ".github" / "workflows" / "policy-protection.yml"
        pp_text = pp_path.read_text(encoding="utf-8")
        old = "      - uses: actions/setup-go@40f1582b2485089dde7abd97c1529aa768e1baff # v5"
        self.assertIn(old, pp_text)
        pp_path.write_text(
            pp_text.replace(old, "      - uses: actions/setup-go@v5", 1),
            encoding="utf-8",
        )
        result = self.run_guard()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("every third-party release action is SHA-pinned", result.stderr)

    def test_missing_local_reusable_workflow_is_rejected(self) -> None:
        (self.repo / ".github" / "workflows" / "ci.yml").unlink()
        result = self.run_guard()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("every local workflow the release calls is a file in this repository", result.stderr)

    def test_generic_cosign_verify_tag_regex_is_rejected(self) -> None:
        workflow = self.workflow_path.read_text(encoding="utf-8")
        old = """--certificate-identity-regexp '^https://github\\.com/dimaggi-ai/tool-guard-core/\\.github/workflows/release\\.yml@refs/tags/'"${escaped_tag}"'$'"""
        new = "--certificate-identity-regexp '^https://github\\.com/dimaggi-ai/tool-guard-core/\\.github/workflows/release\\.yml@refs/tags/v[0-9]+\\.[0-9]+\\.[0-9]+$'"
        self.assertIn(old, workflow)
        self.workflow_path.write_text(workflow.replace(old, new, 1), encoding="utf-8")
        result = self.run_guard()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("container signature verification pins the exact release tag", result.stderr)


if __name__ == "__main__":
    unittest.main()
