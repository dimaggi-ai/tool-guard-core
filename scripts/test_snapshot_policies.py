"""Exercise the snapshot check with partial tag history."""
from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).with_name("snapshot-policies.sh").resolve()


class SnapshotTests(unittest.TestCase):
    def test_partial_tags_and_pending_release(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)

            def git(*args):
                subprocess.run(["git", "-c", "tag.gpgSign=false", "-c", "commit.gpgSign=false", *args],
                               cwd=repo, check=True, capture_output=True)

            def check(*args):
                return subprocess.run(["bash", SCRIPT, "--check", *args], cwd=repo,
                                      capture_output=True, text=True)

            git("init", "-q")
            manifest = repo / "crates/tg-cli/Cargo.toml"
            manifest.parent.mkdir(parents=True)
            manifest.write_text('version = "1.2.0"\n')
            for name in ("policies", "testdata/policy-compat/v1.0.0",
                         "testdata/policy-compat/v1.1.0", "testdata/policy-compat/v1.2.0"):
                folder = repo / name
                folder.mkdir(parents=True)
                (folder / "one.yaml").write_text("policy_id: one\n")
            git("add", ".")
            git("-c", "user.name=Release Test", "-c", "user.email=test@example.invalid",
                "commit", "-qm", "fixtures")
            pending = ("--pending", "v1.2.0")
            self.assertNotEqual(check(*pending).returncode, 0)
            git("tag", "v1.1.0")
            result = check(*pending)
            self.assertEqual(result.returncode, 2)
            self.assertIn("v1.0.0", result.stderr)
            self.assertNotEqual(check("--pending", "v1.0.0").returncode, 0)
            git("tag", "v1.0.0")
            self.assertNotEqual(check(*pending).returncode, 0)
            git("init", "-q", "--bare", "remote.git")
            git("remote", "add", "origin", str(repo / "remote.git"))
            self.assertEqual(check(*pending).returncode, 0)
            self.assertIn("v1.2.0", check().stderr)
            git("push", "-q", "origin", "HEAD:refs/tags/v1.2.0")
            self.assertIn("exists on origin", check(*pending).stderr)
            git("tag", "v1.2.0")
            self.assertEqual(check().returncode, 0)
            (repo / "testdata/policy-compat/v1.2.0/one.yaml").write_text("changed\n")
            self.assertNotEqual(check(*pending).returncode, 0)
