"""Offline tests for the message filter in skills/clean-squash-merge/scripts/clean_squash_merge.sh."""
import os
import subprocess
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "..", "skills", "clean-squash-merge", "scripts", "clean_squash_merge.sh")


def run(*args, stdin=""):
    return subprocess.run(["bash", SCRIPT, *args], input=stdin, capture_output=True, text=True)


MESSAGE = """Add thing

Body line


Co-authored-by: Claude Opus <noreply@anthropic.com>
Co-authored-by: Jane Doe <jane@example.com>
Co-Authored-By: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>
Co-authored-by: Copilot <copilot@github.com>
co-authored-by: opencode <noreply@opencode.ai>
Claude-Session: 0123456789
Signed-off-by: Jane Doe <jane@example.com>
\U0001F916 Generated with [Claude Code](https://claude.com/claude-code)
"""


class FilterTests(unittest.TestCase):
    def test_removes_ai_and_bot_credits_only(self):
        out = run("--filter", stdin=MESSAGE).stdout
        self.assertEqual(out, "Add thing\n\nBody line\n\nCo-authored-by: Jane Doe <jane@example.com>\n"
                              "Signed-off-by: Jane Doe <jane@example.com>\n")

    def test_extra_pattern(self):
        out = run("--filter", "^signed-off-by:", stdin=MESSAGE).stdout
        self.assertNotIn("Signed-off-by", out)
        self.assertIn("Jane Doe", out)

    def test_clean_message_unchanged(self):
        msg = "Fix parser\n\nHandles empty input.\n"
        self.assertEqual(run("--filter", stdin=msg).stdout, msg)

    def test_all_lines_removed_is_not_an_error(self):
        r = run("--filter", stdin="Claude-Session: x\n")
        self.assertEqual((r.returncode, r.stdout), (0, ""))

    def test_usage_errors(self):
        self.assertEqual(run().returncode, 2)
        self.assertEqual(run("not-a-repo", "1").returncode, 2)
        self.assertEqual(run("owner/repo", "abc").returncode, 2)
        self.assertEqual(run("--bogus", "owner/repo", "1").returncode, 2)


if __name__ == "__main__":
    unittest.main()
