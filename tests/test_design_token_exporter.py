import contextlib
import importlib.util
import io
import json
import pathlib
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("tokens", ROOT / "skills/design-token-exporter/scripts/tokens.py")
tk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tk)


class Tokens(unittest.TestCase):
    def setUp(self):
        self.d = pathlib.Path(tempfile.mkdtemp())
        (self.d / "a.css").write_text(""":root { --color-brand: #F00; }
a { color: rgb(255, 0, 0); margin: 8px 0 1.5rem; font-family: Inter, sans-serif; }
/* p { color: #123456 } */
b { color: #fe0101; background: url(x.png) }""")
        (self.d / "b.scss").write_text("$ink: #111111; // #999999\n.x { padding: 4px; color: var(--y); }")
        (self.d / "node_modules").mkdir()
        (self.d / "node_modules" / "c.css").write_text("a{color:#abcdef}")

    def test_scan_names_and_merging_of_forms(self):
        found, names, files = tk.scan([str(self.d)])
        self.assertEqual(files, 2)
        self.assertEqual(found["color"], {"#ff0000": 2, "#fe0101": 1, "#111111": 1})
        t = tk.tokens(found, names)
        self.assertEqual(t["color"]["brand"], "#ff0000")
        self.assertEqual(t["color"]["ink"], "#111111")
        self.assertEqual(list(t["space"].values()), ["4px", "8px", "1.5rem"])
        self.assertEqual(tk.near(t["color"].values()), [("#ff0000", "#fe0101")])

    def test_formats_and_min_uses(self):
        found, names, _ = tk.scan([str(self.d)])
        t = tk.tokens(found, names, 2)
        self.assertEqual(set(t["color"]), {"brand", "ink"})
        self.assertIn("--color-brand: #ff0000;", tk.export(t, "css"))
        self.assertTrue(tk.export(t, "tailwind").startswith("@theme {"))
        self.assertEqual(json.loads(tk.export(t, "json"))["color"]["brand"]["$value"], "#ff0000")

    def test_near_colours_used_once_each_are_reported_despite_min_uses(self):
        css = pathlib.Path(tempfile.mkdtemp()) / "a.css"
        css.write_text("a { color: #102030 } b { color: #112131 }")
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(tk.main([str(css), "--min-uses", "2"]), 0)
        self.assertNotIn("#102030", out.getvalue())
        self.assertIn("Nearly the same: #102030 (1 uses) and #112131 (1 uses)", err.getvalue())

    def test_nothing_found(self):
        self.assertEqual(tk.main([tempfile.mkdtemp()]), 2)


if __name__ == "__main__":
    unittest.main()
