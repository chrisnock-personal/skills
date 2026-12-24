import importlib.util
import pathlib
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("brief", ROOT / "skills/product-brief-writer/scripts/brief.py")
br = importlib.util.module_from_spec(spec)
spec.loader.exec_module(br)

NOTES = """- the problem: shop owners waste an hour counting stock
- for owners of small shops
- build a barcode scanner, maybe offline?
- risk: cheap phones have bad cameras
Out of scope:
- accounting
- blue is nice
"""


class Brief(unittest.TestCase):
    def test_sorting_and_gaps(self):
        out, other = br.sort_notes(NOTES + "\nzebra\n")
        self.assertEqual(out["Out of scope"], ["accounting", "blue is nice"])
        self.assertEqual(len(out["Problem"]), 1)
        self.assertEqual(other, ["zebra"])
        page = br.render(out, other)
        self.assertIn("How will you know it worked?", page)
        self.assertIn("Is this decided? build a barcode scanner", page)
        self.assertIn("## Notes not placed", page)

    def test_every_line_is_kept(self):
        page = br.render(*br.sort_notes(NOTES))
        for line in NOTES.splitlines():
            if line.startswith("- "):
                self.assertIn(line[2:], page)

    def test_empty(self):
        f = pathlib.Path(tempfile.mkdtemp()) / "n"
        f.write_text("\n\n")
        self.assertEqual(br.main([str(f)]), 2)


if __name__ == "__main__":
    unittest.main()
