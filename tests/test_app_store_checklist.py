import importlib.util
import json
import pathlib
import struct
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("check_listing", ROOT / "skills/app-store-checklist/scripts/check_listing.py")
cl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cl)


def png(path, w, h, colour=2):
    path.write_bytes(b"\x89PNG\r\n\x1a\n" + struct.pack(">I4sIIBB", 13, b"IHDR", w, h, 8, colour) + b"\0" * 20)


def jpeg(path, w, h):
    path.write_bytes(b"\xff\xd8\xff\xc0" + struct.pack(">HBHH", 17, 8, h, w) + b"\0" * 12)


class Store(unittest.TestCase):
    def setUp(self):
        self.d = pathlib.Path(tempfile.mkdtemp())
        png(self.d / "i.png", 1290, 2796)
        png(self.d / "a.png", 1080, 1920)
        jpeg(self.d / "f.jpg", 1024, 500)
        png(self.d / "icon.png", 512, 512, 6)
        privacy = {"collected": ["email"], "declared": ["email"], "policy_url": "https://example.com/p"}
        self.good = {"apple": {"name": "App", "description": "d", "keywords": "one,two", "privacy": privacy,
                               "screenshots": {"iphone_6_9": ["i.png"], "ipad_13": []}},
                     "google": {"name": "App", "short_description": "s", "full_description": "f", "icon": "icon.png",
                                "feature_graphic": "f.jpg", "screenshots": {"phone": ["a.png", "a.png"]}, "privacy": privacy}}
        png(self.d / "p.png", 2064, 2752)
        self.good["apple"]["screenshots"]["ipad_13"] = ["p.png"]

    def test_good_listing(self):
        self.assertEqual(cl.check(self.good, str(self.d)), ([], []))

    def test_problems(self):
        png(self.d / "bad.png", 300, 900, 6)
        self.good["apple"].update(name="x" * 31, keywords="é" * 51, screenshots={"iphone_6_9": ["bad.png", "gone.png"]})
        self.good["google"].update(screenshots={"phone": ["bad.png"]}, privacy={"collected": ["location"]})
        del self.good["google"]["icon"]
        bad = "\n".join(cl.check(self.good, str(self.d))[0])
        for text in ("name is 31", "keywords is 102", "has transparency", "not an accepted", "gone.png is missing",
                     "2 to 8", "320 to 3840", "narrow", "icon is missing", "collects location", "policy link"):
            self.assertIn(text, bad)

    def test_bad_input(self):
        for text in ("{", "[]", "{}"):
            (self.d / "l.json").write_text(text)
            self.assertEqual(cl.main([str(self.d / "l.json")]), 2)
        (self.d / "l.json").write_text(json.dumps(self.good))
        self.assertEqual(cl.main([str(self.d / "l.json")]), 0)

    def test_deeply_nested_json_is_bad_input_not_a_traceback(self):
        """#37: JSON nested past the parser's depth limit exits 2."""
        (self.d / "deep.json").write_text("[" * 100000 + "]" * 100000)
        self.assertEqual(cl.main([str(self.d / "deep.json")]), 2)


if __name__ == "__main__":
    unittest.main()
