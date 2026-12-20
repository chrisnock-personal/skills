"""Offline tests for skills/local-ci-run/scripts/workflow_yaml.py (issue #17).

Inline YAML only; no network, no repository files.
"""
import importlib.util
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "..", "skills", "local-ci-run", "scripts", "workflow_yaml.py")
spec = importlib.util.spec_from_file_location("workflow_yaml", SCRIPT)
wy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wy)


class FlowEscapeTests(unittest.TestCase):
    def test_backslash_before_closing_quote_in_flow_list(self):
        # The file text is: v: ["C:\\", "b"]   (two backslashes)
        self.assertEqual(wy.load_yaml('v: ["C:\\\\", "b"]\n'), {"v": ["C:\\", "b"]})

    def test_backslash_before_closing_quote_in_flow_map(self):
        self.assertEqual(wy.load_yaml('m: {k: "a\\\\"}\n'), {"m": {"k": "a\\"}})

    def test_escaped_quote_still_works(self):
        self.assertEqual(wy.load_yaml('v: ["say \\"hi\\""]\n'), {"v": ['say "hi"']})


class TextTests(unittest.TestCase):
    def test_tab_inside_block_scalar_is_kept(self):
        self.assertEqual(wy.load_yaml("run: |\n  printf 'a\tb'\n"), {"run": "printf 'a\tb'\n"})

    def test_leading_tab_indentation_still_works(self):
        self.assertEqual(wy.load_yaml("a:\n\tb: 1\n"), {"a": {"b": "1"}})


class DuplicateKeyTests(unittest.TestCase):
    def test_duplicate_key_in_mapping_is_an_error(self):
        with self.assertRaises(wy.YamlError):
            wy.load_yaml("a: 1\na: 2\n")

    def test_duplicate_key_in_flow_map_is_an_error(self):
        with self.assertRaises(wy.YamlError):
            wy.load_yaml("m: {a: 1, a: 2}\n")


class NestingTests(unittest.TestCase):
    def test_deep_flow_nesting_is_a_yaml_error(self):
        with self.assertRaises(wy.YamlError):
            wy.load_yaml("a: " + "[" * 5000 + "]" * 5000 + "\n")


class DocumentTests(unittest.TestCase):
    def test_second_document_is_an_error(self):
        with self.assertRaises(wy.YamlError):
            wy.load_yaml("a: 1\n---\nb: 2\n")

    def test_single_leading_marker_is_fine(self):
        self.assertEqual(wy.load_yaml("---\na: 1\n"), {"a": "1"})

    def test_marker_text_inside_block_scalar_is_not_a_document(self):
        self.assertEqual(wy.load_yaml("run: |\n  echo a\n  ---\n"), {"run": "echo a\n---\n"})


if __name__ == "__main__":
    unittest.main()
