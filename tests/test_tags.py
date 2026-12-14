"""Checks for scripts/tags.py."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from tags import next_tag, previous_tag  # noqa: E402

P = "prod-"
OTHER = ["old-prod-2026-01-05", "xprod-2026-01-05.1", "prod-2026-01-09-rc", "prod-2026-1-09", "staging-2026-01-09"]


class TagsTest(unittest.TestCase):
    def test_none(self):
        self.assertEqual(previous_tag([], P), "")
        self.assertEqual(next_tag([], P, "2026-01-10"), "prod-2026-01-10")

    def test_other_namespace_ignored(self):
        self.assertEqual(previous_tag(OTHER, P), "")
        self.assertEqual(next_tag(OTHER, P, "2026-01-09"), "prod-2026-01-09")

    def test_suffixes_on_one_day(self):
        tags = OTHER + ["prod-2026-01-10", "prod-2026-01-10.1", "prod-2026-01-10.2"]
        self.assertEqual(previous_tag(tags, P), "prod-2026-01-10.2")
        self.assertEqual(next_tag(tags, P, "2026-01-10"), "prod-2026-01-10.3")
        self.assertEqual(next_tag(tags, P, "2026-01-11"), "prod-2026-01-11")

    def test_suffix_after_base_only(self):
        tags = ["prod-2026-12-11"]
        self.assertEqual(next_tag(tags, P, "2026-12-11"), "prod-2026-12-11.1")
        tags += ["prod-2026-12-11.1", "prod-2026-12-12"]
        self.assertEqual(previous_tag(tags[:2], P), "prod-2026-12-11.1")
        self.assertEqual(previous_tag(tags, P), "prod-2026-12-12")

    def test_ordering(self):
        tags = ["prod-2026-01-10.10", "prod-2026-01-10.9", "prod-2026-01-09.12", "prod-2026-01-11", "prod-2026-01-11.bad"]
        self.assertEqual(previous_tag(tags, P), "prod-2026-01-11")
        self.assertEqual(previous_tag(tags[:3], P), "prod-2026-01-10.10")


if __name__ == "__main__":
    unittest.main()
