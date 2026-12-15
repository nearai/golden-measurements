"""Checks that an OS image entry may gain shapes (publish.merge and validate.check)."""
import contextlib
import io
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from fakes import T0, T1, FakeNetwork, clone, make_document, make_inputs, publish, text_of  # noqa: E402
import validate  # noqa: E402

KEY = "4" * 64
SECOND = {"vm_config": {"vcpus": 12, "memory_bytes": 4, "qemu": "9", "gpus": 1},
          "mrtd": "5" * 96, "rtmr0": "a" * 96, "rtmr1": "7" * 96, "rtmr2": "8" * 96}
LATER = "2026-01-04T02:00:00Z"  # T1 + 4 hours


def problems(document, previous=None):
    return validate.check(text_of(document), previous)


def inputs_with(*extra):
    inputs = make_inputs()
    inputs["os_images"][0]["shapes"] += [clone(s) for s in extra]
    return inputs


def build(inputs, previous, when=T1):
    stderr = io.StringIO()
    with contextlib.redirect_stderr(stderr):
        document, changed = publish.build(inputs, FakeNetwork(), previous, when)
    return document, changed, stderr.getvalue()


class MergeShapesTest(unittest.TestCase):
    def setUp(self):
        self.first = make_document(T0)

    def test_first_release_has_no_shape_valid_from(self):
        document = make_document(T0, inputs=inputs_with(SECOND))
        shapes = document["os_images"][KEY]["shapes"]
        self.assertEqual(len(shapes), 2)
        self.assertTrue(all("valid_from" not in s for s in shapes))
        self.assertEqual(problems(document), [])

    def test_added_shape_is_appended_with_valid_from(self):
        document, changed, _ = build(inputs_with(SECOND), self.first)
        self.assertTrue(changed)
        entry, old = document["os_images"][KEY], self.first["os_images"][KEY]
        self.assertEqual(entry["shapes"][:1], old["shapes"])
        self.assertEqual(entry["shapes"][1], {**SECOND, "valid_from": LATER})
        self.assertEqual({k: v for k, v in entry.items() if k != "shapes"}, {k: v for k, v in old.items() if k != "shapes"})
        self.assertEqual(problems(document, self.first), [])

    def test_second_run_changes_nothing(self):
        second, _, _ = build(inputs_with(SECOND), self.first)
        again, changed, _ = build(inputs_with(SECOND), second, when=T1.replace(hour=23))
        self.assertFalse(changed)
        self.assertEqual(text_of(again), text_of(second))

    def test_unchanged_inputs_are_unchanged(self):
        document, changed, _ = build(make_inputs(), self.first)
        self.assertFalse(changed)
        self.assertEqual(text_of(document), text_of(self.first))

    def test_inputs_with_own_valid_from_compare_without_it(self):
        second, _, _ = build(inputs_with(SECOND), self.first)
        stamped = {**SECOND, "valid_from": "2030-01-01T00:00:00Z"}
        again, changed, _ = build(inputs_with(stamped), second, when=T1.replace(hour=23))
        self.assertFalse(changed)

    def test_dropped_shape_is_kept(self):
        second, _, _ = build(inputs_with(SECOND), self.first)
        inputs = make_inputs()
        inputs["os_images"][0]["shapes"] = [clone(SECOND)]
        again, changed, _ = build(inputs, second, when=T1.replace(hour=23))
        self.assertFalse(changed)
        self.assertEqual(len(again["os_images"][KEY]["shapes"]), 2)

    def test_other_fields_keep_published_values_and_warn(self):
        inputs = inputs_with(SECOND)
        inputs["os_images"][0]["id"] = "os:renamed"
        document, _, stderr = build(inputs, self.first)
        entry = document["os_images"][KEY]
        self.assertEqual(entry["id"], self.first["os_images"][KEY]["id"])
        self.assertEqual(len(entry["shapes"]), 2)
        self.assertIn("warning", stderr)
        self.assertIn("id", stderr)
        self.assertEqual(problems(document, self.first), [])

    def test_revoked_entry_gains_nothing(self):
        self.first["os_images"][KEY]["revoked_at"] = "2026-01-03T00:00:00Z"
        document, changed, stderr = build(inputs_with(SECOND), self.first)
        self.assertFalse(changed)
        self.assertIn("revoked", stderr)


class ValidateShapesTest(unittest.TestCase):
    def setUp(self):
        self.old, _, _ = build(inputs_with(SECOND), make_document(T0))
        self.old["published_at"] = "2026-01-03T22:00:00Z"
        self.third = {**SECOND, "rtmr0": "b" * 96}
        self.new = clone(self.old)
        self.new["published_at"] = "2026-01-05T22:00:00Z"
        self.expected = "2026-01-06T02:00:00Z"

    def shapes(self):
        return self.new["os_images"][KEY]["shapes"]

    def assertRejected(self, text):
        found = problems(self.new, self.old)
        self.assertTrue(any(KEY in e and text in e for e in found), found)

    def test_unchanged_valid(self):
        self.assertEqual(problems(self.new, self.old), [])

    def test_appended_shape_valid(self):
        self.shapes().append({**self.third, "valid_from": self.expected})
        self.assertEqual(problems(self.new, self.old), [])

    def test_removed_shape(self):
        self.shapes().pop()
        self.assertRejected("shape")

    def test_altered_shape(self):
        self.shapes()[0]["rtmr0"] = "c" * 96
        self.assertRejected("shape")

    def test_altered_valid_from_of_published_shape(self):
        self.shapes()[1]["valid_from"] = self.expected
        self.assertRejected("shape")

    def test_reordered_shapes(self):
        self.shapes().reverse()
        self.assertRejected("shape")

    def test_appended_without_valid_from(self):
        self.shapes().append(self.third)
        self.assertRejected("valid_from")

    def test_appended_with_wrong_valid_from(self):
        self.shapes().append({**self.third, "valid_from": "2026-01-06T03:00:00Z"})
        self.assertRejected("valid_from")

    def test_appended_repeat_of_published_shape(self):
        self.shapes().append({**self.shapes()[0], "valid_from": self.expected})
        self.assertRejected("repeats")

    def test_changed_kind_or_archive(self):
        for field, value in (("kind", "cloud_api"), ("archive", "https://example.org/b.tar.gz"),
                             ("id", "os:other"), ("computed_with", "tool 2"), ("valid_from", "2026-02-01T00:00:00Z")):
            document = clone(self.new)
            document["os_images"][KEY][field] = value
            found = problems(document, self.old)
            self.assertTrue(any(KEY in e and "altered" in e for e in found), (field, found))

    def test_added_revoked_at_accepted(self):
        self.new["os_images"][KEY]["revoked_at"] = "2026-01-05T00:00:00Z"
        self.assertEqual(problems(self.new, self.old), [])

    def test_revoked_and_extra_shape(self):
        self.new["os_images"][KEY]["revoked_at"] = "2026-01-05T00:00:00Z"
        self.shapes().append({**self.third, "valid_from": self.expected})
        self.assertEqual(problems(self.new, self.old), [])

    def test_revoked_entry_cannot_gain_shapes(self):
        self.old["os_images"][KEY]["revoked_at"] = "2026-01-03T00:00:00Z"
        self.new["os_images"][KEY]["revoked_at"] = "2026-01-03T00:00:00Z"
        self.shapes().append({**self.third, "valid_from": self.expected})
        self.assertRejected("revoked_at")

    def test_without_previous_only_well_formed(self):
        self.shapes()[1]["valid_from"] = "2026-01-06T03:00:00Z"
        self.assertEqual(problems(self.new), [])
        self.shapes()[1]["valid_from"] = "2026-01-06"
        self.assertTrue(problems(self.new))

    def test_appended_sev_snp_shape_valid(self):
        snp = {
            "measurement": "d" * 96,
            "vm_config": {
                "vcpus": 192, "memory_bytes": 1288490188800, "qemu": "10.2.1",
                "gpus": 8, "vcpu_type": "EPYC-v4", "guest_features": 1,
            },
            "valid_from": self.expected,
        }
        self.shapes().append(snp)
        self.assertEqual(problems(self.new, self.old), [])


if __name__ == "__main__":
    unittest.main()
