"""Probes for the apps and kms_roots tables: each is a way an unapproved application id, KMS root or KMS measurement
could be accepted, or an approved one changed or dropped, through the validator, the schema or the publisher."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from fakes import (CLOUD_APP, INFERENCE_APP, OTHER_ROOT_KEY, ROOT_KEY, SNP_APP, T0, T1, FakeNetwork,  # noqa: E402
                   clone, make_document, make_table_inputs, publish, text_of)
import validate  # noqa: E402

WHEN = "2026-01-03T10:00:00Z"
NEW_APP = "12" * 20
NEW_ROOT = "02" + "7" * 64


def tables():
    return make_document(T0, inputs=make_table_inputs())


def problems(document, previous=None, **kwargs):
    return validate.check(text_of(document), previous, **kwargs)


def raw_problems(document, previous=None):
    """problems() for a document whose text is not the canonical rendering of a Python value (a trailing newline is
    kept as it is by json.dumps, so text_of is fine here)."""
    return problems(document, previous)


class TrailingNewlineTest(unittest.TestCase):
    """A JSON Schema pattern that ends in $ matches a value with a trailing newline in Python; every table key and
    value must be an exact match."""

    def flagged(self, change):
        document = tables()
        change(document)
        found = problems(document)
        self.assertTrue(found, "accepted")

    def test_app_key(self):
        def change(d):
            d["apps"][CLOUD_APP + "\n"] = d["apps"][CLOUD_APP]
        self.flagged(change)

    def test_root_key_and_reference(self):
        def change(d):
            d["kms_roots"][NEW_ROOT + "\n"] = d["kms_roots"][OTHER_ROOT_KEY]
            d["kms_roots"][NEW_ROOT + "\n"]["ca_public_key"] = "33" * 8
        self.flagged(change)

        def reference(d):
            d["kms_roots"][ROOT_KEY + "\n"] = {**d["kms_roots"][ROOT_KEY], "ca_public_key": "33" * 8}
            d["apps"][SNP_APP]["kms_root"] = ROOT_KEY + "\n"
        self.flagged(reference)

    def test_ca_public_key_twice(self):
        def change(d):
            d["kms_roots"][OTHER_ROOT_KEY]["ca_public_key"] = d["kms_roots"][ROOT_KEY]["ca_public_key"] + "\n"
        self.flagged(change)

    def test_mr_kms_value(self):
        def change(d):
            d["kms_roots"][OTHER_ROOT_KEY]["accepted_mr_kms"] = ["ab" * 32 + "\n"]
        self.flagged(change)

    def test_times(self):
        def change(d):
            d["apps"][SNP_APP]["valid_from"] += "\n"
        self.flagged(change)

        def revoked(d):
            d["apps"][SNP_APP]["revoked_at"] = WHEN + "\n"
        self.flagged(revoked)

    def test_id(self):
        def change(d):
            d["kms_roots"][ROOT_KEY]["id"] += "\n"
        self.flagged(change)


class AppendOnlyProbeTest(unittest.TestCase):
    def setUp(self):
        self.old = tables()
        self.new = clone(self.old)
        self.new["published_at"] = "2026-01-03T22:00:00Z"

    def test_revoked_and_extended_in_one_step(self):
        self.new["kms_roots"][OTHER_ROOT_KEY]["revoked_at"] = WHEN
        self.new["kms_roots"][OTHER_ROOT_KEY]["accepted_mr_kms"].append("cd" * 32)
        self.assertTrue(problems(self.new, self.old))

    def test_revoked_at_moved(self):
        self.old["apps"][SNP_APP]["revoked_at"] = WHEN
        self.new = clone(self.old)
        self.new["published_at"] = "2026-01-03T22:00:00Z"
        self.new["apps"][SNP_APP]["revoked_at"] = "2026-01-03T11:00:00Z"
        self.assertTrue(problems(self.new, self.old))

    def test_value_inserted_in_the_middle(self):
        self.old["kms_roots"][ROOT_KEY]["accepted_mr_kms"] = ["ab" * 32, "cd" * 32]
        self.new = clone(self.old)
        self.new["published_at"] = "2026-01-03T22:00:00Z"
        self.new["kms_roots"][ROOT_KEY]["accepted_mr_kms"] = ["ab" * 32, "ef" * 32, "cd" * 32]
        self.assertTrue(problems(self.new, self.old))

    def test_new_entry_without_or_with_early_valid_from(self):
        self.new["apps"][NEW_APP] = {"kind": "inference", "platforms": ["tdx"], "kms_root": ROOT_KEY}
        self.assertTrue(problems(self.new, self.old))
        self.new["apps"][NEW_APP]["valid_from"] = "2026-01-03T00:00:00Z"
        self.assertTrue(problems(self.new, self.old))

    def test_table_dropped_then_keys_flag(self):
        del self.new["apps"], self.new["kms_roots"]
        self.assertTrue(problems(self.new, self.old, allow_keys_change=True))


class KeysAgreementTest(unittest.TestCase):
    def setUp(self):
        self.document = tables()

    def test_keys_app_under_another_root_than_keys_root(self):
        self.document["apps"][INFERENCE_APP]["kms_root"] = OTHER_ROOT_KEY
        self.assertTrue(problems(self.document))

    def test_keys_app_revoked(self):
        self.document["apps"][INFERENCE_APP]["revoked_at"] = WHEN
        self.assertTrue(problems(self.document))

    def test_keys_root_revoked(self):
        self.document["kms_roots"][ROOT_KEY]["revoked_at"] = WHEN
        self.assertTrue(problems(self.document))


class DuplicateKeysTest(unittest.TestCase):
    def test_duplicate_member_in_the_file(self):
        document = tables()
        text = text_of(document)
        app = json.dumps(document["apps"][SNP_APP], sort_keys=True, indent=2)
        doubled = text.replace(f'"{SNP_APP}": ', f'"{SNP_APP}": {app.replace(chr(10), chr(10) + "    ")},\n    "{SNP_APP}": ', 1)
        self.assertNotEqual(doubled, text)
        self.assertTrue(validate.check(doubled))

    def test_duplicate_member_in_previous_or_inputs(self):
        for loader in (validate.load_json, publish.load_json):
            with self.assertRaises(ValueError):
                loader('{"apps": {}, "apps": {"x": 1}}')


class PreviousTest(unittest.TestCase):
    def run_publish(self, previous_path, inputs):
        with tempfile.TemporaryDirectory() as tmp:
            inputs_path = Path(tmp) / "inputs.json"
            inputs_path.write_text(json.dumps(inputs))
            out = Path(tmp) / "out.json"
            args = ["--inputs", str(inputs_path), "--output", str(out), "--published-at", "2026-01-04T00:00:00Z"]
            if previous_path is not None:
                args += ["--previous", str(previous_path(tmp))]
            return publish.main(args, net=FakeNetwork()), out.exists()

    def test_missing_previous_file_is_an_error(self):
        code, written = self.run_publish(lambda tmp: Path(tmp) / "nope.json", make_table_inputs())
        self.assertNotEqual(code, 0)
        self.assertFalse(written)

    def test_empty_previous_is_an_error(self):
        def empty(tmp):
            path = Path(tmp) / "prev.json"
            path.write_text("{}")
            return path
        code, written = self.run_publish(empty, make_table_inputs())
        self.assertNotEqual(code, 0)
        self.assertFalse(written)


class InputTypeTest(unittest.TestCase):
    def refused(self, change):
        inputs = make_table_inputs()
        change(inputs)
        with self.assertRaises(publish.Rejected):
            publish.build(inputs, FakeNetwork(), None, T1)

    def test_keys_with_the_wrong_types(self):
        self.refused(lambda i: i["keys"]["app_ids"].update(inference=[INFERENCE_APP]))
        self.refused(lambda i: i["keys"].update(kms_root_k256=[ROOT_KEY]))
        self.refused(lambda i: i["keys"].update(accepted_mr_kms="ab"))

    def test_items_with_the_wrong_types(self):
        self.refused(lambda i: i["apps"][0].update(kms_root=[ROOT_KEY]))
        self.refused(lambda i: i["apps"][0].update(kind=["inference"]))
        self.refused(lambda i: i["kms_roots"][0].update(k256=[1]))
        self.refused(lambda i: i["kms_roots"][0].update(accepted_mr_kms=[["ab"]]))
        self.refused(lambda i: i["apps"].append("x"))


class RevokedUseTest(unittest.TestCase):
    def test_a_new_app_cannot_name_a_revoked_root(self):
        old = tables()
        old["kms_roots"][OTHER_ROOT_KEY]["revoked_at"] = WHEN
        new = clone(old)
        new["published_at"] = "2026-01-03T22:00:00Z"
        new["apps"][NEW_APP] = {"kind": "inference", "platforms": ["snp"], "kms_root": OTHER_ROOT_KEY,
                                "valid_from": "2026-01-04T02:00:00Z"}
        self.assertTrue(problems(new, old))


if __name__ == "__main__":
    unittest.main()
