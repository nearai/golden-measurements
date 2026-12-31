"""Checks for the apps and kms_roots tables: schema, validator, publisher."""
import contextlib
import io
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from fakes import (CLOUD_APP, INFERENCE_APP, OTHER_ROOT_KEY, ROOT_KEY, SNP_APP, T0, T1, FakeNetwork,  # noqa: E402
                   clone, make_document, make_inputs, make_table_inputs, publish, text_of)
import validate  # noqa: E402

FIRST = "2026-01-03T02:00:00Z"  # T0 + 4h
SECOND = "2026-01-04T02:00:00Z"  # T1 + 4h
WHEN = "2026-01-03T10:00:00Z"
NEW_APP = "12" * 20
NEW_ROOT = "02" + "7" * 64


def problems(document, previous=None, **kwargs):
    return validate.check(text_of(document), previous, **kwargs)


def document_with_tables(published_at=T0, previous=None, inputs=None):
    return make_document(published_at, previous=previous, inputs=inputs or make_table_inputs())


class SchemaTest(unittest.TestCase):
    def setUp(self):
        self.document = document_with_tables()

    def rejected(self, change):
        document = clone(self.document)
        change(document)
        self.assertTrue(any(p.startswith("schema:") for p in problems(document)), problems(document))

    def test_valid(self):
        self.assertEqual(problems(self.document), [])

    def test_kms_roots_without_apps_is_valid(self):
        del self.document["apps"]
        self.assertEqual(problems(self.document), [])

    def test_apps_without_kms_roots_rejected(self):
        self.rejected(lambda d: d.pop("kms_roots"))

    def test_unknown_field_in_an_entry_rejected(self):
        self.rejected(lambda d: d["apps"][CLOUD_APP].update(extra=1))
        self.rejected(lambda d: d["kms_roots"][ROOT_KEY].update(extra=1))

    def test_bad_keys_and_values_rejected(self):
        self.rejected(lambda d: d["apps"].update({"AB" * 20: d["apps"][CLOUD_APP]}))
        self.rejected(lambda d: d["apps"].update({"ab" * 19: d["apps"][CLOUD_APP]}))
        self.rejected(lambda d: d["kms_roots"].update({"04" + "9" * 64: d["kms_roots"][ROOT_KEY]}))
        self.rejected(lambda d: d["apps"][CLOUD_APP].update(kind="gateway"))
        for platforms in ([], ["sgx"], ["tdx", "tdx"], "tdx"):
            self.rejected(lambda d: d["apps"][CLOUD_APP].update(platforms=platforms))
        self.rejected(lambda d: d["kms_roots"][ROOT_KEY].update(id="one"))
        self.rejected(lambda d: d["kms_roots"][ROOT_KEY].update(ca_public_key="xy"))
        self.rejected(lambda d: d["kms_roots"][ROOT_KEY].update(accepted_mr_kms=["ab" * 32] * 2))

    def test_missing_fields_rejected(self):
        for field in ("kind", "platforms", "kms_root", "valid_from"):
            self.rejected(lambda d: d["apps"][CLOUD_APP].pop(field))
        for field in ("id", "ca_public_key", "accepted_mr_kms", "valid_from"):
            self.rejected(lambda d: d["kms_roots"][ROOT_KEY].pop(field))


class SingleFileTest(unittest.TestCase):
    def setUp(self):
        self.document = document_with_tables()

    def has(self, text):
        found = problems(self.document)
        self.assertTrue(any(text in p for p in found), found)

    def test_dangling_kms_root(self):
        self.document["apps"][SNP_APP]["kms_root"] = NEW_ROOT
        self.has("kms_root is not in kms_roots")

    def test_duplicate_ca_public_key(self):
        self.document["kms_roots"][OTHER_ROOT_KEY]["ca_public_key"] = "30" * 8
        self.has("ca_public_key is the same")

    def test_keys_disagree_with_apps(self):
        self.document["keys"]["app_ids"]["inference"] = NEW_APP
        self.has("keys.app_ids.inference")
        self.document["keys"]["app_ids"]["inference"] = CLOUD_APP  # listed, but of the other kind
        self.has("keys.app_ids.inference")

    def test_keys_disagree_with_kms_roots(self):
        self.document["keys"]["accepted_mr_kms"].append("cd" * 32)
        self.has("keys.accepted_mr_kms")
        self.document["keys"]["kms_root_k256"] = NEW_ROOT
        self.has("keys.kms_root_k256")


class AppendOnlyTest(unittest.TestCase):
    def setUp(self):
        self.old = document_with_tables()
        self.new = clone(self.old)
        self.new["published_at"] = "2026-01-03T22:00:00Z"
        self.root = self.new["kms_roots"][ROOT_KEY]

    def has(self, text, previous=None):
        found = problems(self.new, previous or self.old)
        self.assertTrue(any(text in p for p in found), found)

    def valid(self, previous=None):
        self.assertEqual(problems(self.new, previous or self.old), [])

    def test_unchanged_is_valid(self):
        self.valid()

    def test_app_removed(self):
        del self.new["apps"][SNP_APP]
        self.has(f"apps[{SNP_APP}]: removed")

    def test_root_and_tables_removed(self):
        del self.new["apps"], self.new["kms_roots"]
        self.has(f"kms_roots[{ROOT_KEY}]: removed")
        self.has(f"apps[{CLOUD_APP}]: removed")

    def test_app_altered(self):
        for field, value in (("platforms", ["tdx", "snp"]), ("kms_root", ROOT_KEY), ("valid_from", SECOND)):
            with self.subTest(field=field):
                self.new["apps"] = clone(self.old["apps"])
                self.new["apps"][SNP_APP][field] = value
                self.has(f"apps[{SNP_APP}]: altered")

    def test_root_altered(self):
        for field, value in (("id", "kms:other"), ("ca_public_key", "32" * 8), ("valid_from", SECOND)):
            with self.subTest(field=field):
                self.new["kms_roots"] = clone(self.old["kms_roots"])
                self.new["kms_roots"][ROOT_KEY][field] = value
                self.has(f"kms_roots[{ROOT_KEY}]: altered")

    def test_mr_kms_appended(self):
        self.root["accepted_mr_kms"].append("cd" * 32)
        self.valid()

    def test_mr_kms_removed_or_reordered(self):
        previous = clone(self.old)
        previous["kms_roots"][ROOT_KEY]["accepted_mr_kms"] = ["ab" * 32, "cd" * 32]
        for values in (["ab" * 32], ["cd" * 32, "ab" * 32], ["ab" * 32, "ef" * 32]):
            with self.subTest(values=values):
                self.root["accepted_mr_kms"] = values
                self.has("a published accepted_mr_kms value was removed", previous)

    def test_revoked_at_added_then_frozen(self):
        self.new["apps"][SNP_APP]["revoked_at"] = WHEN
        self.new["kms_roots"][OTHER_ROOT_KEY]["revoked_at"] = WHEN
        self.valid()
        revoked = clone(self.new)
        self.new["kms_roots"][OTHER_ROOT_KEY]["accepted_mr_kms"].append("cd" * 32)
        self.has(f"kms_roots[{OTHER_ROOT_KEY}]: revoked_at was changed or removed, or the entry was altered", revoked)
        self.new = clone(revoked)
        del self.new["apps"][SNP_APP]["revoked_at"]
        self.has(f"apps[{SNP_APP}]: revoked_at", revoked)

    def test_new_entries_need_valid_from_plus_4h(self):
        self.new["apps"][NEW_APP] = {"kind": "inference", "platforms": ["tdx"], "kms_root": NEW_ROOT,
                                     "valid_from": SECOND}
        self.new["kms_roots"][NEW_ROOT] = {"id": "kms:new", "ca_public_key": "32" * 8, "accepted_mr_kms": [],
                                           "valid_from": SECOND}
        self.valid()
        self.new["apps"][NEW_APP]["valid_from"] = self.new["kms_roots"][NEW_ROOT]["valid_from"] = FIRST
        self.has(f"apps[{NEW_APP}]: valid_from")
        self.has(f"kms_roots[{NEW_ROOT}]: valid_from")

    def test_previous_without_tables(self):
        previous = make_document(T0)
        self.new = document_with_tables(T1, previous)
        self.valid(previous)
        self.assertEqual(self.new["apps"][CLOUD_APP]["valid_from"], SECOND)

    def test_allow_keys_change_does_not_cover_the_tables(self):
        del self.new["apps"][SNP_APP]
        self.assertTrue(problems(self.new, self.old, allow_keys_change=True))


class MergeTest(unittest.TestCase):
    def setUp(self):
        self.first = document_with_tables()
        self.inputs = make_table_inputs()

    def build(self, previous=None, **kwargs):
        return publish.build(self.inputs, FakeNetwork(), self.first if previous is None else previous, T1, **kwargs)

    def valid(self, document, previous=None):
        self.assertEqual(problems(document, previous or self.first, inputs=self.inputs), [])

    def test_first_appearance(self):
        app = self.first["apps"][SNP_APP]
        self.assertEqual(app, {"kind": "inference", "platforms": ["snp"], "kms_root": OTHER_ROOT_KEY,
                               "valid_from": FIRST})
        self.assertEqual(self.first["kms_roots"][ROOT_KEY],
                         {"id": "kms:one", "ca_public_key": "30" * 8, "accepted_mr_kms": ["ab" * 32],
                          "valid_from": FIRST})

    def test_published_entries_untouched_and_no_change(self):
        self.inputs["apps"].reverse()
        document, changed = self.build()
        self.assertFalse(changed)
        self.assertEqual(document, self.first)

    def test_entries_no_longer_listed_stay(self):
        del self.inputs["apps"], self.inputs["kms_roots"]
        document, changed = self.build()
        self.assertFalse(changed)
        self.assertEqual(document, self.first)

    def test_new_app_and_root(self):
        self.inputs["kms_roots"].append({"k256": NEW_ROOT, "id": "kms:new", "ca_public_key": "32" * 8,
                                         "accepted_mr_kms": []})
        self.inputs["apps"].append({"app_id": NEW_APP, "kind": "inference", "platforms": ["tdx", "snp"],
                                    "kms_root": NEW_ROOT})
        document, changed = self.build()
        self.assertTrue(changed)
        self.assertEqual(document["apps"][NEW_APP]["valid_from"], SECOND)
        self.assertEqual(document["kms_roots"][NEW_ROOT]["valid_from"], SECOND)
        self.assertEqual(document["apps"][CLOUD_APP], self.first["apps"][CLOUD_APP])
        self.valid(document)

    def test_app_may_name_a_published_root_the_inputs_dropped(self):
        del self.inputs["kms_roots"][1]
        self.inputs["apps"].append({"app_id": NEW_APP, "kind": "inference", "platforms": ["snp"],
                                    "kms_root": OTHER_ROOT_KEY})
        document, _ = self.build()
        self.valid(document)

    def test_changed_published_app_rejected(self):
        for field, value in (("platforms", ["snp", "tdx"]), ("kms_root", ROOT_KEY), ("kind", "cloud_api")):
            with self.subTest(field=field):
                self.inputs = make_table_inputs()
                self.inputs["apps"][2][field] = value
                for allow in (False, True):
                    with self.assertRaisesRegex(publish.Rejected, "a published app entry cannot change"):
                        self.build(allow_keys_change=allow)

    def test_changed_published_root_rejected(self):
        for field, value in (("id", "kms:other"), ("ca_public_key", "32" * 8)):
            with self.subTest(field=field):
                self.inputs = make_table_inputs()
                self.inputs["kms_roots"][1][field] = value
                with self.assertRaisesRegex(publish.Rejected, "published KMS root cannot change"):
                    self.build(allow_keys_change=True)

    def test_mr_kms_appended_and_kept(self):
        self.inputs["kms_roots"][0]["accepted_mr_kms"] = ["cd" * 32]
        self.inputs["keys"]["accepted_mr_kms"] = ["cd" * 32]
        document, changed = self.build()
        self.assertTrue(changed)
        self.assertEqual(document["kms_roots"][ROOT_KEY]["accepted_mr_kms"], ["ab" * 32, "cd" * 32])
        self.assertEqual(document["kms_roots"][ROOT_KEY]["valid_from"], FIRST)
        self.valid(document)

    def test_revocation_of_app_and_kms_root(self):
        self.inputs["revoked"] = [{"app": SNP_APP, "revoked_at": WHEN}, {"kms_root": OTHER_ROOT_KEY, "revoked_at": WHEN}]
        document, changed = self.build()
        self.assertTrue(changed)
        self.assertEqual(document["apps"][SNP_APP], {**self.first["apps"][SNP_APP], "revoked_at": WHEN})
        self.assertEqual(document["kms_roots"][OTHER_ROOT_KEY],
                         {**self.first["kms_roots"][OTHER_ROOT_KEY], "revoked_at": WHEN})
        self.valid(document)

    def test_revoked_root_gains_no_mr_kms(self):
        self.inputs["kms_roots"][1]["accepted_mr_kms"] = ["cd" * 32]
        self.inputs["revoked"] = [{"kms_root": OTHER_ROOT_KEY, "revoked_at": WHEN}]
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            document, _ = self.build()
        self.assertEqual(document["kms_roots"][OTHER_ROOT_KEY]["accepted_mr_kms"], [])
        self.assertIn("is revoked; no accepted_mr_kms value is added", errors.getvalue())
        self.valid(document)

    def test_bad_revocation_items(self):
        for item in ({"app": "ab", "revoked_at": WHEN}, {"kms_root": "ab" * 33, "revoked_at": WHEN},
                     {"app": CLOUD_APP, "kms_root": ROOT_KEY, "revoked_at": WHEN},
                     {"app": CLOUD_APP, "digest": "x", "revoked_at": WHEN}, {"app": 1, "revoked_at": WHEN}):
            with self.subTest(item=item):
                self.inputs["revoked"] = [item]
                with self.assertRaises(publish.Rejected):
                    self.build()

    def test_revocation_of_an_entry_that_is_not_in_the_file(self):
        for item in ({"app": NEW_APP, "revoked_at": WHEN}, {"kms_root": NEW_ROOT, "revoked_at": WHEN}):
            with self.subTest(item=item):
                self.inputs["revoked"] = [item]
                with self.assertRaisesRegex(publish.Rejected, "no such entry"):
                    self.build()
                with self.assertRaisesRegex(publish.Rejected, "no such entry"):
                    publish.build({**make_inputs(), "revoked": [item]}, FakeNetwork(), None, T0)

    def test_without_the_lists_no_tables_are_written(self):
        document = make_document()
        self.assertNotIn("apps", document)
        self.assertNotIn("kms_roots", document)
        empty = {**make_inputs(), "apps": [], "kms_roots": []}
        self.assertEqual(text_of(make_document(inputs=empty)), text_of(document))

    def test_allow_keys_change_leaves_the_tables_alone(self):
        self.inputs["keys"]["accepted_mr_kms"] = []
        document, _ = self.build(allow_keys_change=True)
        self.assertEqual(document["keys"]["accepted_mr_kms"], [])
        self.assertEqual(document["apps"], self.first["apps"])
        self.assertEqual(document["kms_roots"], self.first["kms_roots"])
        self.valid_with_keys_change(document)

    def valid_with_keys_change(self, document):
        self.assertEqual(problems(document, self.first, allow_keys_change=True), [])


class InputsTest(unittest.TestCase):
    """The lists are checked before any network access."""

    def refused(self, change, expect, previous=None):
        inputs = make_table_inputs()
        change(inputs)
        net = FakeNetwork()
        with self.assertRaisesRegex(publish.Rejected, expect):
            publish.build(inputs, net, previous, T1)
        self.assertEqual((net.calls, net.tag_listings), ([], []))

    def test_shape_of_the_lists(self):
        self.refused(lambda i: i.update(apps={}), "apps must be a list")
        self.refused(lambda i: i.update(kms_roots="x"), "kms_roots must be a list")
        self.refused(lambda i: i.pop("kms_roots"), "apps needs kms_roots")
        self.refused(lambda i: i["apps"][0].update(valid_from=FIRST), r"apps\[0\] must be an object with the keys")
        self.refused(lambda i: i["kms_roots"][0].pop("id"), r"kms_roots\[0\] must be an object with the keys")

    def test_formats(self):
        for table, field, value in (
                ("apps", "app_id", "AB" * 20), ("apps", "app_id", "ab" * 19), ("apps", "app_id", 1),
                ("apps", "kind", "gateway"), ("apps", "platforms", []), ("apps", "platforms", ["sgx"]),
                ("apps", "platforms", ["tdx", "tdx"]), ("apps", "platforms", "tdx"), ("apps", "platforms", [{}]),
                ("kms_roots", "k256", "04" + "9" * 64), ("kms_roots", "id", "one"),
                ("kms_roots", "ca_public_key", "abc"), ("kms_roots", "accepted_mr_kms", "ab"),
                ("kms_roots", "accepted_mr_kms", ["AB"])):
            with self.subTest(table=table, field=field, value=value):
                self.refused(lambda i: i[table][0].update({field: value}), rf"{table}\[0\]: {field}")

    def test_duplicates(self):
        self.refused(lambda i: i["apps"].append(dict(i["apps"][0])), "a second item with this app_id")
        self.refused(lambda i: i["kms_roots"].append({**i["kms_roots"][0], "ca_public_key": "32" * 8}),
                     "a second item with this k256")
        self.refused(lambda i: i["kms_roots"][1].update(ca_public_key="30" * 8), "already used by another KMS root")
        self.refused(lambda i: i["kms_roots"][0].update(accepted_mr_kms=["ab" * 32] * 2), "repeats a value")

    def test_ca_public_key_of_a_published_root(self):
        previous = document_with_tables()
        self.refused(lambda i: i["kms_roots"][1].update(k256=NEW_ROOT) or i["apps"][2].update(kms_root=NEW_ROOT),
                     "already used by another KMS root", previous)

    def test_unknown_kms_root(self):
        self.refused(lambda i: i["apps"][2].update(kms_root=NEW_ROOT), r"apps\[2\]: kms_root is not a known KMS root")

    def test_keys_must_agree(self):
        self.refused(lambda i: i["keys"]["app_ids"].update(inference=NEW_APP), "keys.app_ids.inference")
        self.refused(lambda i: i["keys"]["app_ids"].update(cloud_api=INFERENCE_APP), "keys.app_ids.cloud_api")
        self.refused(lambda i: i["keys"].update(kms_root_k256=NEW_ROOT), "keys.kms_root_k256")
        self.refused(lambda i: i["keys"]["accepted_mr_kms"].append("cd" * 32), "keys.accepted_mr_kms")


if __name__ == "__main__":
    unittest.main()
