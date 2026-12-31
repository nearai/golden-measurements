"""Checks for scripts/validate.py and the schema."""
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from fakes import BUILD, D, T0, T1, FakeNetwork, clone, make_document, publish, row, text_of  # noqa: E402
import validate  # noqa: E402


def problems(document, previous=None, **kwargs):
    return validate.check(text_of(document), previous, **kwargs)


class SchemaTest(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(problems(make_document()), [])

    def test_unknown_fields_rejected(self):
        for path in (lambda d: d.update(extra=1),
                     lambda d: d["images"]["nearaidev/app"][D("a")].update(extra=1),
                     lambda d: next(iter(d["compose_files"].values())).update(extra=1),
                     lambda d: next(iter(d["os_images"].values())).update(extra=1),
                     lambda d: d["keys"].update(extra=1)):
            document = make_document()
            path(document)
            self.assertTrue(problems(document), path)

    def test_date_only_valid_from_rejected(self):
        document = make_document()
        document["images"]["nearaidev/app"][D("a")]["valid_from"] = "2026-01-03"
        self.assertTrue(problems(document))

    def test_non_canonical_form_and_names(self):
        document = make_document()
        self.assertTrue(validate.check(json.dumps(document), None))  # unsorted, one line
        document["images"]["Docker.io/x"] = document["images"].pop("nginx")
        self.assertTrue(problems(document))

    def test_docker_hub_prefixed_names_are_not_canonical(self):
        for name in ("docker.io/nearaidev/app", "index.docker.io/nearaidev/app", "registry-1.docker.io/library/nginx"):
            document = make_document()
            document["images"][name] = {D("a"): document["images"]["nearaidev/app"][D("a")]}
            self.assertTrue(any("not canonical" in problem for problem in problems(document)), name)

    def test_sev_snp_shape_accepted_and_mixed_or_malformed_rejected(self):
        snp_shape = {
            "measurement": "a" * 96,
            "vm_config": {
                "vcpus": 192,
                "memory_bytes": 1288490188800,
                "qemu": "10.2.1",
                "gpus": 8,
                "nvswitches": 0,
                "pci_hole64_size": 8796093022208,
                "hotplug_off": True,
                "hugepages": False,
                "vcpu_type": "EPYC-v4",
                "guest_features": 1,
            },
        }
        document = make_document()
        document["os_images"]["9" * 64] = {
            "id": "os:dstack-0.6.8",
            "kind": "inference",
            "archive": "https://example.org/mr.tar.gz",
            "computed_with": "dstack-mr v0.6.8",
            "shapes": [snp_shape],
            "valid_from": "2026-01-03T02:00:00Z",
        }
        self.assertEqual(problems(document), [])

        bad_len = clone(document)
        bad_len["os_images"]["9" * 64]["shapes"][0]["measurement"] = "a" * 64
        self.assertTrue(problems(bad_len))

        mixed = clone(document)
        mixed["os_images"]["9" * 64]["shapes"][0]["mrtd"] = "b" * 96
        self.assertTrue(problems(mixed))

        bad_gf = clone(document)
        bad_gf["os_images"]["9" * 64]["shapes"][0]["vm_config"]["guest_features"] = 0
        self.assertTrue(problems(bad_gf))


class AppendOnlyTest(unittest.TestCase):
    def setUp(self):
        self.old = make_document(T0)
        self.new = clone(self.old)
        self.new["published_at"] = "2026-01-03T22:00:00Z"

    def test_unchanged_is_valid(self):
        self.assertEqual(problems(self.new, self.old), [])

    def test_real_merge_is_valid(self):
        net = FakeNetwork()
        net.tags["nearaidev/app"] = D("f")
        net.tag_rows["nearaidev/app"] = [row("prod", D("f"))]
        net.attestations[("nearaidev/app", D("f"))] = BUILD
        self.assertEqual(problems(make_document(T1, net, self.old), self.old), [])

    def test_removed_entry(self):
        del self.new["images"]["nginx"][D("c")]
        self.new["images"]["nginx"][D("e")] = {"upstream": True, "valid_from": "2026-01-04T02:00:00Z"}
        self.assertTrue(any("removed" in e for e in problems(self.new, self.old)))
        self.new["compose_files"].popitem()
        self.assertTrue(any("compose_files" in e and "removed" in e for e in problems(self.new, self.old)))

    def test_altered_entry(self):
        self.new["images"]["nearaidev/app"][D("a")]["commit"] = "9" * 40
        self.assertTrue(any("altered" in e for e in problems(self.new, self.old)))

    def test_changed_valid_from(self):
        self.new["images"]["nearaidev/app"][D("a")]["valid_from"] = "2026-01-01T02:00:00Z"
        self.assertTrue(problems(self.new, self.old))

    def test_revoked_at_added_changed_removed(self):
        self.new["images"]["nearaidev/app"][D("a")]["revoked_at"] = "2026-01-03T10:00:00Z"
        self.assertEqual(problems(self.new, self.old), [])
        revoked = clone(self.new)
        changed = clone(revoked)
        changed["images"]["nearaidev/app"][D("a")]["revoked_at"] = "2026-01-03T11:00:00Z"
        self.assertTrue(problems(changed, revoked))
        removed = clone(revoked)
        del removed["images"]["nearaidev/app"][D("a")]["revoked_at"]
        self.assertTrue(any("revoked_at" in e for e in problems(removed, revoked)))

    def test_new_entry_valid_from_must_be_plus_4h(self):
        self.new["images"]["nginx"][D("e")] = {"upstream": True, "valid_from": "2026-01-03T22:00:00Z"}
        self.assertTrue(any("+ 4h" in e or "4h" in e for e in problems(self.new, self.old)))

    def test_published_at_not_earlier(self):
        self.new["published_at"] = "2026-01-01T00:00:00Z"
        self.assertTrue(any("earlier" in e for e in problems(self.new, self.old)))

    def test_keys(self):
        self.new["keys"]["accepted_mr_kms"].append("cd" * 32)
        self.assertEqual(problems(self.new, self.old), [])
        self.new["keys"]["kms_root_k256"] = "03" + "a" * 64
        self.assertTrue(problems(self.new, self.old))
        self.assertEqual(problems(self.new, self.old, allow_keys_change=True), [])
        removed = clone(self.old)
        removed["keys"]["accepted_mr_kms"] = []
        self.assertTrue(problems(removed, self.old))
        self.assertEqual(problems(removed, self.old, allow_keys_change=True), [])


class InputsTest(unittest.TestCase):
    def test_shipped_inputs_make_a_valid_file(self):
        inputs = json.loads((Path(__file__).resolve().parents[1] / "inputs/prod.json").read_text())
        net = FakeNetwork()
        net.tags = {i["name"]: D("a") for i in inputs["images"]}
        net.tag_rows = {i["name"]: [row("prod", D("a"))] for i in inputs["images"]}
        net.files = {"prod/a.yaml": b"x: 1\n"}
        document = json.loads(text_of(make_document(inputs=inputs, net=_Everything(net))))
        self.assertEqual(problems(document), [])
        self.assertEqual(sorted(document["apps"]), sorted(a["app_id"] for a in inputs["apps"]))
        self.assertEqual(sorted(document["kms_roots"]), sorted(r["k256"] for r in inputs["kms_roots"]))
        publish.reject_tables(inputs, {})


class _Everything:
    """A fake whose attestations accept every digest, with the allowed identity of each tracked image."""
    def __init__(self, net):
        self.net = net

    def __getattr__(self, name):
        return getattr(self.net, name)

    def attestation(self, image, digest):
        inputs = json.loads((Path(__file__).resolve().parents[1] / "inputs/prod.json").read_text())
        item = next(i for i in inputs["images"] if i["name"] == image)
        allowed = item["allowed"]
        return {"repo": "https://github.com/" + allowed["repo"], "commit": "1" * 40,
                "workflow": allowed["workflow_prefix"], "ref": allowed["ref"],
                "signer_repo": "https://github.com/" + allowed["repo"], "signer_ref": allowed["ref"]}


if __name__ == "__main__":
    unittest.main()
