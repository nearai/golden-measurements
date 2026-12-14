"""Checks for scripts/publish.py."""
import hashlib
import json
import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from fakes import (BUILD, COMPOSE_CRLF, COMPOSE_NO_NEWLINE, D, PUBLISH, T0, T1, FakeNetwork,  # noqa: E402
                      make_document, make_inputs, publish, row, text_of)
import validate  # noqa: E402


class CanonicalNameTest(unittest.TestCase):
    def test_names(self):
        for ref, want in [(f"docker.io/nearaidev/x:tag", "nearaidev/x"), ("docker.io/library/nginx", "nginx"),
                          ("NearAIDev/X", "nearaidev/x"), ("nearaidev/x:1.2", "nearaidev/x"),
                          ("registry.example:5000/a/b:t", "registry.example:5000/a/b")]:
            self.assertEqual(publish.canonical_name(ref), want)

    def test_docker_hub_prefixes(self):
        for host in ("docker.io", "index.docker.io", "registry-1.docker.io", "Index.Docker.IO"):
            for library, name in (("", "nearaidev/x"), ("library/", "nginx")):
                for tag in ("", ":1.2"):
                    self.assertEqual(publish.canonical_name(f"{host}/{library}{name}{tag}"), name)
        # Only a Docker Hub host is dropped; another registry and a path that merely contains the name stay.
        for ref in ("ghcr.io/nearaidev/x", "myindex.docker.io/nearaidev/x", "quay.io/docker.io/x",
                    "registry.example:5000/library/nginx"):
            self.assertEqual(publish.canonical_name(ref), ref)

    def test_extract_with_hub_prefixes(self):
        text = (f"image: index.docker.io/nearaidev/Engine:v1@{D('a')}\n"
                f"image: registry-1.docker.io/library/nginx@{D('b')}\n"
                f"image: registry-1.docker.io/nearaidev/engine@{D('c')}\n")
        self.assertEqual(publish.extract_images(text), {
            ("nearaidev/engine", D("a")), ("nginx", D("b")), ("nearaidev/engine", D("c"))})

    def test_extract(self):
        text = f"image: docker.io/nearaidev/X:tag@{D('a')}\nimage: docker.io/library/nginx@{D('B')[:7]}{'b' * 64}\n"
        found = publish.extract_images(text)
        self.assertIn(("nearaidev/x", D("a")), found)
        self.assertEqual(len(found), 2)

    def test_extract_default_value(self):
        a, b, c, d = D("a"), D("b"), D("c"), D("d")
        text = "\n".join([
            f"image: ${{COMPOSE_MANAGER_IMAGE:-nearaidev/compose-manager@{a}}}",
            f'image: "${{OTHER_IMAGE-docker.io/nearaidev/other:1.2@{b}}}"',
            f"image: '${{THIRD:-docker.io/library/nginx:1.27@{c}}}'",
            f"image: nearaidev/plain@{d}",
            "image: ${NO_DEFAULT}",
            "image: ${NO_DIGEST:-nearaidev/x:tag}",
        ])
        self.assertEqual(publish.extract_images(text), {
            ("nearaidev/compose-manager", a), ("nearaidev/other", b), ("nginx", c), ("nearaidev/plain", d)})
        for name, _ in publish.extract_images(text):
            self.assertNotIn("${", name)
            self.assertNotIn(":-", name)
            self.assertEqual(publish.canonical_name(name), name)


class HarvestTest(unittest.TestCase):
    def test_first_release(self):
        document = make_document()
        self.assertEqual(document["published_at"], "2026-01-02T22:00:00Z")
        entry = document["images"]["nearaidev/app"][D("a")]
        self.assertEqual(entry, {"repo": "https://github.com/nearai/example", "commit": BUILD["commit"],
                                 "workflow": ".github/workflows/build.yml@refs/heads/main",
                                 "build_env": {"FLAG": "1"}, "valid_from": "2026-01-03T02:00:00Z"})
        self.assertEqual(document["images"]["nearaidev/engine"][D("b")]["workflow"],
                         ".github/workflows/publish-engine.yaml@refs/heads/main")
        self.assertEqual(document["images"]["nginx"][D("c")], {"upstream": True, "valid_from": "2026-01-03T02:00:00Z"})

    def test_provenance_mismatch_rejected(self):
        for change in ({"repo": "https://github.com/nearai/other"}, {"ref": "refs/heads/dev"},
                       {"workflow": ".github/workflows/other.yml"}, {"signer_ref": "refs/heads/feature"},
                       {"signer_repo": "https://github.com/nearai/other"}):
            net = FakeNetwork()
            net.attestations[("nearaidev/app", D("a"))] = {**BUILD, **change}
            with self.assertRaises(publish.Rejected):
                make_document(net=net)

    def test_missing_provenance_rejected(self):
        net = FakeNetwork()
        del net.attestations[("nearaidev/engine", D("b"))]
        with self.assertRaises(publish.Rejected):
            make_document(net=net)

    def test_provenance_subject_through_containing_index(self):
        net = FakeNetwork()
        inputs = make_inputs()
        inputs["images"][0]["provenance_subject"] = "containing_index"
        del net.attestations[("nearaidev/app", D("a"))]
        net.indexes[("nearaidev/app", D("a"))] = [D("e")]
        net.attestations[("nearaidev/app", D("e"))] = BUILD
        entry = make_document(net=net, inputs=inputs)["images"]["nearaidev/app"][D("a")]
        self.assertEqual(entry["provenance_subject"], D("e"))

    def test_own_attestation_wins_without_subject(self):
        inputs = make_inputs()
        inputs["images"][0]["provenance_subject"] = "containing_index"
        entry = make_document(inputs=inputs)["images"]["nearaidev/app"][D("a")]
        self.assertNotIn("provenance_subject", entry)

    def test_subject_rule_fails_closed(self):
        inputs = make_inputs()
        inputs["images"][0]["provenance_subject"] = "containing_index"
        for indexes in ([], [D("e"), D("f")]):
            net = FakeNetwork()
            del net.attestations[("nearaidev/app", D("a"))]
            net.indexes[("nearaidev/app", D("a"))] = indexes
            net.attestations[("nearaidev/app", D("e"))] = BUILD
            net.attestations[("nearaidev/app", D("f"))] = BUILD
            with self.assertRaises(publish.Rejected):
                make_document(net=net, inputs=inputs)
        net = FakeNetwork()  # without the rule, a missing attestation is never worked around
        del net.attestations[("nearaidev/app", D("a"))]
        net.indexes[("nearaidev/app", D("a"))] = [D("e")]
        net.attestations[("nearaidev/app", D("e"))] = BUILD
        with self.assertRaises(publish.Rejected):
            make_document(net=net)

    def test_hub_prefixed_image_of_ours_is_checked_as_ours(self):
        """An image of ours written with another Docker Hub host name needs provenance and a production tag."""
        for host in ("index.docker.io", "registry-1.docker.io"):
            net = FakeNetwork()
            net.files["prod/three.yaml"] = f"image: {host}/nearaidev/engine@{D('e')}\n".encode()
            with self.assertRaises(publish.Rejected):  # no attestation: it is not listed as upstream
                make_document(net=net)
            net.attestations[("nearaidev/engine", D("e"))] = PUBLISH
            with self.assertRaisesRegex(publish.Rejected, "no production or release tag"):
                make_document(net=net)
            net.tag_rows["nearaidev/engine"].append(row("v1.2.3", D("e")))
            entry = make_document(net=net)["images"]["nearaidev/engine"][D("e")]
            self.assertNotIn("upstream", entry)

    def test_compose_hash_is_of_raw_bytes(self):
        files = make_document()["compose_files"]
        self.assertEqual(set(files), {hashlib.sha256(COMPOSE_CRLF).hexdigest(),
                                      hashlib.sha256(COMPOSE_NO_NEWLINE).hexdigest()})
        entry = files[hashlib.sha256(COMPOSE_CRLF).hexdigest()]
        self.assertEqual((entry["path"], entry["commit"]), ("prod/one.yaml", "3" * 40))


REAL_FORM = json.dumps([{"verificationResult": {"signature": {"certificate": {
    "sourceRepositoryURI": "https://github.com/nearai/example", "sourceRepositoryDigest": "1" * 40,
    "sourceRepositoryRef": "refs/heads/main",
    "buildSignerURI": "https://github.com/nearai/example/.github/workflows/build.yml@refs/heads/main"}}}}])


class AttestationParseTest(unittest.TestCase):
    def test_realistic_certificate_gives_one_ref(self):
        found = publish.parse_attestation(REAL_FORM)
        self.assertEqual((found["workflow"], found["signer_ref"], found["signer_repo"]),
                         (".github/workflows/build.yml", "refs/heads/main", "https://github.com/nearai/example"))
        net = FakeNetwork()
        net.attestations[("nearaidev/app", D("a"))] = found
        entry = make_document(net=net)["images"]["nearaidev/app"][D("a")]
        self.assertEqual(entry["workflow"], ".github/workflows/build.yml@refs/heads/main")

    def test_missing_field_is_named(self):
        broken = json.loads(REAL_FORM)
        del broken[0]["verificationResult"]["signature"]["certificate"]["sourceRepositoryDigest"]
        with self.assertRaisesRegex(publish.Rejected, "sourceRepositoryDigest"):
            publish.parse_attestation(json.dumps(broken))
        with self.assertRaises(publish.Rejected):
            publish.parse_attestation("[]")

    def test_tool_failure_is_not_missing_attestation(self):
        from unittest import mock
        net = publish.Network()
        def run(stderr):
            return mock.Mock(returncode=1, stdout="", stderr=stderr)
        with mock.patch("subprocess.run", return_value=run("unknown command \"attestation\" for \"gh\"\nusage")):
            with self.assertRaisesRegex(publish.Unavailable, "unknown command"):
                net.attestation("nearaidev/app", D("a"))
        missing = ("Error: HTTP 404: Not Found (https://api.github.com/orgs/nearai/attestations/sha256:" + "a" * 64
                   + "?per_page=30&predicate_type=https%3A%2F%2Fslsa.dev%2Fprovenance%2Fv1)")
        with mock.patch("subprocess.run", return_value=run(missing)):
            self.assertIsNone(net.attestation("nearaidev/app", D("a")))
        other_404 = "Error: HTTP 404: Not Found (https://api.github.com/orgs/nobody/members)"
        with mock.patch("subprocess.run", return_value=run(other_404)):
            with self.assertRaises(publish.Unavailable):
                net.attestation("nearaidev/app", D("a"))
        with mock.patch("subprocess.run", return_value=run("Error: no attestations found for subject")):
            self.assertIsNone(net.attestation("nearaidev/app", D("a")))
        with mock.patch("subprocess.run", side_effect=FileNotFoundError):
            with self.assertRaises(publish.Unavailable):
                net.attestation("nearaidev/app", D("a"))

    def test_containing_indexes(self):
        from unittest import mock
        net = publish.Network()
        tags = {"results": [{"digest": D("e"), "images": [{"digest": D("a")}, {"digest": D("9")}]},
                            {"digest": D("a"), "images": [{"digest": D("a")}]},
                            {"digest": D("f"), "images": [{"digest": D("8")}]},
                            {"digest": D("c"), "images": [{"digest": D("a")}]}]}
        manifests = {D("e"): {"manifests": [{"digest": D("a")}]}, D("c"): {"manifests": [{"digest": D("7")}]}}
        def get(url, headers=None):
            if "/tags" in url:
                return json.dumps(tags).encode()
            if "auth.docker.io" in url:
                return b'{"token": "t"}'
            return json.dumps(manifests[url.rsplit("/", 1)[1]]).encode()
        with mock.patch.object(publish.Network, "_get", side_effect=get):
            self.assertEqual(net.containing_indexes("nearaidev/app", D("a")), [D("e")])  # c fails the registry check


class ProductionTagTest(unittest.TestCase):
    """An image entry a run adds needs a tag of its repository that marks a production or release build."""

    def net_with(self, rows, digest=None, **extra):
        """A network whose compose file prod/three.yaml names nearaidev/engine at a new digest."""
        net = FakeNetwork()
        digest = digest or D("e")
        net.files["prod/three.yaml"] = f"image: nearaidev/engine@{digest}\n".encode()
        net.attestations[("nearaidev/engine", digest)] = PUBLISH
        net.tag_rows["nearaidev/engine"] = rows
        return net

    def test_staging_tag_only_rejects_with_details(self):
        net = self.net_with([row("staging", D("e")), row("staging-20261118-77abaec", D("e")), row("prod", D("b"))])
        with self.assertRaises(publish.Rejected) as caught:
            make_document(net=net)
        message = str(caught.exception)
        for part in ("nearaidev/engine", D("e"), "staging, staging-20261118-77abaec", "prod/three.yaml"):
            self.assertIn(part, message)
        self.assertNotIn("prod,", message)

    def test_latest_only_and_untagged_reject(self):
        for rows, found in (([row("latest", D("e")), row("prod", D("b"))], "latest"), ([row("prod", D("b"))], "none")):
            with self.assertRaisesRegex(publish.Rejected, "tags found: " + found):
                make_document(net=self.net_with(rows))

    def test_production_and_version_tags_pass(self):
        for name in ("prod-20261211-278b6ba", "v0.34.0-dsv41-r14", "glm53-hicache-w4afp8-v12"):
            net = self.net_with([row("staging", D("e")), row(name, D("e")), row("prod", D("b"))])
            self.assertIn(D("e"), make_document(net=net)["images"]["nearaidev/engine"])

    def test_tag_on_index_counts_for_platform_image(self):
        net = self.net_with([row("v1.0.0", D("7"), [D("e"), D("8")]), row("prod", D("b"))])
        self.assertIn(D("e"), make_document(net=net)["images"]["nearaidev/engine"])

    def test_tag_on_provenance_subject_counts(self):
        net = self.net_with([row("v1.0.0", D("7"), [D("5")]), row("staging", D("e")), row("prod", D("b"))])
        net.attestations.pop(("nearaidev/engine", D("e")))
        net.attestations[("nearaidev/engine", D("7"))] = PUBLISH
        net.indexes[("nearaidev/engine", D("e"))] = [D("7")]
        inputs = make_inputs()
        inputs["compose_images"]["allowed"][0]["subject"] = True
        net.tag_rows["nearaidev/app"] = [row("prod", D("a"))]
        with self.assertRaises(publish.Rejected):  # the subject rule belongs to a tracked item
            make_document(net=net, inputs=inputs)
        inputs = make_inputs()
        inputs["images"][0]["provenance_subject"] = "containing_index"
        net = FakeNetwork()
        net.files["prod/three.yaml"] = f"image: nearaidev/app@{D('9')}\n".encode()
        net.tag_rows["nearaidev/app"] = [row("prod", D("a")), row("staging", D("9")), row("v2.0.0", D("e"), [D("1")])]
        net.indexes[("nearaidev/app", D("9"))] = [D("e")]
        net.attestations[("nearaidev/app", D("e"))] = BUILD
        entry = make_document(net=net, inputs=inputs)["images"]["nearaidev/app"][D("9")]
        self.assertEqual(entry["provenance_subject"], D("e"))
        net.tag_rows["nearaidev/app"][2] = row("staging-1", D("e"), [D("1")])
        with self.assertRaisesRegex(publish.Rejected, "staging, staging-1|staging-1, staging"):
            make_document(net=net, inputs=inputs)

    def test_tracked_tag_must_qualify(self):
        net = FakeNetwork()
        inputs = make_inputs()
        inputs["images"][0]["tag"] = "staging"
        net.tags["nearaidev/app"] = D("a")
        net.tag_rows["nearaidev/app"] = [row("staging", D("a"))]
        with self.assertRaisesRegex(publish.Rejected, "tracked tag staging"):
            make_document(net=net, inputs=inputs)

    def test_previous_entries_are_not_checked(self):
        first = make_document(T0)
        net = FakeNetwork()
        net.tag_rows = {}  # every digest is untagged now
        document = make_document(T1, net, first)
        self.assertEqual(document["images"], first["images"])
        self.assertEqual(net.tag_listings, [])

    def test_upstream_images_are_not_checked(self):
        net = FakeNetwork()
        net.tag_rows = {k: v for k, v in net.tag_rows.items() if k != "nearaidev/other"}
        net.files["prod/two.yaml"] = b"image: nginx@" + D("c").encode()
        inputs = make_inputs()
        inputs["upstream"] = [{"name": "alpine", "digest": D("6")}]
        make_document(net=net, inputs=inputs)
        self.assertNotIn("alpine", net.tag_listings)
        self.assertNotIn("nginx", net.tag_listings)

    def test_tags_listed_once_per_repository(self):
        net = FakeNetwork()
        net.files["prod/three.yaml"] = f"image: nearaidev/engine@{D('e')}\nimage: nearaidev/engine@{D('f')}\n".encode()
        net.attestations[("nearaidev/engine", D("e"))] = PUBLISH
        net.attestations[("nearaidev/engine", D("f"))] = PUBLISH
        net.tag_rows["nearaidev/engine"] += [row("v1", D("e")), row("v2", D("f"))]
        make_document(net=net)
        self.assertEqual(sorted(net.tag_listings), ["nearaidev/app", "nearaidev/engine", "nearaidev/other"])

    def test_missing_image_tags_key_rejects(self):
        for change in (lambda i: i.pop("image_tags"), lambda i: i["image_tags"].pop("not_production"),
                       lambda i: i["image_tags"].update(not_production="staging")):
            inputs = make_inputs()
            change(inputs)
            with self.assertRaisesRegex(publish.Rejected, "image_tags.not_production"):
                make_document(inputs=inputs)

    def test_registry_failure_is_unavailable(self):
        net = FakeNetwork()
        net.registry_down = True
        with self.assertRaises(publish.Unavailable):
            make_document(net=net)

    def test_pattern_matches_whole_tag(self):
        self.assertEqual(publish.production_tags(
            ["staging", "staging-1", "latest", "prod", "prod-1", "v1", "mystaging", "latest2"],
            ["staging", "staging-*", "latest"]), ["prod", "prod-1", "v1", "mystaging", "latest2"])

    def test_shipped_inputs_hold_the_patterns(self):
        inputs = json.loads((Path(__file__).resolve().parents[1] / "inputs/prod.json").read_text())
        self.assertEqual(inputs["image_tags"]["not_production"],
                         ["staging", "staging-*", "latest", "dev", "dev-*", "temp-*", "feat-*", "test-*", "*-test-*"])
        self.assertEqual(publish.not_production_patterns(inputs), inputs["image_tags"]["not_production"])
        for tag in ("dev", "dev-1", "temp-x", "feat-x", "test-1", "a-test-1", "latest"):
            self.assertEqual(publish.production_tags([tag], inputs["image_tags"]["not_production"]), [])
        for tag in ("prod", "prod-20261211-278b6ba", "v0.34.0", "testing", "attest", "devel"):
            self.assertEqual(publish.production_tags([tag], inputs["image_tags"]["not_production"]), [tag])


class ListTagsTest(unittest.TestCase):
    def test_every_page_is_read_once(self):
        from unittest import mock
        pages = {"https://hub.docker.com/v2/repositories/nearaidev/app/tags?page_size=100":
                     {"results": [{"name": "a", "digest": D("1"), "images": [{"digest": D("2")}]}], "next": "https://x/2"},
                 "https://x/2": {"results": [{"name": "b", "digest": D("3"), "images": None}], "next": "https://x/3"},
                 "https://x/3": {"results": [{"name": "c", "digest": D("4")}], "next": None}}
        get = mock.Mock(side_effect=lambda url, headers=None: json.dumps(pages[url]).encode())
        net = publish.Network()
        with mock.patch.object(publish.Network, "_get", get):
            rows = net.list_tags("nearaidev/app")
            self.assertEqual([r["name"] for r in rows], ["a", "b", "c"])
            self.assertEqual(rows[0]["images"], [D("2")])
            net.list_tags("nearaidev/app")
        self.assertEqual(get.call_count, 3)

    def test_failures_are_unavailable(self):
        from unittest import mock
        for error in (publish.NotFound("HTTP 404"), publish.Rejected("HTTP 500")):
            with mock.patch.object(publish.Network, "_get", side_effect=error):
                with self.assertRaises(publish.Unavailable):
                    publish.Network().list_tags("nearaidev/app")
        with mock.patch.object(publish.Network, "_get", return_value=b"{}"):
            with self.assertRaises(publish.Unavailable):
                publish.Network().list_tags("nearaidev/app")


class SourceTest(unittest.TestCase):
    def test_source_must_equal_attested_repo(self):
        inputs = make_inputs()
        inputs["images"][0]["source"] = "https://github.com/nearai/elsewhere"
        with self.assertRaises(publish.Rejected):
            make_document(inputs=inputs)

    def test_missing_tag(self):
        net = FakeNetwork()
        net.missing_tags.add("nearaidev/app")
        with self.assertRaisesRegex(publish.Rejected, "nearaidev/app"):
            make_document(net=net)
        inputs = make_inputs()
        inputs["images"][0]["optional"] = True
        document = make_document(net=net, inputs=inputs)
        self.assertNotIn("nearaidev/app", document["images"])

    def test_http_error_is_a_clear_message(self):
        import io
        import urllib.error
        from unittest import mock
        error = urllib.error.HTTPError("https://example.org/a/b?x=1", 500, "boom", {}, io.BytesIO())
        with mock.patch("urllib.request.urlopen", side_effect=error):
            with self.assertRaisesRegex(publish.Rejected, "HTTP 500 for example.org/a/b"):
                publish.Network()._get("https://example.org/a/b?x=1")


class MergeTest(unittest.TestCase):
    def test_old_entries_kept_new_added(self):
        first = make_document(T0)
        net = FakeNetwork()
        net.tags["nearaidev/app"] = D("f")
        net.tag_rows["nearaidev/app"] = [row("prod", D("f"))]
        net.attestations[("nearaidev/app", D("f"))] = BUILD
        net.calls.clear()
        second = make_document(T1, net, first)
        self.assertEqual(second["images"]["nearaidev/app"][D("a")], first["images"]["nearaidev/app"][D("a")])
        self.assertEqual(second["images"]["nearaidev/app"][D("f")]["valid_from"], "2026-01-04T02:00:00Z")
        self.assertEqual(net.calls, [("nearaidev/app", D("f"))])  # known digests are not verified again
        self.assertEqual(second["os_images"], first["os_images"])

    def test_revoked_at_preserved_and_nothing_removed(self):
        first = make_document(T0)
        first["images"]["nearaidev/app"][D("a")]["revoked_at"] = "2026-01-03T00:00:00Z"
        net = FakeNetwork()
        net.tags["nearaidev/app"] = D("f")
        net.tag_rows["nearaidev/app"] = [row("prod", D("f"))]
        net.attestations[("nearaidev/app", D("f"))] = BUILD
        del net.files["prod/two.yaml"]
        second = make_document(T1, net, first)
        self.assertEqual(second["images"]["nearaidev/app"][D("a")]["revoked_at"], "2026-01-03T00:00:00Z")
        self.assertEqual(len(second["compose_files"]), len(first["compose_files"]))

    def test_no_change_detected(self):
        first = make_document(T0)
        document, changed = publish.build(make_inputs(), FakeNetwork(), first, T1)
        self.assertFalse(changed)
        self.assertEqual(document, first)  # published_at of the previous file is kept

    def test_first_release_is_changed_with_new_published_at(self):
        first = make_document(T0)
        document, changed = publish.build(make_inputs(), FakeNetwork(), first, T1, first_release=True)
        self.assertTrue(changed)
        self.assertEqual(document["published_at"], "2026-01-03T22:00:00Z")
        self.assertEqual({k: v for k, v in document.items() if k != "published_at"},
                         {k: v for k, v in first.items() if k != "published_at"})
        self.assertEqual(validate.check(text_of(document), first, inputs=make_inputs()), [])

    def test_change_detected(self):
        first = make_document(T0)
        net = FakeNetwork()
        net.files["prod/three.yaml"] = b"x: 1\n"
        _, changed = publish.build(make_inputs(), net, first, T1)
        self.assertTrue(changed)

    def test_keys_change_refused(self):
        first = make_document(T0)
        inputs = make_inputs()
        inputs["keys"]["kms_root_k256"] = "03" + "a" * 64
        with self.assertRaises(publish.Rejected):
            publish.build(inputs, FakeNetwork(), first, T1)

    def test_mr_kms_appended(self):
        first = make_document(T0)
        inputs = make_inputs()
        inputs["keys"]["accepted_mr_kms"].append("cd" * 32)
        document, _ = publish.build(inputs, FakeNetwork(), first, T1)
        self.assertEqual(document["keys"]["accepted_mr_kms"], ["ab" * 32, "cd" * 32])

    def test_allowed_keys_change_uses_inputs_as_given(self):
        first = make_document(T0)
        inputs = make_inputs()
        inputs["keys"]["kms_root_k256"] = "03" + "a" * 64
        inputs["keys"]["accepted_mr_kms"] = ["cd" * 32]  # the old value is dropped on purpose
        document, _ = publish.build(inputs, FakeNetwork(), first, T1, allow_keys_change=True)
        self.assertEqual(document["keys"], inputs["keys"])

    def test_deterministic(self):
        self.assertEqual(text_of(make_document()), text_of(make_document()))
        self.assertTrue(text_of(make_document()).endswith("}\n"))


class ImageFieldsTest(unittest.TestCase):
    """build_env and reproducible belong to the image name, whichever route found the digest."""

    def with_compose_digest(self, **item_fields):
        inputs = make_inputs()
        inputs["images"][0].update(item_fields)
        net = FakeNetwork()
        net.files["prod/three.yaml"] = f"image: nearaidev/app@{D('9')}\n".encode()
        net.tag_rows["nearaidev/app"].append(row("v1.0.0", D("9")))
        net.attestations[("nearaidev/app", D("9"))] = BUILD
        return inputs, net

    def test_compose_found_entry_carries_fields(self):
        inputs, net = self.with_compose_digest(reproducible=False)
        images = make_document(net=net, inputs=inputs)["images"]["nearaidev/app"]
        for digest in (D("a"), D("9")):
            self.assertEqual((images[digest]["build_env"], images[digest]["reproducible"]), ({"FLAG": "1"}, False))

    def test_untracked_image_unchanged(self):
        images = make_document()["images"]
        self.assertNotIn("build_env", images["nearaidev/engine"][D("b")])
        self.assertNotIn("reproducible", images["nearaidev/other"][D("d")])
        self.assertEqual(images["nginx"][D("c")], {"upstream": True, "valid_from": "2026-01-03T02:00:00Z"})

    def test_digest_found_by_both_routes(self):
        inputs = make_inputs()
        net = FakeNetwork()
        net.files["prod/three.yaml"] = f"image: nearaidev/app@{D('a')}\n".encode()
        entry = make_document(net=net, inputs=inputs)["images"]["nearaidev/app"][D("a")]
        self.assertEqual(entry["build_env"], {"FLAG": "1"})
        self.assertEqual(list(entry).count("build_env"), 1)

    def test_provenance_subject_entry_keeps_fields(self):
        inputs, net = self.with_compose_digest(reproducible=False)
        inputs["images"][0]["provenance_subject"] = "containing_index"
        del net.attestations[("nearaidev/app", D("a"))]
        net.indexes[("nearaidev/app", D("a"))] = [D("e")]
        net.attestations[("nearaidev/app", D("e"))] = BUILD
        entry = make_document(net=net, inputs=inputs)["images"]["nearaidev/app"][D("a")]
        self.assertEqual((entry["provenance_subject"], entry["build_env"], entry["reproducible"]),
                         (D("e"), {"FLAG": "1"}, False))

    def test_previous_entry_without_fields_is_not_rewritten(self):
        first_inputs, first_net = self.with_compose_digest()
        first = make_document(net=first_net, inputs=first_inputs)
        del first["images"]["nearaidev/app"][D("9")]["build_env"]  # an older file, written before the fix
        text = text_of(first)
        inputs, net = self.with_compose_digest(reproducible=False)
        net.calls.clear()
        net.files["prod/four.yaml"] = f"image: nearaidev/app@{D('8')}\n".encode()
        net.attestations[("nearaidev/app", D("8"))] = BUILD
        net.tag_rows["nearaidev/app"].append(row("v1.0.0", D("8")))
        second = make_document(T1, net, first, inputs)
        images = second["images"]["nearaidev/app"]
        self.assertEqual(images[D("9")], first["images"]["nearaidev/app"][D("9")])
        self.assertNotIn("build_env", images[D("9")])
        self.assertEqual((images[D("8")]["build_env"], images[D("8")]["reproducible"]), ({"FLAG": "1"}, False))
        self.assertNotIn(("nearaidev/app", D("9")), net.calls)
        self.assertEqual(validate.check(text_of(second), json.loads(text), inputs=inputs), [])


class PinRejectionTest(unittest.TestCase):
    """The inputs hold no pinned image digests and no pinned compose file versions."""

    def test_digests_list_on_an_image_rejects(self):
        inputs = make_inputs()
        inputs["images"][0]["digests"] = [D("7")]
        with self.assertRaisesRegex(publish.Rejected, "images\\[nearaidev/app\\] has a 'digests' list"):
            make_document(inputs=inputs)

    def test_pinned_list_in_compose_files_rejects(self):
        inputs = make_inputs()
        inputs["compose_files"]["pinned"] = [{"commit": "5" * 40, "path": "prod/one.yaml"}]
        with self.assertRaisesRegex(publish.Rejected, "compose_files has a 'pinned' list"):
            make_document(inputs=inputs)

    def test_exit_code_is_an_error(self):
        directory = Path(os.environ.get("TMPDIR", "."))
        inputs = make_inputs()
        inputs["compose_files"]["pinned"] = []
        path, out = directory / "pin-inputs.json", directory / "pin-out.json"
        path.write_text(json.dumps(inputs))
        try:
            self.assertEqual(publish.main(["--inputs", str(path), "--output", str(out)], FakeNetwork()), 1)
            self.assertFalse(out.exists())
        finally:
            path.unlink()


class ComposeRuleTest(unittest.TestCase):
    def test_nested_path_is_not_hashed(self):
        net = FakeNetwork()
        net.files["prod/sub/x.yaml"] = f"image: nearaidev/nested@{D('5')}\n".encode()
        document = make_document(net=net)
        self.assertEqual({e["path"] for e in document["compose_files"].values()}, {"prod/one.yaml", "prod/two.yaml"})
        self.assertNotIn("nearaidev/nested", document["images"])
        self.assertTrue(publish.glob_match("prod/a.yaml", "prod/*.yaml"))
        self.assertFalse(publish.glob_match("prod/sub/a.yaml", "prod/*.yaml"))
        self.assertFalse(publish.glob_match("a.yaml", "prod/*.yaml"))

    def with_tracked_digest_in_compose(self):
        net = FakeNetwork()
        net.files["prod/three.yaml"] = f"image: nearaidev/app@{D('9')}\n".encode()
        net.tag_rows["nearaidev/app"].append(row("v1.0.0", D("9")))
        return net

    def test_tracked_image_in_compose_file_uses_only_its_own_rule(self):
        net = self.with_tracked_digest_in_compose()
        net.attestations[("nearaidev/app", D("9"))] = PUBLISH  # allowed by compose_images only
        with self.assertRaises(publish.Rejected):
            make_document(net=net)

    def test_tracked_image_in_compose_file_must_match_source(self):
        net = self.with_tracked_digest_in_compose()
        net.attestations[("nearaidev/app", D("9"))] = BUILD
        inputs = make_inputs()
        inputs["images"][0]["source"] = "https://github.com/nearai/elsewhere"
        with self.assertRaises(publish.Rejected):
            make_document(net=net, inputs=inputs)

    def test_tracked_image_in_compose_file_uses_subject_rule(self):
        net = self.with_tracked_digest_in_compose()
        inputs = make_inputs()
        inputs["images"][0]["provenance_subject"] = "containing_index"
        net.indexes[("nearaidev/app", D("9"))] = [D("e")]
        net.tag_rows["nearaidev/app"].append(row("v1.0.1", D("e"), [D("9")]))
        net.attestations[("nearaidev/app", D("e"))] = BUILD
        entry = make_document(net=net, inputs=inputs)["images"]["nearaidev/app"][D("9")]
        self.assertEqual(entry["provenance_subject"], D("e"))

    def test_untracked_nearaidev_image_in_compose_file_uses_compose_rule(self):
        images = make_document()["images"]
        self.assertEqual(images["nearaidev/engine"][D("b")]["workflow"], ".github/workflows/publish-engine.yaml@refs/heads/main")
        net = FakeNetwork()
        net.attestations[("nearaidev/engine", D("b"))] = BUILD  # not allowed for compose_images
        with self.assertRaises(publish.Rejected):
            make_document(net=net)


class CommandLineTest(unittest.TestCase):
    def test_exit_codes(self):
        directory = Path(os.environ.get("TMPDIR", "."))
        inputs, out1, out2 = directory / "inputs.json", directory / "out1.json", directory / "out2.json"
        inputs.write_text(json.dumps(make_inputs()))
        args = ["--inputs", str(inputs), "--published-at"]
        self.assertEqual(publish.main([*args, "2026-01-02T22:00:00Z", "--output", str(out1)], FakeNetwork()), 0)
        self.assertEqual(publish.main([*args, "2026-01-03T22:00:00Z", "--previous", str(out1), "--output", str(out2)],
                                         FakeNetwork()), publish.EXIT_UNCHANGED)
        self.assertEqual(out1.read_bytes(), out2.read_bytes())
        out3 = directory / "out3.json"
        self.assertEqual(publish.main([*args, "2026-01-03T22:00:00Z", "--previous", str(out1), "--first-release",
                                         "--output", str(out3)], FakeNetwork()), 0)
        self.assertEqual(json.loads(out3.read_text())["published_at"], "2026-01-03T22:00:00Z")
        nested = directory / "new-dir" / "deeper" / "out.json"
        self.assertEqual(publish.main([*args, "2026-01-02T22:00:00Z", "--output", str(nested)], FakeNetwork()), 0)
        self.assertTrue(nested.exists())
        for path in (inputs, out1, out2, out3, nested):
            path.unlink()
        nested.parent.rmdir()
        nested.parent.parent.rmdir()


if __name__ == "__main__":
    unittest.main()
