"""Checks for scripts/publish.py."""
import contextlib
import hashlib
import io
import json
import os
import sys
import unittest
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from fakes import (BUILD, clone, COMPOSE_CRLF, COMPOSE_NO_NEWLINE, D, PUBLISH, T0, T1, FakeNetwork,  # noqa: E402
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

    def test_comments_are_ignored(self):
        a, b, c, d = D("a"), D("b"), D("c"), D("d")
        text = "\n".join([
            f"# image: nearaidev/commented@{a}",
            f"    # image: nearaidev/indented@{b}",
            f"\t# image: nearaidev/tabbed@{b}",
            f"image: nearaidev/real@{c} # was nearaidev/old@{d}",
            f"image: nearaidev/other@{d}\t# trailing",
        ])
        self.assertEqual(publish.extract_images(text), {("nearaidev/real", c), ("nearaidev/other", d)})

    def test_a_hash_after_a_letter_is_not_a_comment_so_the_text_after_it_is_read(self):
        a, b = D("a"), D("b")
        text = f"image: nearaidev/name#frag@{a}\nurl: https://example.org/page#top nearaidev/x@{b}\n"
        # The # does not hide what follows it: the references on both lines are still read.
        self.assertEqual(publish.extract_images(text), {("frag", a), ("nearaidev/x", b)})

    def test_references_outside_image_keys_are_still_found(self):
        a, b = D("a"), D("b")
        text = f"environment:\n  - ENGINE=nearaidev/engine@{a}\n  - OTHER=nearaidev/o@{b} # note\n"
        self.assertEqual(publish.extract_images(text), {("nearaidev/engine", a), ("nearaidev/o", b)})

    def test_comment_lines_with_crlf(self):
        a, b = D("a"), D("b")
        text = f"# image: nearaidev/x@{a}\r\nimage: nearaidev/y@{b} # c\r\n"
        self.assertEqual(publish.extract_images(text), {("nearaidev/y", b)})

    def test_hash_after_whitespace_in_a_quoted_string_ends_the_line(self):
        a = D("a")
        self.assertEqual(publish.extract_images(f'command: "echo # nearaidev/x@{a}"\n'), set())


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

    def test_commented_out_image_with_only_a_staging_tag_is_not_listed(self):
        net = self.net_with([row("prod-1", D("b")), row("staging", D("e"))])
        net.files["prod/three.yaml"] = f"services:\n  a:\n    # image: nearaidev/engine@{D('e')}\n".encode()
        document = make_document(net=net)
        self.assertNotIn(D("e"), document["images"]["nearaidev/engine"])
        self.assertIn(hashlib.sha256(net.files["prod/three.yaml"]).hexdigest(), document["compose_files"])

    def test_the_same_reference_uncommented_still_fails(self):
        net = self.net_with([row("prod-1", D("b")), row("staging", D("e"))])
        net.files["prod/three.yaml"] = f"services:\n  a:\n    image: nearaidev/engine@{D('e')}\n".encode()
        with self.assertRaises(publish.Rejected):
            make_document(net=net)

    def test_comments_do_not_change_the_hashed_bytes(self):
        raw = f"# image: nearaidev/engine@{D('e')}\nimage: nearaidev/engine@{D('b')} # c\n".encode()
        net = FakeNetwork()
        net.files["prod/three.yaml"] = raw
        self.assertIn(hashlib.sha256(raw).hexdigest(), make_document(net=net)["compose_files"])

    def test_digest_named_by_several_compose_files_is_verified_once(self):
        net = FakeNetwork()
        for name in ("three", "four"):
            net.files[f"prod/{name}.yaml"] = f"image: nearaidev/engine@{D('e')}\n".encode()
        net.attestations[("nearaidev/engine", D("e"))] = PUBLISH
        net.tag_rows["nearaidev/engine"] += [row("v1", D("e"))]
        document = make_document(net=net)
        self.assertIn(D("e"), document["images"]["nearaidev/engine"])
        self.assertEqual(net.calls.count(("nearaidev/engine", D("e"))), 1)
        self.assertEqual(net.tag_listings.count("nearaidev/engine"), 1)

    def test_missing_or_invalid_tag_rules_reject(self):
        inputs = make_inputs()
        del inputs["image_tags"]
        with self.assertRaisesRegex(publish.Rejected, "image_tags.production"):
            make_document(inputs=inputs)
        for policy in (None, [], {}, {"not_production": ["test"]}, {"production": {}}, {"production": "prod"}):
            inputs = make_inputs()
            inputs["image_tags"] = policy
            with self.subTest(policy=policy), self.assertRaisesRegex(publish.Rejected, "image_tags.production"):
                make_document(inputs=inputs)
        for rules in ([], "prod", [None], [""], [" "], ["("]):
            inputs = make_inputs()
            inputs["image_tags"]["production"]["nearaidev/app"] = rules
            with self.subTest(rules=rules), self.assertRaisesRegex(publish.Rejected, "image_tags.production"):
                make_document(inputs=inputs)

    def test_compose_image_needs_its_own_rule(self):
        inputs = make_inputs()
        del inputs["image_tags"]["production"]["nearaidev/engine"]
        with self.assertRaisesRegex(publish.Rejected, "no image_tags.production rule for nearaidev/engine"):
            make_document(inputs=inputs)

    def test_registry_failure_is_unavailable(self):
        net = FakeNetwork()
        net.registry_down = True
        with self.assertRaises(publish.Unavailable):
            make_document(net=net)

    def test_shipped_rules_match_whole_tags_for_each_image(self):
        inputs = json.loads((Path(__file__).resolve().parents[1] / "inputs/prod.json").read_text())
        rules = publish.production_patterns(inputs)
        examples = {item["name"]: ["prod", "prod-20261211-278b6ba"] for item in inputs["images"]}
        examples["nearaidev/vllm"] = ["v0.34.0-dsv41-r14", "v0.34.0-pd-router-r2"]
        examples["nearaidev/sglang"] = ["glm53-hicache-w4afp8-v12", "v0.5.23-secure-r2"]
        for image, accepted in examples.items():
            for tag in accepted:
                publish.require_production_tag([row(tag, D("a"))], image, D("a"), {}, rules[image], "test")
            for tag in ("testing", "devel", "attest", "latest", "staging", "prod-test", "preprod", "PROD",
                        "dev", "dev-1", "temp-x", "feat-x", "test-1", "a-test-1", "staging-1",
                        "prod-20261211-278b6ba-test", "v0.34.0-test-r14", "v0.34.0-dsv41-r14-dev"):
                with self.subTest(image=image, tag=tag), self.assertRaises(publish.Rejected):
                    publish.require_production_tag([row(tag, D("a"))], image, D("a"), {}, rules[image], "test")

    def test_release_tag_for_another_image_rejects(self):
        net = FakeNetwork()
        net.tag_rows["nearaidev/other"] = [row("prod", D("d"))]
        with self.assertRaisesRegex(publish.Rejected, "no production or release tag"):
            make_document(net=net)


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


class RevokedTest(unittest.TestCase):
    """The optional `revoked` list of the inputs sets revoked_at on existing entries."""

    WHEN = "2026-01-03T00:00:00Z"
    FILE = hashlib.sha256(COMPOSE_NO_NEWLINE).hexdigest()
    OS = "4" * 64

    def inputs_with(self, *items):
        inputs = make_inputs()
        inputs["revoked"] = list(items)
        return inputs

    def image_item(self, when=None, name="nearaidev/app", digest=None):
        return {"image": name, "digest": digest or D("a"), "revoked_at": when or self.WHEN}

    def all_items(self, when=None):
        return [self.image_item(when), {"compose_file": self.FILE, "revoked_at": when or self.WHEN},
                {"os_image": self.OS, "revoked_at": when or self.WHEN}]

    def build(self, previous, *items, net=None, published_at=T1):
        return publish.build(self.inputs_with(*items), net or FakeNetwork(), previous, published_at)

    def test_sets_revoked_at_and_nothing_else(self):
        first = make_document(T0)
        document, changed = self.build(first, *self.all_items())
        self.assertTrue(changed)  # a new revoked_at alone cuts a release
        without = lambda entry: {k: v for k, v in entry.items() if k != "revoked_at"}
        for entry, old in ((document["images"]["nearaidev/app"][D("a")], first["images"]["nearaidev/app"][D("a")]),
                           (document["compose_files"][self.FILE], first["compose_files"][self.FILE]),
                           (document["os_images"][self.OS], first["os_images"][self.OS])):
            self.assertEqual(entry["revoked_at"], self.WHEN)
            self.assertEqual(without(entry), old)
        self.assertEqual(document["images"]["nearaidev/other"], first["images"]["nearaidev/other"])
        self.assertEqual(len(document["compose_files"]), len(first["compose_files"]))
        self.assertEqual(document["published_at"], "2026-01-03T22:00:00Z")

    def test_validator_accepts_the_result(self):
        first = make_document(T0)
        document, _ = self.build(first, *self.all_items())
        self.assertEqual(validate.check(text_of(document), first, inputs=make_inputs()), [])

    def test_revoked_in_the_run_that_adds_the_entry(self):
        net = FakeNetwork()
        net.tags["nearaidev/app"] = D("f")
        net.tag_rows["nearaidev/app"] = [row("prod", D("f"))]
        net.attestations[("nearaidev/app", D("f"))] = BUILD
        first = make_document(T0)
        document, changed = self.build(first, self.image_item(digest=D("f")), net=net)
        self.assertTrue(changed)
        entry = document["images"]["nearaidev/app"][D("f")]
        self.assertEqual((entry["revoked_at"], entry["valid_from"]), (self.WHEN, "2026-01-04T02:00:00Z"))
        self.assertEqual(validate.check(text_of(document), first, inputs=make_inputs()), [])

    def test_item_for_an_entry_that_is_not_in_the_file_fails(self):
        first = make_document(T0)
        for item in ({"image": "nearaidev/app", "digest": D("9"), "revoked_at": self.WHEN},
                     {"image": "nearaidev/nothing", "digest": D("a"), "revoked_at": self.WHEN},
                     {"compose_file": "9" * 64, "revoked_at": self.WHEN},
                     {"os_image": "9" * 64, "revoked_at": self.WHEN}):
            with self.assertRaises(publish.Rejected) as caught:
                self.build(first, item)
            self.assertIn("revoked[0]", str(caught.exception))
            self.assertIn(next(v for k, v in item.items() if k != "revoked_at"), str(caught.exception))
            self.assertIn("no such entry", str(caught.exception))

    def test_badly_shaped_items_fail_before_any_network_access(self):
        when = {"revoked_at": self.WHEN}
        bad = [{}, dict(when), {"image": "nearaidev/app", **when},
               {"image": "nearaidev/app", "digest": "sha256:abc", **when},
               {"image": "nearaidev/app", "digest": D("A"), **when},
               {"image": "nearaidev/app", "compose_file": self.FILE, "digest": D("a"), **when},
               {"compose_file": self.FILE, "os_image": self.OS, **when},
               {"compose_file": self.FILE}, {"compose_file": self.FILE, "revoked_at": "2026-01-03"},
               {"compose_file": self.FILE, "revoked_at": "2026-01-03T00:00:00+00:00"},
               {"compose_file": self.FILE, "revoked_at": "2026-13-03T00:00:00Z"},
               {"compose_file": self.FILE, "revoked_at": 5}, {"compose_file": "XYZ", **when},
               {"compose_file": self.FILE, "digest": D("a"), **when},
               {"compose_file": self.FILE, "extra": 1, **when}, {"os_image": "", **when}, {"image": 1, "digest": D("a"), **when},
               "text"]
        for item in bad:
            net = FakeNetwork()
            with self.assertRaises(publish.Rejected, msg=repr(item)):
                self.build(None, item, net=net)
            self.assertEqual((net.calls, net.tag_listings), ([], []))
        with self.assertRaises(publish.Rejected):
            publish.build({**make_inputs(), "revoked": {"image": "x"}}, FakeNetwork(), None, T0)

    def test_two_items_for_one_entry(self):
        first = make_document(T0)
        with self.assertRaises(publish.Rejected) as caught:
            self.build(first, self.image_item(), self.image_item("2026-01-04T00:00:00Z"))
        self.assertIn("revoked[1]", str(caught.exception))
        document, _ = self.build(first, self.image_item(), self.image_item(name="docker.io/NearAIDev/App"))
        self.assertEqual(document["images"]["nearaidev/app"][D("a")]["revoked_at"], self.WHEN)

    def test_image_names_are_canonical(self):
        first = make_document(T0)
        document, _ = self.build(first, self.image_item(name="docker.io/NearAIDev/App:prod"))
        self.assertEqual(document["images"]["nearaidev/app"][D("a")]["revoked_at"], self.WHEN)

    def test_already_revoked_with_the_same_time_is_a_no_op(self):
        first = make_document(T0)
        second, _ = self.build(first, *self.all_items())
        third, changed = self.build(second, *self.all_items(), published_at=T1 + (T1 - T0))
        self.assertFalse(changed)
        self.assertEqual(third, second)

    def test_already_revoked_with_another_time_fails(self):
        first = make_document(T0)
        second, _ = self.build(first, self.image_item())
        with self.assertRaises(publish.Rejected) as caught:
            self.build(second, self.image_item("2026-01-05T00:00:00Z"))
        self.assertIn(self.WHEN, str(caught.exception))
        self.assertIn("cannot be changed", str(caught.exception))

    def test_removing_the_item_keeps_the_published_revoked_at(self):
        first = make_document(T0)
        second, _ = self.build(first, *self.all_items())
        third, changed = self.build(second)
        self.assertFalse(changed)
        self.assertEqual(third["images"]["nearaidev/app"][D("a")]["revoked_at"], self.WHEN)
        self.assertEqual(third["compose_files"][self.FILE]["revoked_at"], self.WHEN)
        self.assertEqual(third["os_images"][self.OS]["revoked_at"], self.WHEN)

    def test_revoked_entry_is_not_derived_or_checked_again(self):
        first = make_document(T0)
        second, _ = self.build(first, self.image_item())
        net = FakeNetwork()
        net.attestations = {}
        net.tag_rows = {}
        net.calls.clear()
        third, _ = self.build(second, self.image_item(), net=net)
        self.assertEqual(third["images"], second["images"])
        self.assertEqual((net.calls, net.tag_listings), ([], []))

    def test_revoked_os_image_gains_no_shape_in_the_same_run(self):
        first = make_document(T0)
        inputs = self.inputs_with({"os_image": self.OS, "revoked_at": self.WHEN})
        shape = json.loads(json.dumps(inputs["os_images"][0]["shapes"][0]))
        shape["vm_config"]["vcpus"] = 9
        inputs["os_images"][0]["shapes"].append(shape)
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            document, _ = publish.build(inputs, FakeNetwork(), first, T1)
        self.assertEqual(len(document["os_images"][self.OS]["shapes"]), 1)
        self.assertEqual(document["os_images"][self.OS]["revoked_at"], self.WHEN)
        self.assertEqual(validate.check(text_of(document), first, inputs=make_inputs()), [])

    def warnings_of(self, previous, *items, net=None):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            self.build(previous, *items, net=net)
        return [line for line in stderr.getvalue().splitlines() if line.startswith("warning:")]

    def test_warning_when_a_compose_file_names_a_revoked_image(self):
        first = make_document(T0)
        net = FakeNetwork()
        net.files["prod/three.yaml"] = f"image: nearaidev/app@{D('a')}\n".encode()
        warnings = self.warnings_of(first, self.image_item(), net=net)
        self.assertEqual(warnings, [f"warning: compose file prod/three.yaml still names "
                                    f"nearaidev/app@{D('a')}, which has revoked_at {self.WHEN}"])
        self.assertEqual(self.warnings_of(first, self.image_item()), [])  # no compose file names it

    def test_warning_when_a_revoked_compose_file_is_still_present(self):
        first = make_document(T0)
        warnings = self.warnings_of(first, {"compose_file": self.FILE, "revoked_at": self.WHEN})
        self.assertEqual(len(warnings), 1)
        self.assertEqual(warnings[0], f"warning: compose file sha256:{self.FILE} has revoked_at {self.WHEN} and is "
                                      "still present as prod/two.yaml")
        net = FakeNetwork()
        del net.files["prod/two.yaml"]
        self.assertEqual(self.warnings_of(first, {"compose_file": self.FILE, "revoked_at": self.WHEN}, net=net), [])

    def test_warning_does_not_fail_the_run(self):
        directory = Path(os.environ.get("TMPDIR", "."))
        inputs, out1, out2 = directory / "rinputs.json", directory / "rout1.json", directory / "rout2.json"
        inputs.write_text(json.dumps(make_inputs()))
        self.assertEqual(publish.main(["--inputs", str(inputs), "--published-at", "2026-01-02T22:00:00Z",
                                       "--output", str(out1)], FakeNetwork()), 0)
        inputs.write_text(json.dumps(self.inputs_with({"compose_file": self.FILE, "revoked_at": self.WHEN})))
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(publish.main(["--inputs", str(inputs), "--previous", str(out1), "--published-at",
                                           "2026-01-03T22:00:00Z", "--output", str(out2)], FakeNetwork()), 0)
            inputs.write_text(json.dumps(self.inputs_with({"compose_file": "9" * 64, "revoked_at": self.WHEN})))
            self.assertEqual(publish.main(["--inputs", str(inputs), "--previous", str(out1), "--published-at",
                                           "2026-01-03T22:00:00Z", "--output", str(out2)], FakeNetwork()), 1)
        for path in (inputs, out1, out2):
            path.unlink()

    def test_shipped_inputs_have_an_empty_list(self):
        inputs = json.loads((Path(__file__).resolve().parents[1] / "inputs/prod.json").read_text())
        self.assertEqual(inputs["revoked"], [])


class UpstreamListTest(unittest.TestCase):
    """The hand-written upstream list holds third-party images only."""

    def reject(self, *items, expect="inputs: upstream\\[0\\]"):
        inputs = make_inputs()
        inputs["upstream"] = list(items)
        with self.assertRaisesRegex(publish.Rejected, expect):
            make_document(inputs=inputs)
        net = FakeNetwork()
        with self.assertRaisesRegex(publish.Rejected, expect):
            publish.build(inputs, net, None, T0)
        self.assertEqual((net.calls, net.tag_listings), ([], []))  # refused before any network access

    def test_our_images_are_refused_in_every_spelling(self):
        for name in ("nearaidev/x", "docker.io/nearaidev/x", "ghcr.io/nearaidev/x", "GHCR.io/NearAIDev/X:v1",
                     "index.docker.io/NEARAIDEV/x", "example.org/nearaidev/sub/x"):
            with self.subTest(name=name):
                self.reject({"name": name, "digest": D("7")}, expect="our images or a tracked image")

    def test_a_tracked_image_is_refused(self):
        for name in ("nearaidev/app", "docker.io/Nearaidev/App:prod"):
            with self.subTest(name=name):
                self.reject({"name": name, "digest": D("7")}, expect="through a tracked item or a compose file")
        inputs = make_inputs()
        inputs["images"].append({**inputs["images"][0], "name": "docker.io/library/tracked"})
        inputs["upstream"] = [{"name": "tracked", "digest": D("7")}]
        with self.assertRaisesRegex(publish.Rejected, "tracked image"):
            publish.reject_upstream(inputs)

    def test_a_malformed_item_is_refused(self):
        for item in ("alpine", None, ["alpine", D("7")], {"name": "alpine"}, {"digest": D("7")},
                     {"name": "alpine", "digest": D("7"), "upstream": True}, {"name": 5, "digest": D("7")},
                     {"name": "", "digest": D("7")}, {"name": "alpine", "digest": 7},
                     {"name": "alpine", "digest": "sha256:" + "7" * 63},
                     {"name": "alpine", "digest": "sha256:" + "7" * 64 + "\n"},
                     {"name": "alpine", "digest": "sha256:" + "A" * 64}, {"name": "alpine", "digest": "7" * 64}):
            with self.subTest(item=item):
                self.reject(item)

    def test_the_list_must_be_a_list(self):
        inputs = make_inputs()
        inputs["upstream"] = {"name": "alpine", "digest": D("7")}
        with self.assertRaisesRegex(publish.Rejected, "upstream must be a list"):
            publish.reject_upstream(inputs)

    def test_the_second_item_is_numbered(self):
        self.reject({"name": "alpine", "digest": D("7")}, {"name": "nearaidev/x", "digest": D("7")},
                    expect="inputs: upstream\\[1\\]")

    def test_shipped_inputs_pass(self):
        inputs = json.loads((Path(__file__).resolve().parents[1] / "inputs/prod.json").read_text())
        self.assertEqual(len(inputs["upstream"]), 3)
        publish.reject_upstream(inputs)

    def test_a_third_party_item_is_listed(self):
        inputs = make_inputs()
        inputs["upstream"] = [{"name": "docker.io/library/Alpine:3", "digest": D("7")}]
        self.assertEqual(make_document(inputs=inputs)["images"]["alpine"][D("7")]["upstream"], True)

    def test_our_digest_named_by_a_compose_file_and_the_upstream_list_is_refused(self):
        # The digest is one that a compose file also names. Without the check the upstream list would win and the
        # image would be listed with no provenance check.
        inputs = make_inputs()
        inputs["upstream"] = [{"name": "nearaidev/engine", "digest": D("b")}]
        net = FakeNetwork()
        with self.assertRaisesRegex(publish.Rejected, "inputs: upstream\\[0\\]"):
            make_document(net=net, inputs=inputs)


class RevocationWindowTest(unittest.TestCase):
    """A new revoked_at lies within 30 days of the run's published_at."""

    FILE = hashlib.sha256(COMPOSE_NO_NEWLINE).hexdigest()

    def build(self, previous, when, published_at=T1):
        inputs = make_inputs()
        inputs["revoked"] = [{"image": "nearaidev/app", "digest": D("a"), "revoked_at": when}]
        return publish.build(inputs, FakeNetwork(), previous, published_at)[0]

    def at(self, delta):
        return publish.fmt(T1 + delta)

    def test_the_window_is_thirty_days(self):
        self.assertEqual(publish.REVOCATION_WINDOW, timedelta(days=30))

    def test_far_times_are_refused(self):
        first = make_document(T0)
        for when in ("9999-01-01T00:00:00Z", "0001-01-01T00:00:00Z"):
            with self.subTest(when=when):
                with self.assertRaises(publish.Rejected) as caught:
                    self.build(first, when)
                message = str(caught.exception)
                self.assertIn("nearaidev/app", message)
                self.assertIn(when, message)
                self.assertIn(self.at(-publish.REVOCATION_WINDOW), message)
                self.assertIn(self.at(publish.REVOCATION_WINDOW), message)

    def test_both_edges_are_accepted(self):
        first = make_document(T0)
        for delta in (-publish.REVOCATION_WINDOW, publish.REVOCATION_WINDOW):
            with self.subTest(delta=delta):
                when = self.at(delta)
                self.assertEqual(self.build(first, when)["images"]["nearaidev/app"][D("a")]["revoked_at"], when)

    def test_one_second_outside_either_edge_is_refused(self):
        first = make_document(T0)
        for delta in (-publish.REVOCATION_WINDOW - timedelta(seconds=1), publish.REVOCATION_WINDOW + timedelta(seconds=1)):
            with self.subTest(delta=delta):
                with self.assertRaisesRegex(publish.Rejected, "outside the allowed range"):
                    self.build(first, self.at(delta))

    def test_an_old_published_revocation_is_not_checked_again(self):
        first = make_document(T0)
        old = "2026-01-03T00:00:00Z"
        second = self.build(first, old)
        later = T1 + timedelta(days=400)
        third = self.build(second, old, published_at=later)
        self.assertEqual(third["images"], second["images"])
        self.assertEqual(third["images"]["nearaidev/app"][D("a")]["revoked_at"], old)

    def test_a_new_entry_revoked_in_its_own_run_is_checked(self):
        with self.assertRaisesRegex(publish.Rejected, "outside the allowed range"):
            self.build(None, "9999-01-01T00:00:00Z", published_at=T0)
        self.assertEqual(self.build(None, "2026-01-02T22:00:00Z", published_at=T0)["images"]["nearaidev/app"]
                         [D("a")]["revoked_at"], "2026-01-02T22:00:00Z")


class CommentRuleTest(unittest.TestCase):
    """A comment starts at a # that is the first character of the text or follows a space, tab, CR or LF."""

    def names(self, text):
        return {name for name, _ in publish.extract_images(text)}

    def test_where_a_comment_starts(self):
        a = D("a")
        for label, text in (("start of text", f"# x/y@{a}"), ("after a space", f"k: v # x/y@{a}"),
                            ("after a tab", f"k: v\t# x/y@{a}"), ("after a bare CR", f"k: v\r# x/y@{a}"),
                            ("after CRLF", f"k: v\r\n# x/y@{a}"), ("after LF", f"k: v\n# x/y@{a}")):
            with self.subTest(label):
                self.assertEqual(publish.extract_images(text), set())

    def test_where_it_does_not(self):
        a = D("a")
        for label, text in (("NBSP", "k: v\u00a0# x/y@" + a), ("line separator", "k: v\u2028# x/y@" + a),
                            ("next line", "k: v\u0085# x/y@" + a), ("BOM", "\ufeff# x/y@" + a),
                            ("letter", "image: name#frag@" + a), ("form feed", "k: v\f# x/y@" + a),
                            ("vertical tab", "k: v\v# x/y@" + a)):
            with self.subTest(label):
                self.assertTrue(publish.extract_images(text), label)

    def test_a_hash_after_a_letter_leaves_the_text_after_it_as_the_image_name(self):
        self.assertEqual(publish.extract_images(f"image: name#frag@{D('a')}"), {("frag", D("a"))})

    def test_a_comment_ends_at_a_bare_cr(self):
        a, b = D("a"), D("b")
        text = f"# x/commented@{a}\rimage: x/real@{b}\r"
        self.assertEqual(publish.extract_images(text), {("x/real", b)})

    def test_a_comment_ends_at_the_end_of_the_text(self):
        self.assertEqual(publish.extract_images(f"image: x/y@{D('a')} # x/z@{D('b')}"), {("x/y", D("a"))})


class TimeFormatTest(unittest.TestCase):
    """revoked_at must be exactly YYYY-MM-DDTHH:MM:SSZ, though strptime alone accepts looser forms."""

    def refused(self, when):
        inputs = make_inputs()
        inputs["revoked"] = [{"image": "nearaidev/app", "digest": D("a"), "revoked_at": when}]
        with self.assertRaisesRegex(publish.Rejected, "RFC 3339 UTC time"):
            publish.parse_revoked(inputs)

    def test_loose_forms_are_refused(self):
        for when in ("2026-1-2T3:4:5Z", "2026-01-02T22:00:00z", "2026-01-02T22:00:00+00:00", "2026-01-02T22:00:00Z\n",
                     "2026-01-02T22:00:00.5Z", "2026-01-02T22:00:00.000Z", "2026-01-02 22:00:00Z", "2026-01-02",
                     " 2026-01-02T22:00:00Z"):
            with self.subTest(when=when):
                self.refused(when)

    def test_the_strict_form_is_accepted(self):
        inputs = make_inputs()
        inputs["revoked"] = [{"image": "nearaidev/app", "digest": D("a"), "revoked_at": "2026-01-02T22:00:00Z"}]
        self.assertEqual(len(publish.parse_revoked(inputs)), 1)

    def test_strptime_alone_would_accept_a_padded_less_time(self):
        # Pins why TIME_SHAPE exists.
        datetime.strptime("2026-1-2T3:4:5Z", publish.TIME_FORMAT)


class CommentedReferenceWarningTest(unittest.TestCase):
    """A reference that a comment hides is reported with a warning; nothing else changes."""

    def run_with(self, *files):
        net = FakeNetwork()
        for path, text in files:
            net.files[path] = text.encode()
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            document = make_document(net=net)
        lines = [line for line in stderr.getvalue().splitlines() if "in a comment" in line]
        return document, lines

    def test_a_commented_out_reference_is_reported_and_not_listed(self):
        document, lines = self.run_with(("prod/x.yaml", f"# image: other/old@{D('5')}\nimage: nginx@{D('c')}\n"))
        self.assertEqual(lines, [f"warning: compose file prod/x.yaml: 1 image reference in a comment was not read: "
                                 f"other/old@{D('5')}"])
        self.assertNotIn("other/old", document["images"])

    def test_no_warning_without_a_commented_reference(self):
        _, lines = self.run_with(("prod/x.yaml", f"image: nginx@{D('c')} # a note\n"))
        self.assertEqual(lines, [])

    def test_a_reference_in_a_comment_and_outside_one_is_listed_and_not_reported(self):
        document, lines = self.run_with(("prod/x.yaml", f"# image: other/new@{D('5')}\nimage: other/new@{D('5')}\n"))
        self.assertEqual(lines, [])
        self.assertIn(D("5"), document["images"]["other/new"])

    def test_a_hash_inside_a_quoted_string_counts_as_a_comment_and_is_reported(self):
        text = f'image: "${{UNSET_VAR+ #}}other/quoted@{D("6")}"\n'
        self.assertEqual(publish.extract_images(text), set())
        self.assertEqual(publish.commented_images(text), {("other/quoted", D("6"))})
        document, lines = self.run_with(("prod/x.yaml", text))
        self.assertEqual(len(lines), 1)
        self.assertIn(f"other/quoted@{D('6')}", lines[0])
        self.assertNotIn("other/quoted", document["images"])

    def test_several_references_are_sorted_and_counted(self):
        _, lines = self.run_with(("prod/x.yaml", f"# b/two@{D('2')}\n# a/one@{D('1')}\n"))
        self.assertEqual(lines, [f"warning: compose file prod/x.yaml: 2 image references in a comment were not read: "
                                 f"a/one@{D('1')}, b/two@{D('2')}"])


class InputsShapeTest(unittest.TestCase):
    """Checks of the inputs that run before any network access."""

    def refused(self, inputs, expect):
        net = FakeNetwork()
        with self.assertRaisesRegex(publish.Rejected, expect):
            publish.build(inputs, net, None, T0)
        self.assertEqual((net.calls, net.tag_listings), ([], []))

    def test_a_second_tracked_item_for_one_image_is_refused(self):
        for name in ("nearaidev/app", "docker.io/NearAIDev/app", "index.docker.io/nearaidev/app:prod"):
            with self.subTest(name=name):
                inputs = make_inputs()
                inputs["images"].append({**inputs["images"][0], "name": name})
                self.refused(inputs, r"inputs: images\[1\] nearaidev/app: a second tracked item for this image")

    def test_shipped_inputs_have_no_duplicate_tracked_image(self):
        inputs = json.loads((Path(__file__).resolve().parents[1] / "inputs/prod.json").read_text())
        self.assertEqual(len(inputs["images"]), 6)
        publish.reject_duplicate_tracked(inputs)

    def test_upstream_names_must_have_the_shape_of_an_image_name(self):
        for name in (" nearaidev/x", "nearaidev /x", "alpine\u200b", "alpine\n", "al pine", "alpine\u00a0"):
            with self.subTest(name=name):
                inputs = make_inputs()
                inputs["upstream"] = [{"name": name, "digest": D("7")}]
                self.refused(inputs, r"inputs: upstream\[0\].*not a valid image name")

    def test_the_image_name_shape_is_the_one_of_the_schema(self):
        schema = json.loads((Path(__file__).resolve().parents[1] / "schema/golden-measurements.schema.json").read_text())
        (pattern,) = schema["properties"]["images"]["patternProperties"]
        self.assertEqual(pattern, "^" + publish.IMAGE_NAME.pattern + "$")

    def test_upstream_is_optional(self):
        inputs = make_inputs()
        del inputs["upstream"]
        document = make_document(inputs=inputs)
        self.assertEqual(sorted(document["images"]), ["nearaidev/app", "nearaidev/engine", "nearaidev/other", "nginx"])
        self.assertFalse(any(e.get("upstream") and n != "nginx" for n, d in document["images"].items() for e in d.values()))

    def test_non_ascii_digits_in_a_time_are_refused(self):
        for when in ("\uff12026-01-02T22:00:00Z", "2026-01-02T22:00:\uff10\uff10Z", "\u0662\u0660\u0662\u0666-01-02T22:00:00Z"):
            with self.subTest(when=when):
                inputs = make_inputs()
                inputs["revoked"] = [{"image": "nearaidev/app", "digest": D("a"), "revoked_at": when}]
                with self.assertRaisesRegex(publish.Rejected, "RFC 3339 UTC time"):
                    publish.parse_revoked(inputs)

    def test_the_schema_refuses_a_non_ascii_digit_in_a_time(self):
        first = make_document(T0)
        for field, where in (("valid_from", None), ("revoked_at", "2026-01-03T00:00:00Z")):
            bad = clone(first)
            entry = bad["images"]["nearaidev/app"][D("a")]
            entry[field] = (where or entry["valid_from"]).replace("2026", "\uff12026")
            with self.subTest(field=field):
                self.assertTrue(validate.check(text_of(bad), None, inputs=make_inputs()))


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
