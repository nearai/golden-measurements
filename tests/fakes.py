"""Shared fakes and fixtures for the tests. All values are made up."""
import copy
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import publish  # noqa: E402

D = lambda c: "sha256:" + c * 64
COMMIT = "1" * 40
BUILD = {"repo": "https://github.com/nearai/example", "commit": COMMIT, "workflow": ".github/workflows/build.yml",
         "ref": "refs/heads/main", "signer_repo": "https://github.com/nearai/example", "signer_ref": "refs/heads/main"}
PUBLISH = {"repo": "https://github.com/nearai/compose-example", "commit": "2" * 40,
           "workflow": ".github/workflows/publish-engine.yaml", "ref": "refs/heads/main",
           "signer_repo": "https://github.com/nearai/compose-example", "signer_ref": "refs/heads/main"}
T0 = datetime(2026, 1, 2, 22, 0, 0, tzinfo=timezone.utc)
T1 = datetime(2026, 1, 3, 22, 0, 0, tzinfo=timezone.utc)

COMPOSE_CRLF = (f"services:\r\n  a:\r\n    image: docker.io/nearaidev/Engine:v1@{D('b')}\r\n"
                f"  b:\r\n    image: docker.io/library/nginx@{D('c')}\r\n").encode()
COMPOSE_NO_NEWLINE = f"image: nearaidev/other@{D('d')}".encode()


def row(name, digest, platforms=()):
    """A tag listing row: the tag's own digest and the digests of the platform images of its index."""
    return {"name": name, "digest": digest, "images": list(platforms)}


class FakeNetwork:
    def __init__(self):
        self.tags = {"nearaidev/app": D("a")}
        self.attestations = {
            ("nearaidev/app", D("a")): BUILD,
            ("nearaidev/engine", D("b")): PUBLISH,
            ("nearaidev/other", D("d")): PUBLISH,
        }
        self.files = {"prod/one.yaml": COMPOSE_CRLF, "prod/two.yaml": COMPOSE_NO_NEWLINE, "docs/skip.yaml": b"x"}
        self.indexes = {}
        self.missing_tags = set()
        self.calls = []
        # Docker Hub tag listings: image -> rows of {name, digest, images}; realistic production tags by default.
        self.tag_rows = {
            "nearaidev/app": [row("prod", D("a"))],
            "nearaidev/engine": [row("prod-20261211-278b6ba", D("b")), row("staging", D("9"))],
            "nearaidev/other": [row("v0.34.0-dsv41-r14", D("d"))],
        }
        self.tag_listings = []
        self.registry_down = False

    def tag_digest(self, image, tag):
        if image in self.missing_tags:
            raise publish.NotFound(f"{image}: no tag {tag!r}")
        return self.tags[image]

    def containing_indexes(self, image, digest):
        return self.indexes.get((image, digest), [])

    def list_tags(self, image):
        self.tag_listings.append(image)
        if self.registry_down:
            raise publish.Unavailable(f"{image}: cannot list the tags")
        return [dict(r, images=list(r["images"])) for r in self.tag_rows.get(image, [])]

    def attestation(self, image, digest):
        self.calls.append((image, digest))
        return self.attestations.get((image, digest))

    def list_files(self, repo, ref):
        return "3" * 40, sorted(self.files)

    def raw_file(self, repo, commit, path):
        return self.files[path]


def make_inputs():
    return {
        "environment": "prod",
        "signing": {"certificate_identity": "https://github.com/nearai/example/.github/workflows/publish.yml@refs/heads/main",
                    "oidc_issuer": "https://token.actions.githubusercontent.com"},
        "images": [{"name": "nearaidev/app", "tag": "prod", "source": "https://github.com/nearai/example",
                    "allowed": {"repo": "nearai/example", "workflow_prefix": ".github/workflows/build.yml",
                                "ref": "refs/heads/main"},
                    "build_env": {"FLAG": "1"}}],
        "compose_images": {"allowed": [{"repo": "nearai/compose-example",
                                        "workflow_prefix": ".github/workflows/publish-", "ref": "refs/heads/main"}]},
        "image_tags": {"not_production": ["staging", "staging-*", "latest"]},
        "upstream": [],
        "compose_files": {"repo": "nearai/compose-example", "ref": "refs/heads/main", "glob": "prod/*.yaml"},
        "os_images": [{"hash": "4" * 64, "id": "os:test", "kind": "inference", "archive": "https://example.org/a.tar.gz",
                       "computed_with": "tool 1", "shapes": [{"vm_config": {"vcpus": 1, "memory_bytes": 2, "qemu": "9", "gpus": 0},
                                                              "mrtd": "5" * 96, "rtmr0": "6" * 96, "rtmr1": "7" * 96,
                                                              "rtmr2": "8" * 96}]}],
        "keys": {"kms_root_k256": "02" + "9" * 64, "accepted_mr_kms": ["ab" * 32],
                 "app_ids": {"cloud_api": "ab" * 20, "inference": "cd" * 20}},
    }


ROOT_KEY = "02" + "9" * 64  # the KMS root of the keys block of make_inputs
OTHER_ROOT_KEY = "03" + "8" * 64
CLOUD_APP, INFERENCE_APP, SNP_APP = "ab" * 20, "cd" * 20, "ef" * 20


def make_table_inputs():
    """make_inputs with the apps and kms_roots lists, in agreement with its keys block."""
    inputs = make_inputs()
    inputs["kms_roots"] = [
        {"k256": ROOT_KEY, "id": "kms:one", "ca_public_key": "30" * 8, "accepted_mr_kms": ["ab" * 32]},
        {"k256": OTHER_ROOT_KEY, "id": "kms:two", "ca_public_key": "31" * 8, "accepted_mr_kms": []},
    ]
    inputs["apps"] = [
        {"app_id": CLOUD_APP, "kind": "cloud_api", "platforms": ["tdx"], "kms_root": ROOT_KEY},
        {"app_id": INFERENCE_APP, "kind": "inference", "platforms": ["tdx"], "kms_root": ROOT_KEY},
        {"app_id": SNP_APP, "kind": "inference", "platforms": ["snp"], "kms_root": OTHER_ROOT_KEY,
         "note": "not published"},
    ]
    return inputs


def make_document(published_at=T0, net=None, previous=None, inputs=None):
    document, _ = publish.build(inputs or make_inputs(), net or FakeNetwork(), previous, published_at)
    return document


def text_of(document):
    return publish.render(document)


def clone(document):
    return copy.deepcopy(document)
