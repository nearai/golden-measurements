"""Build the golden measurements file.

Usage: publish.py --inputs inputs/prod.json --output FILE [--previous FILE] [--published-at TIME]
                     [--allow-keys-change] [--first-release]

Exit codes: 0 the file changed (or is the first), 3 nothing changed against the previous file
(the output then keeps the previous published_at), 1 an error such as a provenance mismatch.
With --first-release the file is always written with the new published_at and the exit code is 0, even when
nothing changed against --previous.
"""
from __future__ import annotations

import argparse
import copy
import fnmatch
import hashlib
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

DELAY = timedelta(hours=4)
TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
EXIT_UNCHANGED = 3
# An image can be written as a variable with a default, "${VAR:-image@sha256:...}" or "${VAR-image@sha256:...}": the
# optional leading group consumes the "${VAR:-" so that the name is the default's image.
IMAGE_REF = re.compile(
    r"(?:\$\{[A-Za-z_][A-Za-z0-9_]*:?-)?([A-Za-z0-9][A-Za-z0-9._:/-]*)@(sha256:[0-9a-f]{64})", re.I)
MANIFEST_TYPES = ",".join([
    "application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json"])
# The tool reports a digest with no attestation as a 404 of the attestations endpoint.
MISSING_ATTESTATION = re.compile(r"HTTP 404.*api\.github\.com/.+/attestations/")
SUBJECT_RULE = "containing_index"
NO_ATTESTATION = ("no attestations found", "failed to verify", "verification failed", "no matching attestation")


class Rejected(Exception):
    """A digest, file or source that must not enter the file, or a source that cannot be read."""


class NotFound(Rejected):
    """An HTTP 404."""


class Unavailable(Rejected):
    """The provenance tool cannot run, which is not the same as a missing attestation."""


DOCKER_HUB_PREFIXES = tuple(f"{host}/{library}" for host in ("docker.io", "index.docker.io", "registry-1.docker.io")
                            for library in ("library/", ""))


def canonical_name(ref: str) -> str:
    """Lower-case, drop a Docker Hub registry prefix (docker.io, index.docker.io or registry-1.docker.io, with or
    without library/) and a :tag."""
    name = ref.lower()
    for prefix in DOCKER_HUB_PREFIXES:
        if name.startswith(prefix):
            name = name[len(prefix):]
            break
    head, _, last = name.rpartition("/")
    last = last.split(":", 1)[0]
    return f"{head}/{last}" if head else last


def extract_images(text: str) -> set[tuple[str, str]]:
    """Every image@sha256:<digest> reference in a compose file, as (canonical name, digest)."""
    return {(canonical_name(m[1]), m[2].lower()) for m in IMAGE_REF.finditer(text)}


def fmt(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime(TIME_FORMAT)


def parse_attestation(output: str) -> dict:
    """Read the first result of `gh attestation verify --format json`.

    Fields read, under verificationResult.signature.certificate: sourceRepositoryURI, sourceRepositoryDigest,
    sourceRepositoryRef and buildSignerURI (https://github.com/OWNER/REPO/<workflow path>@<ref>).
    Returns {repo, commit, ref, workflow (the path), signer_repo, signer_ref}.
    """
    try:
        cert = json.loads(output)[0]["verificationResult"]["signature"]["certificate"]
    except (ValueError, LookupError, TypeError):
        raise Rejected("attestation output has no verificationResult.signature.certificate") from None
    fields = {}
    for field in ("sourceRepositoryURI", "sourceRepositoryDigest", "sourceRepositoryRef", "buildSignerURI"):
        if not isinstance(cert.get(field), str) or not cert[field]:
            raise Rejected(f"attestation certificate has no {field}")
        fields[field] = cert[field]
    signer, _, signer_ref = fields["buildSignerURI"].rpartition("@")
    match = re.fullmatch(r"(https://github\.com/[^/]+/[^/]+)/(\.github/workflows/[^@]+)", signer)
    if not match or not signer_ref:
        raise Rejected("attestation certificate buildSignerURI is not a workflow URI with a ref")
    return {"repo": fields["sourceRepositoryURI"], "commit": fields["sourceRepositoryDigest"],
            "ref": fields["sourceRepositoryRef"], "workflow": match[2], "signer_repo": match[1], "signer_ref": signer_ref}


class Network:
    """All network access. Tests replace this class with a fake."""

    def __init__(self):
        self._tags: dict[str, list[dict]] = {}

    def _get(self, url: str, headers: dict | None = None) -> bytes:
        headers = dict(headers or {})
        if "api.github.com" in url and os.environ.get("GH_TOKEN"):
            headers["Authorization"] = "Bearer " + os.environ["GH_TOKEN"]
        where = urllib.parse.urlsplit(url)
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=60) as response:
                return response.read()
        except urllib.error.HTTPError as error:
            raise (NotFound if error.code == 404 else Rejected)(
                f"HTTP {error.code} for {where.netloc}{where.path}") from None
        except (urllib.error.URLError, OSError) as error:
            raise Rejected(f"cannot reach {where.netloc}{where.path}: {error}") from None

    def tag_digest(self, image: str, tag: str) -> str:
        try:
            info = json.loads(self._get(f"https://hub.docker.com/v2/repositories/{image}/tags/{tag}"))
        except NotFound:
            raise NotFound(f"{image}: no tag {tag!r}") from None
        return info["digest"]

    def list_tags(self, image: str) -> list[dict]:
        """Every tag of a Docker Hub repository as {name, digest (of the tag), images (platform digests)}.

        Reads every page, once per repository for the life of this object. A repository that cannot be read is
        Unavailable."""
        if image not in self._tags:
            rows, url = [], f"https://hub.docker.com/v2/repositories/{image}/tags?page_size=100"
            try:
                while url:
                    page = json.loads(self._get(url))
                    rows.extend({"name": row.get("name"), "digest": row["digest"],
                                 "images": [child["digest"] for child in row.get("images") or [] if child.get("digest")]}
                                for row in page["results"])
                    url = page.get("next")
            except Rejected as error:
                raise Unavailable(f"{image}: cannot list the tags: {error}") from None
            except (ValueError, LookupError, TypeError, AttributeError):
                raise Unavailable(f"{image}: the tag listing is not in the expected form") from None
            self._tags[image] = rows
        return self._tags[image]

    def containing_indexes(self, image: str, digest: str) -> list[str]:
        """Tagged multi-platform indexes that list digest as a platform image, confirmed in the registry."""
        candidates = {row["digest"] for row in self.list_tags(image)
                      if row["digest"] != digest and digest in row["images"]}
        scope = f"repository:{image}:pull"
        token = json.loads(self._get(f"https://auth.docker.io/token?service=registry.docker.io&scope={scope}"))["token"]
        found = []
        for candidate in sorted(candidates):
            manifest = json.loads(self._get(f"https://registry-1.docker.io/v2/{image}/manifests/{candidate}",
                                            {"Authorization": f"Bearer {token}", "Accept": MANIFEST_TYPES}))
            if digest in {entry["digest"] for entry in manifest.get("manifests", [])}:
                found.append(candidate)
        return found

    def attestation(self, image: str, digest: str) -> dict | None:
        """Verified build provenance (see parse_attestation), or None when the image has none."""
        command = ["gh", "attestation", "verify", f"oci://docker.io/{image}@{digest}", "--owner", "nearai",
                   "--predicate-type", "https://slsa.dev/provenance/v1", "--format", "json"]
        try:
            run = subprocess.run(command, capture_output=True, text=True, timeout=180)
        except FileNotFoundError:
            raise Unavailable("provenance tool unavailable: the gh command is not installed") from None
        if run.returncode != 0:
            lines = run.stderr.strip().splitlines()
            if any(marker in run.stderr.lower() for marker in NO_ATTESTATION) or MISSING_ATTESTATION.search(run.stderr):
                return None
            raise Unavailable("provenance tool unavailable or failed: " + (lines[0] if lines else f"exit {run.returncode}"))
        return parse_attestation(run.stdout)

    def list_files(self, repo: str, ref: str) -> tuple[str, list[str]]:
        """The commit a ref points at and every file path at that commit."""
        commit = json.loads(self._get(f"https://api.github.com/repos/{repo}/commits/{ref.removeprefix('refs/heads/')}"))["sha"]
        tree = json.loads(self._get(f"https://api.github.com/repos/{repo}/git/trees/{commit}?recursive=1"))
        return commit, [item["path"] for item in tree["tree"] if item["type"] == "blob"]

    def raw_file(self, repo: str, commit: str, path: str) -> bytes:
        return self._get(f"https://raw.githubusercontent.com/{repo}/{commit}/{path}")


def verified_entry(net, image: str, digest: str, allowed: list[dict], subject_rule: str | None = None) -> dict:
    """Provenance of a digest, accepted only from an allowed repo, workflow prefix and ref.

    With subject_rule "containing_index", a digest without an attestation of its own is verified through the one
    multi-platform index that lists it; zero or several such indexes reject the image."""
    subject_digest = digest
    found = net.attestation(image, digest)
    if found is None and subject_rule == SUBJECT_RULE:
        indexes = net.containing_indexes(image, digest)
        if len(indexes) != 1:
            raise Rejected(f"{image}@{digest}: no verified build provenance and {len(indexes)} containing indexes")
        subject_digest = indexes[0]
        found = net.attestation(image, subject_digest)
    if found is None:
        raise Rejected(f"{image}@{digest}: no verified build provenance")
    for rule in allowed:
        if (found["repo"] == found["signer_repo"] == "https://github.com/" + rule["repo"]
                and found["ref"] == found["signer_ref"] == rule["ref"]
                and found["workflow"].startswith(rule["workflow_prefix"])):
            entry = {"repo": found["repo"], "commit": found["commit"],
                     "workflow": found["workflow"] + "@" + found["signer_ref"]}
            if subject_digest != digest:
                entry["provenance_subject"] = subject_digest
            return entry
    raise Rejected(f"{image}@{digest}: provenance from {found['signer_repo']} {found['workflow']}@{found['signer_ref']} "
                   "is not allowed")


def verified_tracked(net, item: dict, digest: str) -> dict:
    """Provenance of a digest of a tracked image, by that item's own rules only.

    The item's allowed rule, its source and its provenance_subject rule apply, and the entry carries the item's
    build_env and reproducible. The digest the tag resolves to and a digest found in a compose file are both
    verified here."""
    name = item["name"]
    entry = verified_entry(net, name, digest, [item["allowed"]], item.get("provenance_subject"))
    if entry["repo"] != item["source"]:
        raise Rejected(f"{name}: provenance repo {entry['repo']} differs from the configured source")
    entry.update({k: item[k] for k in ("build_env", "reproducible") if k in item})
    return entry


def glob_match(path: str, pattern: str) -> bool:
    """fnmatch segment by segment, so a * never crosses a /."""
    parts, wanted = path.split("/"), pattern.split("/")
    return len(parts) == len(wanted) and all(fnmatch.fnmatchcase(a, b) for a, b in zip(parts, wanted))


def not_production_patterns(inputs: dict) -> list[str]:
    """The tag patterns that do not mark a production build, from inputs image_tags.not_production."""
    patterns = (inputs.get("image_tags") or {}).get("not_production")
    if not isinstance(patterns, list) or not all(isinstance(p, str) and p for p in patterns):
        raise Rejected("inputs: image_tags.not_production must be a list of tag patterns")
    return patterns


def tags_of(rows: list[dict], digests: set[str]) -> list[str]:
    """Names of the tags that point at one of digests: the tag's own digest, or one of its platform images."""
    return sorted({row["name"] for row in rows if row.get("name")
                   and (row["digest"] in digests or digests.intersection(row["images"]))})


def production_tags(tags: list[str], patterns: list[str]) -> list[str]:
    """The tags that match none of the not-production patterns (whole tag name, shell-style)."""
    return [tag for tag in tags if not any(fnmatch.fnmatchcase(tag, pattern) for pattern in patterns)]


def require_production_tag(rows: list[dict], image: str, digest: str, entry: dict, patterns: list[str],
                           origin: str) -> None:
    """Reject a nearaidev image entry whose digest has no production or release tag.

    The tags of the digest, and of the entry's provenance_subject when it has one, are looked at."""
    digests = {digest, entry["provenance_subject"]} if entry.get("provenance_subject") else {digest}
    tags = tags_of(rows, digests)
    if not production_tags(tags, patterns):
        raise Rejected(f"{image}@{digest}: no production or release tag on Docker Hub (tags found: "
                       f"{', '.join(tags) if tags else 'none'}; from {origin})")


def reject_pins(inputs: dict) -> None:
    """The inputs hold no pinned image digests and no pinned compose file versions."""
    for item in inputs["images"]:
        if "digests" in item:
            raise Rejected(f"inputs: images[{item['name']}] has a 'digests' list; the inputs must not pin image digests")
    if "pinned" in inputs["compose_files"]:
        raise Rejected("inputs: compose_files has a 'pinned' list; the inputs must not pin compose file versions")


def collect(inputs: dict, net, previous: dict) -> dict:
    """Everything the sources say today, without valid_from."""
    reject_pins(inputs)
    patterns = not_production_patterns(inputs)
    listings: dict[str, list[dict]] = {}
    known = {(n, d) for n, ds in previous.get("images", {}).items() for d in ds}
    default_allowed = inputs["compose_images"]["allowed"]
    tracked = {t["name"]: t for t in inputs["images"]}
    images: dict[str, dict] = {}

    def add(name: str, digest: str, entry_factory, origin: str) -> None:
        if (name, digest) in known:  # an existing entry is kept as it is, never re-derived
            return
        entry = entry_factory()
        if digest in images.get(name, {}):
            return
        if name.startswith("nearaidev/") and not entry.get("upstream"):
            if name not in listings:  # one tag listing per repository, only for a repository that gains an entry
                listings[name] = net.list_tags(name)
            require_production_tag(listings[name], name, digest, entry, patterns, origin)
        images.setdefault(name, {})[digest] = entry

    for item in inputs["images"]:
        name = item["name"]
        try:
            digest = net.tag_digest(name, item["tag"])
        except NotFound as error:
            if not item.get("optional"):
                raise
            print(f"warning: skipped {error}", file=sys.stderr)
            continue
        add(name, digest, lambda item=item, digest=digest: verified_tracked(net, item, digest),
            f"tracked tag {item['tag']}")

    for item in inputs["upstream"]:
        add(canonical_name(item["name"]), item["digest"], lambda: {"upstream": True}, "upstream list")

    source = inputs["compose_files"]
    repo_url = "https://github.com/" + source["repo"]
    compose_files = {}

    commit, paths = net.list_files(source["repo"], source["ref"])
    for path in sorted((p for p in paths if glob_match(p, source["glob"]))):
        raw = net.raw_file(source["repo"], commit, path)  # hashed exactly as served, no decoding
        compose_files.setdefault(hashlib.sha256(raw).hexdigest(), {"repo": repo_url, "commit": commit, "path": path})
        for name, digest in sorted(extract_images(raw.decode("utf-8", "replace"))):
            if name in tracked:
                add(name, digest, lambda i=tracked[name], d=digest: verified_tracked(net, i, d), f"compose file {path}")
            elif name.startswith("nearaidev/"):
                add(name, digest, lambda n=name, d=digest: verified_entry(net, n, d, default_allowed),
                    f"compose file {path}")
            else:
                add(name, digest, lambda: {"upstream": True}, f"compose file {path}")

    os_images = {o["hash"]: {k: v for k, v in o.items() if k not in ("hash", "note")} for o in inputs["os_images"]}
    return {"images": images, "compose_files": compose_files, "os_images": os_images, "keys": inputs["keys"]}


def merge_keys(old: dict | None, new: dict, allow_change: bool) -> dict:
    if old is None:
        return new
    if allow_change:
        return new  # the inputs as given, so a value can be removed on purpose
    if new["kms_root_k256"] != old["kms_root_k256"] or new["app_ids"] != old["app_ids"]:
        raise Rejected("keys changed against the previous file; pass --allow-keys-change to accept")
    mr_kms = old["accepted_mr_kms"] + [m for m in new["accepted_mr_kms"] if m not in old["accepted_mr_kms"]]
    return {**old, "accepted_mr_kms": mr_kms}


def bare(shape: dict) -> dict:
    """A shape without its own valid_from."""
    return {k: v for k, v in shape.items() if k != "valid_from"}


def append_shapes(key: str, published: dict, wanted: dict, valid_from: str) -> None:
    """Append the shapes of the inputs that a published OS image entry does not have yet, each with its own
    valid_from. Nothing else of the entry changes: a published shape stays even when the inputs no longer list it, and
    a field of the inputs that differs from the published entry is reported and not applied."""
    for field in ("id", "kind", "archive", "computed_with"):
        if wanted.get(field) != published.get(field):
            print(f"warning: os_images[{key}]: the inputs differ from the published entry in {field}; "
                  "the published value is kept", file=sys.stderr)
    if "revoked_at" in published:
        if any(bare(s) not in [bare(p) for p in published["shapes"]] for s in wanted["shapes"]):
            print(f"warning: os_images[{key}] is revoked; no shape is added", file=sys.stderr)
        return
    for shape in wanted["shapes"]:
        if bare(shape) not in [bare(p) for p in published["shapes"]]:
            published["shapes"].append({**bare(shape), "valid_from": valid_from})


def merge(previous: dict, inputs: dict, found: dict, published_at: datetime, allow_keys_change: bool = False) -> dict:
    """Append-only merge: existing entries are untouched except that an OS image entry may gain shapes. New entries
    and new shapes are valid 4 hours after publication."""
    valid_from = fmt(published_at + DELAY)
    out = copy.deepcopy(previous)
    out.update(schema_version=1, environment=inputs["environment"], signing=inputs["signing"],
               published_at=fmt(published_at))
    for name, digests in found["images"].items():
        for digest, entry in digests.items():
            out.setdefault("images", {}).setdefault(name, {}).setdefault(digest, {**entry, "valid_from": valid_from})
    for table in ("images", "compose_files", "os_images"):
        out.setdefault(table, {})
    for key, entry in found["compose_files"].items():
        out["compose_files"].setdefault(key, {**entry, "valid_from": valid_from})
    for key, entry in found["os_images"].items():
        if key not in out["os_images"]:
            out["os_images"][key] = {**entry, "valid_from": valid_from}
        else:
            append_shapes(key, out["os_images"][key], entry, valid_from)
    out["keys"] = merge_keys(previous.get("keys"), found["keys"], allow_keys_change)
    return out


def render(document: dict) -> str:
    return json.dumps(document, sort_keys=True, indent=2) + "\n"


def build(inputs: dict, net, previous: dict | None, published_at: datetime, allow_keys_change: bool = False,
          first_release: bool = False):
    """The new document and whether it differs from the previous one in more than published_at.

    With first_release the document counts as changed and keeps the new published_at."""
    previous = previous or {}
    document = merge(previous, inputs, collect(inputs, net, previous), published_at, allow_keys_change)
    rest = lambda d: {k: v for k, v in d.items() if k != "published_at"}
    changed = first_release or not previous or rest(document) != rest(previous)
    if not changed:
        document["published_at"] = previous["published_at"]
    return document, changed


def main(argv=None, net=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--inputs", required=True)
    parser.add_argument("--previous")
    parser.add_argument("--output", required=True)
    parser.add_argument("--published-at", help="RFC 3339 UTC time, default now")
    parser.add_argument("--allow-keys-change", action="store_true")
    parser.add_argument("--first-release", action="store_true",
                        help="write the file with the new published_at and exit 0 even when nothing changed against "
                             "--previous; for the first release from a seed file")
    args = parser.parse_args(argv)
    published_at = (datetime.fromisoformat(args.published_at.replace("Z", "+00:00")) if args.published_at
                    else datetime.now(timezone.utc)).astimezone(timezone.utc).replace(microsecond=0)
    with open(args.inputs, encoding="utf-8") as handle:
        inputs = json.load(handle)
    previous = None
    if args.previous and os.path.exists(args.previous):
        with open(args.previous, encoding="utf-8") as handle:
            previous = json.load(handle)
    try:
        document, changed = build(inputs, net or Network(), previous, published_at, args.allow_keys_change,
                                    first_release=args.first_release)
    except Rejected as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
    with open(args.output, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(render(document))
    return 0 if changed else EXIT_UNCHANGED


if __name__ == "__main__":
    sys.exit(main())
