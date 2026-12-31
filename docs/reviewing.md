# Reviewing a new release

This guide is for someone who wants to check a new release before its entries take effect. What each field means is in
[reading.md](reading.md), and how the file is built and how an entry is revoked are in [build.md](build.md).

You need `gh`, `python3`, `sha256sum` and `cosign`. The guide uses the commands of the
[README](../README.md#verify-a-download) and of [reading.md](reading.md), plus one command of its own in step 3 to
list changes.

## Why there is time to review

A release adds entries. Each added entry has a `valid_from`: the `published_at` of the file plus four hours. Until
then no verifier accepts it. That gap is the notice period for review (see
[section 5 of reading.md](reading.md#5-when-an-entry-counts)).

## 1. Find the release and its start time

Releases are on the [releases page](https://github.com/nearai/golden-measurements/releases). Tags look like
`prod-YYYY-MM-DD` or `prod-YYYY-MM-DD.N`. To list them from the command line:

```
gh release list -R nearai/golden-measurements
```

The newest release is first. The one below it is the previous release. The release notes list what was added, but
they do not show when each entry takes effect. Read that from the file, with the command in step 3.

## 2. Download and verify both files

Download the new release and the one before it into two directories. The tags here are examples:

```
gh release download prod-2026-12-16.2 -R nearai/golden-measurements --dir new
gh release download prod-2026-12-16.1 -R nearai/golden-measurements --dir old
```

In each directory, run the checks from [section 3 of reading.md](reading.md#3-checking-that-the-file-is-genuine):

```
sha256sum -c SHA256SUMS
cosign verify-blob golden-measurements.json \
  --bundle golden-measurements.json.sigstore.json \
  --certificate-identity "https://github.com/nearai/golden-measurements/.github/workflows/publish.yml@refs/heads/main" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

If a check fails, stop and report it (see step 5).

## 3. List what changed

Run this in the directory that holds `old` and `new`. It needs only `python3`.

```
python3 - old/golden-measurements.json new/golden-measurements.json <<'PY'
import json, sys
old, new = (json.load(open(p)) for p in sys.argv[1:3])

def entries(doc):
    for name, digests in doc["images"].items():
        for digest, e in digests.items():
            yield f"images {name}@{digest}", e
    for table in ("compose_files", "os_images"):
        for key, e in doc[table].items():
            yield f"{table} {key}", e

def same(o, n):
    # Allowed: a new revoked_at, and shapes appended after the old ones.
    if "revoked_at" in o:
        return o == n
    n = {k: v for k, v in n.items() if k != "revoked_at"}
    if "shapes" in o:
        if n.get("shapes", [])[:len(o["shapes"])] != o["shapes"]:
            return False
        n = dict(n, shapes=o["shapes"])
    return n == o

before, after = dict(entries(old)), dict(entries(new))
print("published_at", new["published_at"])
for key in before:
    if key not in after:
        print("removed ", key)
    elif not same(before[key], after[key]):
        print("changed ", key)
for key, e in after.items():
    if key not in before:
        print("added   ", key, "valid_from", e["valid_from"], "revoked_at", e.get("revoked_at", "-"))
    else:
        if "revoked_at" in e and "revoked_at" not in before[key]:
            print("revoked ", key, "revoked_at", e["revoked_at"])
        for shape in e.get("shapes", [])[len(before[key].get("shapes", [])):]:
            print("shape   ", key, "valid_from", shape["valid_from"])
for value in new["keys"]["accepted_mr_kms"]:
    if value not in old["keys"]["accepted_mr_kms"]:
        print("mr_kms  ", value)
for value in old["keys"]["accepted_mr_kms"]:
    if value not in new["keys"]["accepted_mr_kms"]:
        print("mr_kms removed", value)
for field in ("kms_root_k256", "app_ids"):
    if new["keys"][field] != old["keys"][field]:
        print("keys    ", field, "changed")
PY
```

Each line is one change:

- `added`: a new entry in `images`, `compose_files` or `os_images`, with its `valid_from`. It should equal the
  `published_at` printed on the first line plus four hours.
- `revoked`: an existing entry that gained a `revoked_at`.
- `shape`: a new VM shape added to an existing OS image, with its own `valid_from`.
- `mr_kms`: a new accepted KMS measurement in `keys`.
- `removed`, `changed`, `mr_kms removed`: see below.
- `keys`: the KMS root key or the application ids changed. The file does not normally change them.

`removed`, `changed` and `mr_kms removed` should never appear, because the file is append-only (see "Append-only" in
[section 5 of reading.md](reading.md#5-when-an-entry-counts)). If one does, stop and report it (step 5).

## 4. Check each added entry against its source

- **Images.** Check the build provenance of each added built image, and compare the repository, workflow and commit
  with the entry. The command is in the answer to "What is `provenance_subject`, and how do I check an image's
  build provenance myself?" in [section 8 of reading.md](reading.md#8-questions-readers-ask). An `upstream` image has
  no provenance in the file. So check that the digest is one that its own project published, for example in that
  project's registry.
- **Compose files.** Fetch the file from the entry's `repo` at its `commit` and `path`, and hash it. The hash must
  equal the key of the entry. This is step 8 of
  [section 6.2 of reading.md](reading.md#62-each-inference-vm-model_attestations). Then look at the images the
  file names: each must have an entry. Look at what the compose file does, not only that it hashes correctly.
- **OS images and shapes.** Check that the `archive` URL exists. Where possible, recompute the boot measurements for
  the shape's `vm_config` with the tool and version named in `computed_with`. They must equal the shape's `mrtd` and
  `rtmr0` to `rtmr2`. See [section 4.3 of reading.md](reading.md#43-os_images) for what each field means.
- **Keys.** For a new `accepted_mr_kms` value, check that it is the measurement of a KMS you expect.

## 5. Raise a concern

Open an issue in this repository. Give:

- the release tag,
- the table and key of the entry (for example `images`, `nearaidev/x@sha256:...`),
- the evidence: the commands you ran and what they printed.

## 6. What happens next

The maintainers can revoke an entry that is disputed. They do it through a reviewed change to `inputs/prod.json`
and a run of the publish workflow (see "Revoking an entry" in [build.md](build.md#revoking-an-entry)). The run adds
a `revoked_at` to the entry in a new release. A revoked entry is never accepted from its `revoked_at` on. If the
time is not later than the entry's `valid_from`, it is never accepted at all.

A report does not pause the start of an entry by itself. The `valid_from` of an entry stays as published, and a
verifier accepts the entry from then on unless a newer file revokes it. A revocation only helps a verifier that
reads a file that contains it, so verifiers should use the newest release.

We do not promise a response time.
