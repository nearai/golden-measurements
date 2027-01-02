# Golden measurements: how the file is built

`schema_version: 1` is one JSON file with append-only maps of build and hardware facts (`images`, `compose_files`,
`os_images`, and optionally `apps` and `kms_roots`) and a `keys` block. This document describes how the file is built,
validated and released. How to use the file is in [reading.md](reading.md).

| Map | Key | Entry |
| --- | --- | --- |
| `images` | `name` then `sha256:<digest>` | `repo`, `commit`, `workflow` and `valid_from`; optional `build_env`, `reproducible`, `provenance_subject`, `revoked_at`. An upstream image has only `upstream: true` and `valid_from` (and optionally `revoked_at`). |
| `compose_files` | SHA-256 of the exact file bytes | `repo`, `commit`, `path`, `valid_from` |
| `os_images` | OS image hash | `id`, `kind`, `archive`, `computed_with`, `shapes[]` (`vm_config`, `mrtd`, `rtmr0` to `rtmr2`, optional `valid_from`), `valid_from`; optional `revoked_at` |
| `keys` | fixed fields | `kms_root_k256`, `accepted_mr_kms`, `app_ids` |
| `apps` | application id | `kind`, `platforms`, `kms_root`, `valid_from`; optional `revoked_at` |
| `kms_roots` | compressed secp256k1 public key | `id`, `ca_public_key`, `accepted_mr_kms`, `valid_from`; optional `revoked_at` |

Image names are lower case, without a Docker Hub host prefix (`docker.io/`, `index.docker.io/` or
`registry-1.docker.io/`, with or without `library/`) and without a tag. An image written with one of these prefixes
is therefore recognised under its plain name: `index.docker.io/nearaidev/x` is `nearaidev/x` and goes through the
checks of an image of ours.

## Acceptance rule

An entry is accepted when `valid_from <= now` and it has no `revoked_at` (or `now` is before it).
`valid_from` is a full RFC 3339 UTC time. For an entry added by a run it is `published_at` plus 4 hours; the
validator enforces this for every entry that is new against `--previous`. Entries carried over from the starting file
of the first release (see below) keep the date that file gives them.

A shape of an OS image entry that is part of the entry when it is first published has no `valid_from` of its own:
the entry's applies. A shape that a later file appends to an existing entry carries its own `valid_from`, again
`published_at` plus 4 hours of the file that adds it. A verifier accepts the registers and `vm_config` of such a
shape from that time on, and never before the entry's own `valid_from`. A shape is accepted only while its entry is
accepted, so the entry's `revoked_at` ends every shape of the entry.

## Append-only

A new file keeps every entry of the previous one unchanged. The allowed changes to an existing entry are adding
`revoked_at`, for an `os_images` entry appending shapes after the published ones, and for a `kms_roots` entry appending
`accepted_mr_kms` values after the published ones. The published shapes
stay in the same order with the same content, `id`, `kind`, `archive`, `computed_with` and `valid_from` do not
change, and every appended shape carries its own `valid_from` of `published_at` plus 4 hours. A published shape
cannot be removed, altered or reordered. An entry that has a `revoked_at` cannot gain shapes.
`scripts/validate.py --previous` enforces this, and also that `published_at` does not go back. `keys` has no
history: adding a value to `accepted_mr_kms` is allowed, any other change needs `--allow-keys-change` (accepted by
both `publish.py` and `validate.py`).

A published `apps` entry never changes apart from `revoked_at`. A published `kms_roots` entry keeps its `id`,
`ca_public_key` and `valid_from`, and the published `accepted_mr_kms` values stay in the same order. An entry that has
a `revoked_at` is not changed again. No `apps` or `kms_roots` entry is removed, and each new one is valid from
`published_at` plus 4 hours. `--allow-keys-change` does not affect these two tables.

`scripts/validate.py` also checks on every file that each `apps[*].kms_root` is a key of `kms_roots`, that no two
roots share a `ca_public_key`, and, when the file has `apps`, that `keys` agrees with the tables: each
`keys.app_ids.<kind>` is in `apps` with that kind, `keys.kms_root_k256` is in `kms_roots`, and every
`keys.accepted_mr_kms` value is in that root's `accepted_mr_kms`. The apps named in `keys` must belong to the root named
in `keys`, and neither they nor that root may have a `revoked_at`. A KMS root that gains a `revoked_at` gains no
`accepted_mr_kms` value in the same file, and a new `apps` entry cannot name a revoked root. A repeated member name in
the file, in `--previous` or in `--inputs` is an error, and a key or value that ends in a newline does not match any
pattern of the schema.

## How the file is built

`scripts/publish.py` reads `inputs/prod.json` and:

1. resolves each tracked image tag (`images[]`, `tag` is read from Docker Hub) to a digest and verifies its build
   provenance (`gh attestation verify`, owner `nearai`) against the allowed repository, workflow prefix and ref. The
   repository must also equal the configured `source`. A tracked image marked `optional` whose tag does not exist is
   skipped with a warning (no item of the shipped inputs is marked so); for any other image a missing tag is an
   error. An image entry may set `"provenance_subject": "containing_index"` for a tag that points at a platform
   image whose attestation sits on the multi-platform index listing it: when the digest has no attestation of its
   own, the one tagged index that lists it (confirmed in the registry) is verified instead and recorded as the
   entry's `provenance_subject`; none or several reject the image;
2. hashes every compose file whose path matches `compose_files.glob` (`prod/*.yaml`) in the repository
   `compose_files.repo`, at the head commit of the branch `compose_files.ref` when the run starts, as the raw bytes of
   the file. The glob is matched segment by segment, so `*` never matches a `/`: only files directly in `prod/` match,
   not files in a subfolder. The recorded `commit` is that head commit;
3. extracts every `image@sha256:<digest>` from those files, leaving out comments. A comment starts at a `#` that is
   the first character of the text or directly follows a space, a tab, a CR or an LF, and runs up to (not including)
   the next CR or LF, or the end of the text. A `#` directly after any other character (a letter, a digit,
   punctuation, a non-breaking space, a byte-order mark) does not start one. The compose file itself is still hashed
   and published as served. A `#` after a space or a tab counts as a comment start wherever it is, also inside a
   quoted string or a block scalar; a reference after it gets no entry and no provenance or tag check, and the file is
   covered by its hash. A run prints a `warning:` line for each compose file that has such references, and does not
   fail. [reading.md](reading.md) section 4.1 gives verifiers the same rule, for listed compose files only. An image
   written as `${VAR:-image@sha256:<digest>}` or `${VAR-image@sha256:<digest>}` is the default's image. An image whose
   name has a tracked item is verified exactly like that item's tag digest, by the item's own rules only. Any other
   `nearaidev/*` image needs provenance from the `compose_images.allowed` rules, and other images are written as
   `upstream: true`. The `upstream` list of the inputs (`{"name": ..., "digest": ...}`) adds upstream digests
   explicitly; list there each upstream image that a CVM's boot compose uses and that no compose file of the
   repository names;
4. adds the OS images, keys, applications and KMS roots from the inputs (a `note` is not published);
5. merges the result into the previous file, then sets `revoked_at` on the entries named in `revoked` (see
   "Revoking an entry"). A digest already present in the previous file is not looked at again.
   An OS image hash already present keeps its entry as published; each shape of the inputs that the entry does not
   have yet (compared without the shape's own `valid_from`) is appended in inputs order with its own `valid_from`.
   An entry that has a `revoked_at` gains no shape, including a shape that the same run would have added; the run
   prints a warning.
   A published shape that the inputs no longer list stays. When `id`, `kind`, `archive` or `computed_with` of the
   inputs differ from the published entry, the published values are kept and a warning is printed.
   A KMS root or application that the previous file does not have is added with its `valid_from`. A published `apps`
   entry whose `kind`, `platforms` (in any order) or `kms_root` differ in the inputs makes the run fail, and so does a
   published KMS root whose `id` or `ca_public_key` differ. `accepted_mr_kms` values that a published root does not
   have yet are appended, after revocations; a root that has a `revoked_at` gains none, and the run prints a warning.
   Entries and values that the inputs no longer list stay.

### Inputs

| Key | Content |
| --- | --- |
| `environment`, `signing` | Copied into the file. |
| `images` | Tracked images, one item per image name: `name`, `tag`, `source`, `allowed`, optional `build_env`, `reproducible`, `provenance_subject`, `optional`. |
| `compose_images` | `allowed`: the provenance rules for other `nearaidev/*` images found in compose files. |
| `image_tags` | `not_production`: tag patterns that do not count for the tag check. |
| `upstream` | Optional. Upstream images listed by hand: exactly `name` and `digest`. A name with a `nearaidev` path segment, or the name of a tracked image, is refused: such an image must come through a tracked item or a compose file, where its provenance is checked. |
| `compose_files` | `repo`, `ref` and `glob` of the compose files to hash and read. |
| `os_images` | OS images: `hash`, `id`, `kind`, `archive`, `computed_with` and `shapes`. A `note` is not published. An entry whose hash is already published is kept as published and only gains the shapes it does not have yet, none if it has a `revoked_at` (step 5). |
| `keys` | `kms_root_k256`, `app_ids` and `accepted_mr_kms`. Against a previous file, `kms_root_k256` and `app_ids` must equal the published ones, and new `accepted_mr_kms` values are appended to the published list. Any other change fails unless `publish.py` is run with `--allow-keys-change`, which then publishes `keys` as given. The Publish workflow does not pass that option. |
| `kms_roots` | Optional. KMS roots: `k256`, `id` (`kms:<name>`), `ca_public_key` and `accepted_mr_kms` (can be empty). A `note` is not published. |
| `apps` | Optional, needs `kms_roots`. Applications: `app_id`, `kind`, `platforms` and `kms_root` (a `k256` listed in `kms_roots` or already published). A `note` is not published. When applications are listed, `keys` must agree with them and with `kms_roots`. |
| `revoked` | Optional list of entries to revoke (see "Revoking an entry"). |

### Tag check

Every `nearaidev/*` image entry that a run adds, and that is not upstream, must carry at least one production or
release tag on Docker Hub, or the run fails. The check applies to an entry reached through a tracked tag and to an
entry found in a compose file alike. A tag counts when it points at the digest directly, or lists it as a platform
image of its index; for an entry with a `provenance_subject`, a tag on the subject digest counts too. A tag does not
qualify when it matches a pattern of `image_tags.not_production` in `inputs/prod.json` (shell-style, matched against
the whole tag name). The shipped patterns are `staging`, `staging-*`, `latest`, `dev`, `dev-*`, `temp-*`, `feat-*`,
`test-*` and `*-test-*`. The key is required: inputs without it make the run fail. Upstream images and entries
already in the previous file are not checked, and the tags of a repository are listed once per run. If Docker Hub
cannot be read, the run fails. The error names the image, the digest, the tags found and where the digest came from.

### Revoking an entry

To stop accepting an entry, add an item to `revoked` in `inputs/prod.json` through a reviewed pull request, then run
the Publish workflow by hand, or wait for the daily run. Each item names one entry and a time
(`YYYY-MM-DDTHH:MM:SSZ`: ASCII digits, two-digit fields, upper-case `T` and `Z`, no fraction, no offset):

```
{"image": "nearaidev/x", "digest": "sha256:<64 hex>", "revoked_at": "2026-01-02T22:00:00Z"}
{"compose_file": "<sha256 of the file>", "revoked_at": "2026-01-02T22:00:00Z"}
{"os_image": "<hash key in os_images>", "revoked_at": "2026-01-02T22:00:00Z"}
{"app": "<application id>", "revoked_at": "2026-01-02T22:00:00Z"}
{"kms_root": "<key in kms_roots>", "revoked_at": "2026-01-02T22:00:00Z"}
```

The run adds `revoked_at` to that entry and changes nothing else of it. It fails when an item names an entry that is
not in the file being built, has another shape (none or several of `image`, `compose_file`, `os_image`, `app` and
`kms_root`, a missing
`digest`, a bad time, unknown keys), or names an entry twice with different times, or when the entry already has a
different `revoked_at`. An item for an entry that already has the same `revoked_at` changes nothing. An entry can be
revoked in the run that adds it. Revoking an `apps` or `kms_roots` entry does not change `keys`.

A new `revoked_at` must lie within 30 days of the run's `published_at`, before or after (`REVOCATION_WINDOW` in
`scripts/publish.py`); the run fails otherwise and names the item, the time and the allowed range. The window is not
checked for an entry that already has the same `revoked_at`, so an old item may stay in the list for years. A run
whose only change is a new `revoked_at` cuts a release.

Revocation cannot be undone or corrected: a published `revoked_at` stays, and removing the item later does not remove
it. A wrong time that passed the window cannot be fixed afterwards, so check the time before the pull request is
merged. The item may stay in the list. A run prints a `warning:` line when a compose file in the source still names an
image that has a `revoked_at`, or itself has one, also when that time is still in the future; it does not fail.

### No pins

The inputs hold no pinned image digests and no pinned compose file versions: an `images[]` item with a `digests` key
or a `compose_files` object with a `pinned` key makes the run fail. What a run lists follows from the tracked tags
and from the compose files at the head of the configured branch.

Every entry a run adds for an image name that has a tracked item in `inputs/prod.json` carries that item's
`build_env` and `reproducible`, whether the digest was found through the tag or a compose file.

The OS images (with the `vm_config` each set of registers was computed for) and keys in `inputs/prod.json` are the
values published so far.

## Running locally

```
python -m pip install --require-hashes --only-binary=:all: -r requirements.txt
GH_TOKEN=<token> python scripts/publish.py --inputs inputs/prod.json --output out/golden-measurements.json
python scripts/validate.py out/golden-measurements.json
# with a previous file:
python scripts/publish.py --inputs inputs/prod.json --previous prev.json --output out/golden-measurements.json
python scripts/validate.py out/golden-measurements.json --previous prev.json
```

`publish.py` exits 3 when nothing changed against the previous file (the output keeps its `published_at`).
It needs the `gh` command and a token that can read public attestations. Tests: `python -m unittest discover -s tests`.

## Updating Python dependencies

Edit `requirements.in` to change a direct dependency. Regenerate `requirements.txt` with uv and review the
versions and hashes. Use `--upgrade-package NAME` for a targeted update of a transitive dependency.

```
uv pip compile --python-version 3.12 --universal --generate-hashes --only-binary :all: --no-annotate requirements.in -o requirements.txt
```

Run the install and test commands above in a fresh Python 3.12 environment before committing the changes.

## Workflows

- `.github/workflows/publish.yml` creates the releases (below).
- `.github/workflows/dry-run.yml` is a manual run that builds and validates the file without a previous file and
  uploads it as a workflow artifact (`golden-measurements-dry-run`). It signs nothing and creates no release.
- `.github/workflows/validate.yml` runs the unit tests on every pull request and on every push to `main`.

## Releases

`publish.yml` runs daily at 22:00 UTC and on manual dispatch (a reason is required), and only from `main`. It does
nothing unless the repository variable `GOLDEN_RELEASES` is `true`; unset, every run is skipped. A run finds the
previous release (the highest `prod-*` tag among all published releases, by date and then numeric suffix)
and verifies its signature with cosign. A read-only job installs the locked dependencies, builds and validates the
file and prepares the release notes. When the content changes, a separate job checks the file's SHA-256 digest
against the build output and checks that the previous release tag is unchanged before signing and publishing.
If another release has appeared, rerun the full workflow to build against it.

The release notes give the number of added entries per map and then list each added entry, sorted: images as
`name@sha256:<digest>` with `commit <40-hex>` or `upstream`, compose files as `path sha256:<hash> commit <40-hex>`,
OS images as `id <hash>`. A list "OS image shapes" follows with one line per shape appended to an OS image entry
that already existed, as `id <hash> vcpus <n> memory_bytes <n> gpus <n>`. A list "Apps" gives each added application as
`<app id> <kind> <platforms>`, a list "KMS roots" each added root as `id <key>`, and a list "KMS measurements" each
value appended to a published root as `id <value>`. A list "Revoked" gives each entry that
has a `revoked_at` now and had none in the previous file, whether or not the entry is new in this release, as its path
in the file (for example `images[name][sha256:<digest>]`) and the time.

The release tag is `prod-YYYY-MM-DD`, or `prod-YYYY-MM-DD.N` for a further release on the same day, and points at
the `main` commit that was run. Only tags of this form are used to find the previous release. A tag name that an
earlier release used can never be reused, even after that release is deleted, and such a name is not in the release
list; when creation is refused for that reason, the run takes the next name of the day and tries again, making at
most five attempts in total, and any other failure ends the run.

A release carries `golden-measurements.json`, its Sigstore bundle `golden-measurements.json.sigstore.json` and
`SHA256SUMS`. The cosign bundle is the signature of every release. A build provenance attestation
(`actions/attest-build-provenance`) is also produced when the repository is public; in a private repository that
step is skipped.

The failure alert posts to a chat webhook only when the secret `GOLDEN_SLACK_WEBHOOK_URL` is set. Without it the
alert step prints a note and the failure is visible only in the Actions run.

### First release

The first release was built from a starting file that has since been removed from the repository. That file had the
same form as a release file, and the first release kept every entry it listed, with the dates it gave them. Later
releases take their previous file from the latest signed release.

## Verifying a download

Run in the directory holding the downloaded assets:

```
sha256sum -c SHA256SUMS
cosign verify-blob golden-measurements.json \
  --bundle golden-measurements.json.sigstore.json \
  --certificate-identity "https://github.com/nearai/golden-measurements/.github/workflows/publish.yml@refs/heads/main" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The identity must equal the `signing.certificate_identity` field of the file. For a release published while the
repository is public, `gh attestation verify golden-measurements.json --repo nearai/golden-measurements
--signer-workflow nearai/golden-measurements/.github/workflows/publish.yml` also applies.

Select releases whose tag starts with `prod-`.

## Operating notes

- Do not delete a published release. The next run finds its previous file from the list of published releases and
  verifies it with cosign, so that release is the append-only baseline. Its tag name can never be reused. If the
  newest release is deleted, the next run uses the next older release, or starts from nothing when
  none is left, and the new file then no longer contains the entries of the deleted release.
- The signing identity in `inputs/prod.json` names this repository and `publish.yml` on `main`. A file signed under
  another identity is not accepted as a previous file.

## Notes for verifiers

- A CVM's attestation reports its VM shape with other key names than `vm_config` in this file: `cpu_count` is
  `vcpus`, `memory_size` is `memory_bytes`, `qemu_version` is `qemu`, `num_gpus` is `gpus` and `num_nvswitches` is
  `nvswitches`. `pci_hole64_size`, `hotplug_off`, `hugepages` and `ovmf_variant` have the same names. Other keys of
  the report's `vm_config` (`spec_version`, `host_share_mode`, `image`) are not part of a shape.
- A shape appended to an OS image entry after its first publication has its own `valid_from`; use it for that shape
  (see "Acceptance rule").
- The boot compose in an attestation can write an image as `${VAR:-name@sha256:<digest>}`. The image to look up is
  the default value, normalised like any other name.
- For the KMS identity a report exposes and how to compare it with the file, see [reading.md](reading.md)
  section 6.1 step 4.
