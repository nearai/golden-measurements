# How to read the golden measurements file

This guide is for an engineer who builds a verifier. You have the golden measurements file and an attestation
report from a confidential VM, and you want to decide whether that VM runs approved code. The guide explains what
the file contains, how to check that you have the right file, and how to use it together with a report.

A confidential VM here is a virtual machine whose memory is protected by Intel TDX or AMD SEV-SNP (hardware
features that isolate a VM from its host) and which can produce a signed attestation report about what it booted
and what it runs.

## 1. What the file is

The file is a signed list of what production is allowed to run. It lists container images (by digest), compose
files (by the SHA-256 of their bytes), operating system images with the boot measurements each one produces, and
some key material. It is published as a GitHub release asset named `golden-measurements.json`.

The file is append-only. A newer file contains every entry of an older one. Entries are added and can be marked
revoked, and are otherwise not changed (see section 5).

The file states build and hardware facts only. It does not contain the Intel TDX quote or TCB (trusted computing
base) policy, NVIDIA GPU attestation policy, model weights, deployment details, host names or the list of which
VM runs what. Those checks belong to the verifier (see the end of section 6).

## 2. Getting the file

Releases have tags that start with `prod-`. A tag is `prod-YYYY-MM-DD`, or
`prod-YYYY-MM-DD.N` for a further release on the same day. To find the newest release:

1. Keep only tags that start with `prod-` and match that pattern exactly.
2. Sort by the date in the tag.
3. For equal dates, sort by the number after the dot. A tag without a dot sorts before `.1`.

For example, `prod-2026-12-11.5` is newer than `prod-2026-12-11.4`, and both are newer than
`prod-2026-12-10`.

Each release has three assets:

| Asset | Content |
| --- | --- |
| `golden-measurements.json` | The file. |
| `golden-measurements.json.sigstore.json` | The Sigstore bundle: the signature of the file, with its certificate and transparency log proof. |
| `SHA256SUMS` | The SHA-256 of `golden-measurements.json`, in the format `sha256sum -c` reads. |

Every release is also marked as the repository's "latest" release, so the latest release is the newest one.

## 3. Checking that the file is genuine

Run these commands in the directory that holds the three assets:

```
sha256sum -c SHA256SUMS
cosign verify-blob golden-measurements.json \
  --bundle golden-measurements.json.sigstore.json \
  --certificate-identity "https://github.com/nearai/golden-measurements/.github/workflows/publish.yml@refs/heads/main" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The certificate identity must equal the `signing.certificate_identity` field of the file, and the issuer must equal
`signing.oidc_issuer`.

What a pass means:

- `sha256sum -c` passes: the file you hold is the file whose checksum the release lists.
- `cosign verify-blob` passes: the bytes were signed with a short-lived certificate that carries the named workflow
  identity (`publish.yml` on the `main` branch of `nearai/golden-measurements`) and the named OIDC issuer, and the
  signature is recorded in the Sigstore transparency log. The file was therefore produced by that workflow run.

A pass does not say that every entry is correct for your purposes. It says where the file came from. The checks in
section 6 and the questions in section 8 cover the rest.

A build provenance attestation for the file exists only for releases that were published while the repository is
public. For such a release you can also run:

```
gh attestation verify golden-measurements.json --repo nearai/golden-measurements \
  --signer-workflow nearai/golden-measurements/.github/workflows/publish.yml
```

For a release published before that, this command finds nothing. The signature check above applies to every
release.

## 4. Layout

The file is one JSON object with sorted keys. The examples in this guide are taken from
the release `prod-2026-12-14`. Example of the top level (maps shortened):

```json
{
  "environment": "prod",
  "published_at": "2026-12-14T20:21:13Z",
  "schema_version": 1,
  "signing": {
    "certificate_identity": "https://github.com/nearai/golden-measurements/.github/workflows/publish.yml@refs/heads/main",
    "oidc_issuer": "https://token.actions.githubusercontent.com"
  },
  "images": { "...": "..." },
  "compose_files": { "...": "..." },
  "os_images": { "...": "..." },
  "keys": { "...": "..." }
}
```

| Field | Type | Meaning |
| --- | --- | --- |
| `schema_version` | integer | Always `1` in this format. |
| `environment` | string | The environment the file describes, here `prod`. |
| `published_at` | string | The UTC time (RFC 3339, `YYYY-MM-DDTHH:MM:SSZ`) at which this file was produced. It never goes back from one file to the next. |
| `signing` | object | Who signs the file. |
| `signing.certificate_identity` | string | The workflow identity that must appear in the signing certificate (section 3). |
| `signing.oidc_issuer` | string | The identity provider that must have issued the signing certificate. |
| `images` | object | Container images, keyed by name and then digest (section 4.1). |
| `compose_files` | object | Compose files, keyed by SHA-256 (section 4.2). |
| `os_images` | object | Operating system images, keyed by OS image hash (section 4.3). |
| `keys` | object | Key material (section 4.4). |
| `apps` | object | Optional. Applications, keyed by application id (section 4.5). A file that has `apps` also has `kms_roots`. |
| `kms_roots` | object | Optional. Roots of the key management service, keyed by public key (section 4.6). |

All times in the file are UTC and use the form `YYYY-MM-DDTHH:MM:SSZ`.

Within `schema_version` 1, members and tables can be added. A reader ignores the members it does not know.

### 4.1 `images`

`images` maps an image name to an object, which maps a digest (`sha256:` followed by 64 hex characters) to an
entry. One name can have many digests, and all of them can be valid at the same time.

Image names are normalised: lower case, no Docker Hub host prefix (`docker.io/`, `index.docker.io/` or `registry-1.docker.io/`, with or
without `library/`), and no tag. Two examples:

- `docker.io/library/nginx:1.27@sha256:<digest>` is looked up as `images["nginx"]["sha256:<digest>"]`.
- `${OTELCOL_IMAGE:-docker.io/NearAIdev/compose-manager-otelcol:prod@sha256:<digest>}` is a variable with a default
  value. The image is the default value. It is looked up as
  `images["nearaidev/compose-manager-otelcol"]["sha256:<digest>"]`.

For a compose file whose SHA-256 is listed in `compose_files` (section 6.2 step 9), leave out comments before you
extract references. A comment starts at a `#` that is the first character of the text or directly follows a space, a
tab, a CR or an LF, and runs up to (not including) the next CR or LF, or the end of the text. Apply exactly this text
rule, not the idea of a comment of a YAML parser: the builder of this file reads compose files in this way, so a
reference that is only in a comment has no entry.

For any other compose text, in particular the boot compose of section 6.1 step 3 and section 6.2 step 3, extract
references from the whole text, comments included. That text is not approved by its hash, so nothing in it may be
skipped.

- Nothing else is a comment. A `#` directly after any other character (a letter, a digit, punctuation, a
  non-breaking space, a byte-order mark) does not start one.
- Known limit: a `#` after a space or a tab counts as a comment start wherever it is, also inside a quoted string or a
  block scalar. A reference after it gets no `images` lookup and no check; the compose file is covered by its SHA-256,
  as an image built inside the VM is (section 8). A verifier that wants the stricter reading can extract from the
  whole text of the listed file instead: it then also requires an entry for every reference in a comment, and rejects
  the file when one has none.

An entry for an image that is built from a `nearai` repository:

```json
"nearaidev/vllm-proxy-rs": {
  "sha256:9d2128e9c275ec6d672be49c8f2505aa9eaa4085840c9feacc0fff4f45c522ec": {
    "build_env": { "ENABLE_NV_ATTESTATION_SDK": "1" },
    "commit": "71ab6d13564af960efd860eee5af53e2d7fb8e3f",
    "repo": "https://github.com/nearai/inference-proxy",
    "valid_from": "2026-12-11T20:39:17Z",
    "workflow": ".github/workflows/build.yml@refs/heads/main"
  }
}
```

An entry for an image that a third party builds:

```json
"nginx": {
  "sha256:9e596d26590907ed433eb53c83c4016038025d4e004b15922786ba85c8957264": {
    "upstream": true,
    "valid_from": "2026-12-11T20:39:17Z"
  }
}
```

An entry has one of two shapes. A built image has `repo`, `commit`, `workflow` and `valid_from`, and may have the
other fields. An upstream image has `upstream` and `valid_from`, and may have `revoked_at`.

| Field | Type | Meaning |
| --- | --- | --- |
| `repo` | string | The GitHub repository that built the image, as a full `https://github.com/<owner>/<name>` URL. |
| `commit` | string | The full 40-hex commit of that repository that the image was built from. |
| `workflow` | string | The build workflow, as `<path>@<ref>`, for example `.github/workflows/build.yml@refs/heads/main`. The workflow file is in `repo`. |
| `valid_from` | string | The time from which the entry counts (section 5). Present in every entry. |
| `upstream` | boolean | Always `true` when present. Marks an image built by someone else (section 8). An upstream entry has no `repo`, `commit` or `workflow`. |
| `build_env` | object of strings | Build-time settings the image was built with, for example `ENABLE_NV_ATTESTATION_SDK` set to `"1"`. They are not visible from `commit` alone. Present only when the file records such settings. |
| `reproducible` | boolean | `false` when the image is not expected to rebuild to the same digest from `commit` (section 8). When the field is absent, the file says nothing about it. |
| `provenance_subject` | string | A digest (`sha256:` and 64 hex characters). Present when the build provenance of this image is attached to another digest, the multi-platform index that lists it, instead of to the entry's own digest (section 8). |
| `revoked_at` | string | The time from which the entry no longer counts. Absent in a normal entry. |

### 4.2 `compose_files`

A compose file is a Docker Compose YAML file that a VM can be told to start. `compose_files` maps the SHA-256 of
the exact bytes of such a file (64 hex characters) to an entry that says where the file comes from. Example:

```json
"a08263aadb1e47efa5e4c9750f87a6c8369ae2096fa7a1e50141a0b7f2347111": {
  "commit": "2306fdef0e5b83567bef91e253618056a1be6c40",
  "path": "prod/pack-small-models.yaml",
  "repo": "https://github.com/nearai/cvm-compose-files",
  "valid_from": "2026-12-11T20:39:17Z"
}
```

| Field | Type | Meaning |
| --- | --- | --- |
| `repo` | string | The GitHub repository that holds the file, as a full URL. |
| `commit` | string | The full 40-hex commit at which the file has exactly the hashed bytes. |
| `path` | string | The path of the file inside `repo`. |
| `valid_from` | string | The time from which the entry counts. |
| `revoked_at` | string | The time from which the entry no longer counts. Absent in a normal entry. |

The same `path` can appear under several hashes: each version of the file has its own entry.

### 4.3 `os_images`

An OS image is the guest operating system that a confidential VM boots. Its boot measurements depend on the OS
image and on the VM shape (CPU count, memory, GPUs and so on), so the file lists one set of measurements per
shape. `os_images` maps the OS image hash (64 hex characters; the VM's attestation reports it as `os_image_hash`)
to an entry. Example, shortened to one shape:

```json
"3bb7d262416f47db06855d7b7cf7d380538747206014b3c0adcddfef9b7c4ef2": {
  "archive": "https://github.com/nearai/dstack-images/releases/download/os-image-mr/mr_3bb7d262416f47db06855d7b7cf7d380538747206014b3c0adcddfef9b7c4ef2.tar.gz",
  "computed_with": "dstack-mr v0.5.11",
  "id": "os:dstack-nvidia-0.5.15",
  "kind": "inference",
  "shapes": [
    {
      "mrtd": "e107136c99ae1745ab299e9462927890b7b1c984d5ef53fa5830584ad4246db663fdf96563b913e9e2471906b26f7aae",
      "rtmr0": "bc122d143ab768565ba5c3774ff5f03a63c89a4df7c1f5ea38d3bd173409d14f8cbdcc36d40e703cccb996a9d9687590",
      "rtmr1": "786417fa26b5d90d1289025506055e511ff09fd608f4727bb3cf159279a52af23117b6248024d0b186aceabebf6f86ec",
      "rtmr2": "41800152afda682372d33b484e357002e2b179f64b7882e0f0529ad2373ad93898a3b4d3ffb9a433f406b986d4f4f291",
      "vm_config": {
        "gpus": 8,
        "hotplug_off": true,
        "hugepages": false,
        "memory_bytes": 2199023255552,
        "nvswitches": 4,
        "ovmf_variant": "pre202505",
        "pci_hole64_size": 1125899906842624,
        "qemu": "9.2.1",
        "vcpus": 64
      }
    }
  ],
  "valid_from": "2026-12-11T20:39:17Z"
}
```

| Field | Type | Meaning |
| --- | --- | --- |
| `id` | string | A readable name of the OS image, `os:` followed by a name and version. |
| `kind` | string | `cloud_api` for the API gateway VM, or `inference` for a VM that serves a model. A VM of one kind must run an OS image of that kind. |
| `archive` | string | An `https://` URL of the archive published for this OS image. |
| `computed_with` | string | The tool and version that computed the measurements. |
| `shapes` | array | One item per VM shape the OS image is approved for. At least one. |
| `valid_from` | string | The time from which the entry counts. |
| `revoked_at` | string | The time from which the entry no longer counts. It ends every shape of the entry. |

Each item of `shapes` represents either an Intel TDX shape (`mrtd`, `rtmr0`, `rtmr1`, `rtmr2`) or an AMD SEV-SNP
shape (`measurement`):

| Field | Type | Meaning |
| --- | --- | --- |
| `mrtd` | string | Intel TDX only. 96 hex characters. The expected value of the `mrtd` register, the TDX measurement of the initial VM contents. |
| `rtmr0` | string | Intel TDX only. 96 hex characters. The expected value of the runtime measurement register RTMR0. |
| `rtmr1` | string | Intel TDX only. 96 hex characters. The expected value of the runtime measurement register RTMR1. |
| `rtmr2` | string | Intel TDX only. 96 hex characters. The expected value of the runtime measurement register RTMR2. |
| `measurement` | string | AMD SEV-SNP only. 96 hex characters. The expected 48-byte SEV-SNP launch digest (`MEASUREMENT`). |
| `vm_config` | object | The VM shape the measurements were computed for. Optional in the schema, present in every item of the newest release. |
| `valid_from` | string | Optional. Present only on a shape that was added after the entry was first published; see section 5. |

The keys of `vm_config`:

| Key | Type | Meaning |
| --- | --- | --- |
| `vcpus` | integer | Number of virtual CPUs. Required. |
| `memory_bytes` | integer | VM memory in bytes. Required. |
| `qemu` | string | Version of the QEMU hypervisor that runs the VM. Required. |
| `gpus` | integer | Number of GPUs, as the VM's configuration reports it. `0` for the API gateway VM. A VM whose NVLink switches are attached as GPU devices counts them here. Required. |
| `nvswitches` | integer | Number of NVLink switches, as the VM's configuration reports it. `0` for a VM whose switches are attached as GPU devices and counted under `gpus`. Optional. |
| `pci_hole64_size` | integer | Size of the 64-bit PCI address window, in bytes. Optional. |
| `hotplug_off` | boolean | Whether PCI hot-plug is off. Optional. |
| `hugepages` | boolean | Whether huge pages back the VM memory. Optional. |
| `ovmf_variant` | string | The firmware (OVMF) variant. Optional. |
| `vcpu_type` | string | AMD SEV-SNP virtual CPU model (for example `EPYC-v4`) used to compute VMSA pages. Optional. |
| `guest_features` | integer | AMD SEV-SNP `SEV_FEATURES` bitmask committed in the VMSA (for example `1` for `SNPActive`). Optional. |

`rtmr3` is not in the file. It depends on the application that runs in the VM, and a verifier checks it by
replaying the event log (section 6).

### 4.4 `keys`

`keys` has fixed fields. It has no history; see section 5.

`keys` is kept for readers that predate the `apps` and `kms_roots` tables. It describes only the first KMS root and
its two application ids. A reader that finds `apps` uses `apps` and `kms_roots` and does not use `keys`. A reader that
finds no `apps` uses `keys`, also when the file has `kms_roots`.

In every published file that has `apps`, `keys` agrees with the tables. The validation of each file enforces these
rules: each `keys.app_ids.<kind>` is in `apps` with that kind, is not revoked, and names the root in
`keys.kms_root_k256` as its `kms_root`; `keys.kms_root_k256` is in `kms_roots` and is not revoked; and every value of
`keys.accepted_mr_kms` is in that root's `accepted_mr_kms`.

```json
"keys": {
  "accepted_mr_kms": [
    "22a6652c0ce74e50b549c0f9c21d53c5861598ec4d58cf3286d158104923bc56",
    "6a64e679539b4cd3588fd7f9434974d95b176d607df6e43ddc432aeb3ca6009e"
  ],
  "app_ids": {
    "cloud_api": "f550fdfb4eb8ad787c1bcd423f091cbb4a4431ae",
    "inference": "2c0a0c96cb6dbd659bf1446e2f3fce58172ff91b"
  },
  "kms_root_k256": "03612c94fef097909fdf3e1a3fc427e79943383f916490211d2fb76d80cb97948f"
}
```

| Field | Type | Meaning |
| --- | --- | --- |
| `kms_root_k256` | string | The root public key of the key management service (KMS), a compressed secp256k1 point in hex. The reports described in section 6 carry no field that this guide can compare it with, so the guide gives no lookup for it. |
| `accepted_mr_kms` | array of strings | The measurements of the KMS (the program that releases keys to VMs) that production accepts. A VM's report shows the KMS measurement it booted with. |
| `app_ids` | object | The application identifiers. |
| `app_ids.cloud_api` | string | The application id of the API gateway VM. |
| `app_ids.inference` | string | The application id of the inference VMs. |

### 4.5 `apps`

A VM runs as an application, and its attestation report names the application id. `apps` maps an application id (40
hex characters) to an entry. The `valid_from` times are shown as `...`:

```json
"apps": {
  "284c9a1e083a2e66f8472366e34e0d19b79b5ddd": {
    "kind": "inference",
    "kms_root": "038634ac5ade03a57a106f6b7872e9f25491f459a527af189f108d4fdf0cd55868",
    "platforms": ["snp"],
    "valid_from": "..."
  },
  "2c0a0c96cb6dbd659bf1446e2f3fce58172ff91b": {
    "kind": "inference",
    "kms_root": "03612c94fef097909fdf3e1a3fc427e79943383f916490211d2fb76d80cb97948f",
    "platforms": ["tdx"],
    "valid_from": "..."
  },
  "deac5ce6f5418a5e563a1a1a607708632de57060": {
    "kind": "inference",
    "kms_root": "038634ac5ade03a57a106f6b7872e9f25491f459a527af189f108d4fdf0cd55868",
    "platforms": ["snp"],
    "valid_from": "..."
  },
  "f550fdfb4eb8ad787c1bcd423f091cbb4a4431ae": {
    "kind": "cloud_api",
    "kms_root": "03612c94fef097909fdf3e1a3fc427e79943383f916490211d2fb76d80cb97948f",
    "platforms": ["tdx"],
    "valid_from": "..."
  }
}
```

| Field | Type | Meaning |
| --- | --- | --- |
| `kind` | string | `cloud_api` for the API gateway VM, or `inference` for a VM that serves a model. |
| `platforms` | array of strings | The TEE kinds the application runs on: `tdx` (Intel TDX), `snp` (AMD SEV-SNP) or both. At least one. |
| `kms_root` | string | The key in `kms_roots` of the KMS root that the application belongs to. |
| `valid_from` | string | The time from which the entry counts. |
| `revoked_at` | string | The time from which the entry no longer counts. Absent in a normal entry. |

### 4.6 `kms_roots`

The key management service (KMS) releases keys to VMs. `kms_roots` maps the root public key of a KMS, a compressed
secp256k1 point in hex (66 characters), to an entry. The `valid_from` times are shown as `...`:

```json
"kms_roots": {
  "03612c94fef097909fdf3e1a3fc427e79943383f916490211d2fb76d80cb97948f": {
    "accepted_mr_kms": [
      "22a6652c0ce74e50b549c0f9c21d53c5861598ec4d58cf3286d158104923bc56",
      "6a64e679539b4cd3588fd7f9434974d95b176d607df6e43ddc432aeb3ca6009e"
    ],
    "ca_public_key": "3059301306072a8648ce3d020106082a8648ce3d03010703420004394aaed2c745e6a457cb835f7f47423f57ff3ead71b92abff6bdc14d905b319f2e13961b42c50740dae4498d9c51dd7a2e227660c9e5c504083cda06b6c11682",
    "id": "kms:dstack-0.5",
    "valid_from": "..."
  },
  "038634ac5ade03a57a106f6b7872e9f25491f459a527af189f108d4fdf0cd55868": {
    "accepted_mr_kms": [],
    "ca_public_key": "3059301306072a8648ce3d020106082a8648ce3d03010703420004680390d606a2267bc028d23228ca28d90a06460e62ab62632ff49cd9da2c21e37fa8c26a4706da10e02ddc234768d6b3d8bb410b24e62468d45adee4159bc5b1",
    "id": "kms:dstack-0.6",
    "valid_from": "..."
  }
}
```

The map key is an identifier. No field of an attestation report carries it, so a verifier cannot compare it with a
report. The value that a verifier compares with a report is `ca_public_key`.

| Field | Type | Meaning |
| --- | --- | --- |
| `id` | string | A readable name of the KMS root, `kms:` followed by a name. |
| `ca_public_key` | string | The CA public key of the root as reports name it: hex of the DER SubjectPublicKeyInfo. |
| `accepted_mr_kms` | array of strings | The measurements of the KMS that are accepted under this root. It can be empty. |
| `valid_from` | string | The time from which the entry counts. |
| `revoked_at` | string | The time from which the entry no longer counts. Absent in a normal entry. |

## 5. When an entry counts

An entry in `images`, `compose_files`, `os_images`, `apps` or `kms_roots` is accepted at time `now` when both
conditions hold:

1. `valid_from <= now`.
2. The entry has no `revoked_at`, or `now` is before its `revoked_at`.

Compare the times as UTC times. Use a trustworthy clock.

**The four hours.** For an entry that a release adds, `valid_from` is the release's `published_at` plus four hours.
The gap is a notice period. A new value is public for four hours before any verifier accepts it, so people who run
verifiers or deploy systems see it before it counts. The first file of the series carries the entries of its starting file
with the dates that file gives them.

**Shapes added later.** A shape that is part of an OS image entry when the entry is first published has no
`valid_from` of its own; the entry's applies. A later release can append a shape to an existing OS image entry. That
shape carries its own `valid_from`, again the later release's `published_at` plus four hours. Accept the registers
and `vm_config` of such a shape from its own `valid_from` on, and never before the entry's `valid_from`. A shape is
accepted only while its entry is accepted, so the entry's `revoked_at` ends all of its shapes. In the release `prod-2026-12-14`, the OS image `os:dstack-nvidia-0.5.12` has a second shape that begins like this:

```json
{
  "mrtd": "df4d77c857de652bd0fafa343a2026b51071ee03773d076d283abf1a7d36ff91ffa279ee4a617ac664f7e2a2c8d5891b",
  "valid_from": "2026-12-12T01:24:20Z",
  "vm_config": { "gpus": 1, "vcpus": 12 }
}
```

(Its `rtmr0` to `rtmr2` and other `vm_config` keys are left out here.)

**Append-only.** In a new file, every entry of the previous file is still there and unchanged, with three exceptions:
an entry can gain a `revoked_at`, an OS image entry can gain shapes at the end of `shapes`, and a `kms_roots` entry
can gain values at the end of `accepted_mr_kms` (an entry that already has a `revoked_at` cannot gain shapes or
values). Published shapes and values keep their order and content. A published `apps` entry keeps its `kind`,
`platforms` and `kms_root`. In `keys`, values can be added to `accepted_mr_kms`. Nothing else changes. A value added
to `accepted_mr_kms` has no `valid_from` of its own. A `revoked_at` in `apps` or `kms_roots` does not change `keys`,
so a reader that uses only `keys` does not see it. What this means when you read:

- Several digests of the same image are valid at the same time. Production can run an older digest on one VM while a
  newer one runs on another. The file does not say which one is "current".
- Nothing is deleted. To stop accepting something, a later file marks its entry with `revoked_at`.
- A file that you cached earlier is a subset of a newer file. It accepts nothing that the newer file lacks. But it
  does not carry later `revoked_at` marks. Fetch the newest release before a decision that matters, and re-check
  the cached file's signature when you use it.

## 6. Checking a confidential VM, step by step

The attestation report comes from the public API path `/v1/attestation/report`, which takes a `model` query
parameter (the model identifier) and a `nonce` query parameter (a random value you choose, which the VM binds into
its evidence). The response has these parts that matter here:

- `gateway_attestation`: the evidence of the API gateway VM.
- `model_attestations[]`: one item per inference VM that serves the model.

Some fields are JSON that is stored inside a JSON string. Parse them again before you read them:
`info.vm_config`, `info.tcb_info.app_compose`, and `info.key_provider_info`. On AMD SEV-SNP, the `mr_config` member of
`info.vm_config` is also a JSON string. In an inference item,
`compose_manager_attestation.vm_config` and `compose_manager_attestation.event_log` are strings too.

Names in the report and in the file differ for the VM shape. Map the keys of the report's `vm_config` to the keys of
the file's `vm_config` like this:

| Key in the report's `vm_config` | Key in the file's `vm_config` |
| --- | --- |
| `cpu_count` | `vcpus` |
| `memory_size` | `memory_bytes` |
| `qemu_version` | `qemu` |
| `num_gpus` | `gpus` |
| `num_nvswitches` | `nvswitches` |
| `pci_hole64_size`, `hotplug_off`, `hugepages`, `ovmf_variant` | same name |

The report's `vm_config` also has `os_image_hash`, `image`, `host_share_mode` and `spec_version`. They are not part
of a shape in the file.

A lookup "passes" below when the entry exists and is accepted at `now` (section 5). Do each check against the
newest release.

### 6.1 The API gateway VM (`gateway_attestation`)

Every field below is under `gateway_attestation.info`, written here as `info`.

1. **OS image.** Read `info.os_image_hash`. Look up `os_images[os_image_hash]`. The entry must exist, be accepted,
   and have `kind` equal to `cloud_api`.
2. **Registers and VM shape.** Read `info.tcb_info.mrtd`, `info.tcb_info.rtmr0`, `info.tcb_info.rtmr1` and
   `info.tcb_info.rtmr2`. Parse `info.vm_config` and map its keys as in the table above. Find one item in the
   entry's `shapes[]` where all four registers are equal and where every key of the item's `vm_config` equals the
   mapped value from the report. If the item has its own `valid_from`, it must be in the past too. If no item
   matches, the VM is not in the file.
3. **Boot compose.** `info.tcb_info.app_compose` is a JSON string. Its `docker_compose_file` field is the compose
   text that the VM started with. (`sha256` of the `app_compose` string equals `info.compose_hash`.) Extract every
   `image@sha256:<digest>` from the whole text of `docker_compose_file`, comments included (section 4.1), normalise
   each name, and look up `images[name][digest]`. Every image must be found and accepted.
4. **Keys.** The role of this VM is `cloud_api`. When the file has `apps`, use `apps` and `kms_roots` and not
   `keys`:
   - Find the TEE kind of the report. It is `snp` when the evidence is an AMD SEV-SNP report, which carries a launch
     `MEASUREMENT`, and `tdx` when the evidence is an Intel TDX quote, which carries `mrtd` and the RTMR registers.
   - Look up `apps[info.app_id]`. The entry must exist, be accepted, have `kind` equal to the role, and have the TEE
     kind of the report in `platforms`.
   - Look up `kms_roots[kms_root]`, with the `kms_root` of that entry. It must be accepted at `now` (section 5). An
     application whose KMS root is not yet valid or is revoked fails this step.
   - On Intel TDX, find the event with `event` equal to `key-provider` in `info.tcb_info.event_log`. Its
     `event_payload` is hex of a JSON object with `name` and `id`. `id` must equal the root's `ca_public_key`. When
     the root's `accepted_mr_kms` is not empty, find the event `mr-kms` too. Its `event_payload` is the KMS
     measurement, and it must be in `accepted_mr_kms`.
   - On AMD SEV-SNP, the application id is the `app_id` of the `mr_config` document (`info.vm_config.mr_config`) that
     the report's `HOST_DATA` binds. Check that binding, and use that id in the first lookup. An SEV-SNP report has no
     event log, so `accepted_mr_kms` and the `mr-kms` event do not apply; the `accepted_mr_kms` of such a root can be
     empty. When the document has a `key_provider_id`, it must equal the root's `ca_public_key`. When it has none, the
     report does not identify its KMS root and this check cannot be made: the result is "not available". "Not
     available" is not a pass. The checks of the application id, `kind` and `platforms` still decide whether this
     step passes. A caller that requires a verified KMS root treats "not available" as a failure.

   When the file has no `apps`, also when it has `kms_roots`, compare `info.app_id` with `keys.app_ids.cloud_api`. Find
   the event `mr-kms` in `info.tcb_info.event_log`. Its `event_payload` must be in `keys.accepted_mr_kms`.

### 6.2 Each inference VM (`model_attestations[]`)

Repeat these steps for every item of `model_attestations`. Every field below is under that item, and `info` means
`model_attestations[i].info`.

1. **OS image.** As in 6.1 step 1, but `kind` must equal `inference`.
2. **Registers and VM shape.** As in 6.1 step 2. An inference VM usually has GPUs, so the shape has `gpus` of 1 or
   more, and often `nvswitches`.
3. **Boot compose.** As in 6.1 step 3, with `info.tcb_info.app_compose`. The boot compose starts the compose manager
   (the program in the VM that starts further compose files), and its sidecar containers.
4. **Keys.** As in 6.1 step 4, but the role is `inference` (without `apps`, compare with `keys.app_ids.inference`).
5. **Compose manager image after a self-update.** In `compose_manager_attestation.actions`, an action named
   `compose_manager_started` has an `image` field (`name@sha256:<digest>`). Normalise and look it up in `images`.
6. **Running compose files.** `compose_manager_attestation.actions` is a list of actions the compose manager has
   performed. Each action has `timestamp`, `action`, and, depending on the action, `tag`, `commit`, `file`,
   `file_sha256`, `services`, `container` and `image`. Group the actions that have a `file` by that `file`. Order
   each group by `timestamp`. A file whose last `compose_up` or `compose_down` action is `compose_up` is running.
   A file whose last such action is `compose_down` is not running. Other action names, such as `compose_stage` and
   `docker_restart`, do not by themselves change this result.
7. **Compose file lookup.** For each running file, take the `file_sha256` of its last `compose_up` action. Look up
   `compose_files[file_sha256]`. The entry must exist and be accepted. Its `path` names the same file as the action's
   `file`. Its `commit` can differ from the action's `commit`: the same bytes can exist at several commits, and the
   entry records one of them.
8. **The file itself (optional).** Fetch the file from the entry's `repo` at `commit`, at `path`. For a GitHub
   repository this is `https://raw.githubusercontent.com/<owner>/<name>/<commit>/<path>`. Compute its SHA-256. It
   must equal `file_sha256`. This shows that the hash is the hash of the content of that public commit.
9. **Images of the compose file.** Extract every `image@sha256:<digest>` from the file of step 8 (or from the
   copy you trust), with comments left out (section 4.1), normalise the names, and look up each in `images`. Every
   image must be found and accepted.
   An image that the compose file builds inside the VM has no digest; see section 8.

### What the file does not answer

These checks stay with the verifier. The file has no lookup for them:

- **Intel TDX quote and TCB policy.** Verify the signature of `intel_quote` (and of
  `compose_manager_attestation.quote`) against Intel's certificate chain and collateral, and decide which TCB
  levels and security advisories you accept. The registers you compared above are only trustworthy after the quote
  is verified.
- **NVIDIA GPU attestation.** Verify `nvidia_payload` with NVIDIA's verification service or library.
- **Nonce and report data binding.** Check that the `nonce` you sent comes back (`request_nonce`) and that the
  quote's `report_data` binds it, together with the signing key or the hash of the compose manager actions
  (`compose_manager_attestation.actions_hash`). Check that both quotes of an inference item belong to the same VM.
  Check that `model_name` equals the model you asked for.
- **Event log replay.** Replay each `event_log` to the `rtmr3` register of its quote and compare. The `app_id`, the
  `key-provider` event, the `mr-kms` event, the `os-image-hash` event and the compose hash that you read in `info` are
  trusted only after this replay.
- **References inside a comment of a listed compose file.** By the rule of section 4.1 they are not looked up, so
  they have no `images` entry.
- **Whether the compose file serves the model you asked for**, and what its weights revisions are. The file pins
  the compose file's bytes, which include such settings, but this guide does not parse them.

## 7. A worked example

This example takes one report for an inference VM, requested through `/v1/attestation/report`, and checks the
VM against the release `prod-2026-12-14` (published at `2026-12-14T20:21:13Z`). It uses the steps of section 6.2.
Hashes and digests are shortened to 12 hex characters followed by `…`. The example runs at
`now = 2026-12-15T03:00:00Z`, which is later than every `valid_from` that the example uses.

1. **OS image.** `info.os_image_hash` is `3bb7d262416f…`. It is in `os_images` under `id` `os:dstack-nvidia-0.5.15`,
   `kind` `inference`, `valid_from` `2026-12-11T20:39:17Z`. Accepted.
2. **Shape.** The report's `vm_config` has `cpu_count` 64, `memory_size` 2199023255552, `qemu_version` `9.2.1`,
   `num_gpus` 8, `num_nvswitches` 4, `pci_hole64_size` 1125899906842624, `hotplug_off` true, `hugepages` false and
   `ovmf_variant` `pre202505`. This is a multi-GPU VM. The entry has one shape, `shapes[0]`, with the same
   `vm_config` values (`vcpus` 64, `gpus` 8, `nvswitches` 4, and so on). Its registers equal the report's
   `info.tcb_info` registers: `mrtd` `e107136c99ae…`, `rtmr0` `bc122d143ab7…`, `rtmr1` `786417fa26b5…`, `rtmr2`
   `41800152afda…`. The shape has no `valid_from` of its own, so the entry's applies. Match.
3. **Keys.** This file has no `apps`, so `keys` applies. `info.app_id` `2c0a0c96cb6d…` equals
   `keys.app_ids.inference`. The `mr-kms` event payload `22a6652c0ce7…` is the first value of `keys.accepted_mr_kms`.
   Match.
4. **Boot compose.** `sha256(app_compose)` equals `info.compose_hash` (`e4b83d924284…`). The `docker_compose_file`
   names four images with digests:

   | Image name | Digest | Entry in `images` | `valid_from` |
   | --- | --- | --- | --- |
   | `nearaidev/compose-manager` | `sha256:ae4332fdb0bf…` | built from commit `77abaec8bd68…` of `nearai/compose-manager` | `2026-12-11T23:32:00Z` |
   | `nearaidev/compose-manager-launcher` | `sha256:69055bd12da3…` | built from commit `77abaec8bd68…` of `nearai/compose-manager` | `2026-12-11T23:32:00Z` |
   | `nearaidev/compose-manager-otelcol` | `sha256:ac9b349081fc…` | built from commit `77abaec8bd68…` of `nearai/compose-manager` | `2026-12-11T23:32:00Z` |
   | `certbot/dns-cloudflare` | `sha256:742dbd2e61c8…` | `upstream` | `2026-12-11T20:39:17Z` |

   The `otelcol` image is written in the compose text as `${OTELCOL_MANAGEMENT_IMAGE:-nearaidev/compose-manager-otelcol@sha256:ac9b349081fc…}`,
   so the default value is the image that is looked up. All four are accepted.
5. **Compose manager image.** The actions contain a `compose_manager_started` action with the image
   `nearaidev/compose-manager@sha256:ae4332fdb0bf…`. This is the same entry as in step 4. Accepted.
6. **Running compose files.** The actions name two files:

   | `file` | Last `compose_up` or `compose_down` | Running |
   | --- | --- | --- |
   | `prod/rotate-compose-manager-token.yaml` | `compose_down` | no |
   | `prod/pack-small-models.yaml` | `compose_up` | yes |

7. **Compose file lookup.** The last `compose_up` of `prod/pack-small-models.yaml` has `file_sha256`
   `a08263aadb1e…`. It is in `compose_files`: `path` `prod/pack-small-models.yaml`, `repo`
   `https://github.com/nearai/cvm-compose-files`, `commit` `2306fdef0e5b…`, `valid_from` `2026-12-11T20:39:17Z`.
   Accepted. Fetching `prod/pack-small-models.yaml` at that commit and hashing it gives `a08263aadb1e…`, so the
   bytes match.
8. **Images of the compose file.** The file names these images with digests (the list is shortened). Each is found
   and accepted:

   | Image name | Digest | Entry in `images` | `valid_from` |
   | --- | --- | --- | --- |
   | `nearaidev/vllm` | `sha256:2d0f065eff32…` | built from commit `75c77e5c2d10…` of `nearai/cvm-compose-files` | `2026-12-11T20:39:17Z` |
   | `nearaidev/vllm` | `sha256:b8854fb1c5a9…` | built from commit `f75831e00c28…` of `nearai/cvm-compose-files` | `2026-12-11T20:39:17Z` |
   | `nearaidev/vllm` | `sha256:f8e5480cd41f…` | built from commit `484ef073cff0…` of `nearai/cvm-compose-files` | `2026-12-11T20:39:17Z` |
   | `nearaidev/sglang` | `sha256:0ca61f6ab34f…` | built from commit `feae0581f9b6…` of `nearai/cvm-compose-files` | `2026-12-11T20:39:17Z` |
   | `nearaidev/sglang` | `sha256:2321e3c217f0…` | built from commit `75c77e5c2d10…` of `nearai/cvm-compose-files` | `2026-12-11T20:39:17Z` |
   | `nearaidev/sglang` | `sha256:da8d4e4b5ec6…` | built from commit `79de066bbdce…` of `nearai/cvm-compose-files` | `2026-12-11T20:39:17Z` |
   | `nearaidev/vllm-proxy-rs` | `sha256:9d2128e9c275…` | built from commit `71ab6d13564a…` of `nearai/inference-proxy` | `2026-12-11T20:39:17Z` |
   | `alpine` | `sha256:d9e853e87e55…` | `upstream` | `2026-12-11T20:39:17Z` |
   | `curlimages/curl` | `sha256:d94d07ba9e7d…` | `upstream` | `2026-12-11T20:39:17Z` |
   | `ghcr.io/astral-sh/uv` | `sha256:4f5d923c9dce…` | `upstream` | `2026-12-11T20:39:17Z` |
   | `nginx` | `sha256:9e596d265909…` | `upstream` | `2026-12-11T20:39:17Z` |
   | `nvcr.io/nvidia/k8s/dcgm-exporter` | `sha256:ed594cf53fe6…` | `upstream` | `2026-12-11T20:39:17Z` |
   | `otel/opentelemetry-collector-contrib` | `sha256:e40d61f10c9a…` | `upstream` | `2026-12-11T20:39:17Z` |
   | `vllm/vllm-openai` | `sha256:d825baf9ce4b…` | `upstream` | `2026-12-11T20:39:17Z` |

   The compose file also has two services with a `build:` instruction. Their images are built inside the VM and have
   no digest, so this lookup does not cover them (section 8).

Every lookup in the file passes. The example shows only what the file can say. The Intel quote, the GPU evidence,
the nonce binding and the event log replay are still the verifier's job (end of section 6).

### 7.1 The keys step when the file has `apps`

Section 7 used a file without `apps`. These two examples use the `apps` and `kms_roots` tables. The first is an
inference VM on Intel TDX, the second an inference VM on AMD SEV-SNP.

**Intel TDX.** The report's `info.app_id` is `2c0a0c96cb6d…`.

1. `apps["2c0a0c96cb6d…"]` exists. Its `kind` is `inference`, which is the role, and `platforms` is `["tdx"]`, which
   holds the TEE kind of the report. It is accepted.
2. Its `kms_root` is `03612c94fef0…`. `kms_roots["03612c94fef0…"]` exists (`id` `kms:dstack-0.5`) and is accepted.
3. The `key-provider` event payload decodes to a JSON object whose `id` is `3059301306072a86…6c11682`, equal to the
   `ca_public_key` of the root.
4. The root's `accepted_mr_kms` is not empty. The `mr-kms` event payload is `22a6652c0ce7…`, the first value of the
   list. Match. The step passes and the KMS root is verified.

**AMD SEV-SNP.** The report's `mr_config` document, bound by `HOST_DATA`, has `app_id` `284c9a1e083a…`.

1. `apps["284c9a1e083a…"]` exists. Its `kind` is `inference` and `platforms` is `["snp"]`. It is accepted.
2. Its `kms_root` is `038634ac5ade…`. `kms_roots["038634ac5ade…"]` exists (`id` `kms:dstack-0.6`) and is accepted.
   Its `accepted_mr_kms` is empty, and the report has no event log, so no `mr-kms` check applies.
3. The `mr_config` document has no `key_provider_id`, so the report does not identify its KMS root. The KMS root
   result is "not available", not "verified". The application id, `kind` and `platforms` checks passed, so the keys
   step passes. A caller that requires a verified KMS root fails this VM here.

An application id from the SEV-SNP example in the TDX report, or the other way round, fails step 1, because the TEE
kind of the report is not in `platforms`.

## 8. Questions readers ask

**Why are two digests of one image both listed?** Production can run several versions of an image at once, for
example during a staged rollout, or after a rollback. The file never removes a digest. It lists every digest that was
approved, and each has its own `valid_from`. The file does not say which one is newest or which one a given VM is
supposed to run. It only says that each is approved.

**Why is an entry I expect "not valid yet"?** Its `valid_from` is later than your `now`. A release adds entries four
hours after its `published_at` (section 5). Wait until `valid_from`, or check that your clock is right. A VM may already
run a value that the file does not accept yet. Do not accept it before `valid_from`.

**What does `upstream: true` mean, and what does it not prove?** The image is built by someone else, not from a
repository of the `nearai` organisation. The entry says only that this digest is approved to run. It gives no repository, commit or
workflow, so it does not tell you who built the image, from which source, or whether the digest matches any public
release of that project. If you need that, check the digest against the publisher's own records.

**What do `reproducible: false` and `build_env` tell me?** `build_env` lists settings that the image was built with.
To rebuild such an image, use the same settings. `reproducible: false` means that you
should not expect a rebuild from `commit` to produce the same digest. For such an image, rely on the build
provenance (next question) instead of a rebuild. An entry without `reproducible` makes no statement either way.

**What is `provenance_subject`, and how do I check an image's build provenance myself?** Build provenance is a
signed statement that GitHub records for an image: which repository, workflow and commit built it. For a built
image, an entry's `repo`, `commit` and `workflow` come from that statement. Some images are published as several
platform images under one multi-platform index, and the statement is attached to the index, not to the platform
image. In that case the entry has `provenance_subject`: the digest of the index that carries the statement. To check
an entry, run the following with the entry's own digest. Use `provenance_subject` in place of the digest when the
entry has one:

```
gh attestation verify oci://docker.io/<name>@<digest> --owner nearai \
  --predicate-type https://slsa.dev/provenance/v1 --format json
```

`<name>` is the normalised image name of the entry, for example `nearaidev/vllm`. A successful run prints the
verified statement. Compare the repository, the workflow and the commit in it with the entry's `repo`, `workflow`
and `commit`. All three must be equal. The `workflow` of an entry ends in `@<ref>`, which is the ref of the signing
workflow. For an image that is not on Docker Hub, run the equivalent check for the registry that holds it.

**What about images that a compose file builds inside the VM?** A `build:` instruction in a compose file makes the VM
build an image while it starts. That image has no digest before the build, so the file has no `images` entry for
it. It is covered only by the compose file's SHA-256: the compose file's bytes, including the build instruction
and the files it refers to by path, are what the file approves. The build inputs themselves, for example the
contents of a base image tag or of downloaded packages, are not pinned by this file.

**What do I do when a lookup misses?** Do not accept the VM. A missing entry means that the file you hold does not
approve the value. Check these in order:

1. Is the name normalised as in section 4.1, and is the digest the full `sha256:` value?
2. Are you using the newest release? An older file may predate the entry. Fetch the newest `prod-` release and
   verify it (sections 2 and 3).
3. Is the entry there but not valid yet, or revoked? Then the answer is "not accepted at this time", and the entry
   says why.
4. For a compose file, is `file_sha256` the hash of the file with exactly the bytes the VM used? If you fetched the
   file yourself, check that its hash equals `file_sha256`.

If the lookup still misses after step 4, the VM runs something the file does not approve. The file cannot tell you
why. Report the missing value to the operator of the service.
