# Golden measurements

This repository publishes the golden measurements file: a signed, append-only JSON list of what production is
allowed to run. It lists container images (by digest, with their build provenance), compose files (by the SHA-256 of
their bytes), operating system images with the boot measurements they produce for each VM shape, and some key
material. Verifiers use it to decide whether a confidential VM runs approved code.

## Which document to read

| If you want to | Read | What it covers |
| --- | --- | --- |
| Get the file and check that it is genuine | This README: [Releases](#releases) and [Verify a download](#verify-a-download) | Where the releases are, and one command to verify a download. |
| Understand the file in a few minutes | This README: [How to read the file](#how-to-read-the-file) and [Kept simple in v1](#kept-simple-in-v1) | The four tables, when an entry counts, and what version 1 leaves out on purpose. |
| Build a verifier | [docs/reading.md](docs/reading.md) | Every field, when an entry counts, a step-by-step check of a confidential VM, a worked example and common questions. |
| Review a new release before its entries count | [docs/reviewing.md](docs/reviewing.md) | How to list what a release added, check each entry against its source, and raise a concern. |
| Change how the file is built, or run the build locally | [docs/build.md](docs/build.md) | Inputs, validation, signing, releases and how an entry is revoked. |

## Releases

Each release is a GitHub release with a tag `prod-YYYY-MM-DD`, or `prod-YYYY-MM-DD.N` for a further release on the
same day. A release is created only when the content changed. Its assets:

| Asset | Content |
| --- | --- |
| `golden-measurements.json` | The file. |
| `golden-measurements.json.sigstore.json` | The Sigstore bundle: the signature, its certificate and transparency log proof. |
| `SHA256SUMS` | The SHA-256 of `golden-measurements.json`. |

The newest release holds the current file. A new file contains every entry of the previous one.

## Verify a download

In the directory with the three assets (needs `cosign`):

```
sha256sum -c SHA256SUMS && cosign verify-blob golden-measurements.json \
  --bundle golden-measurements.json.sigstore.json \
  --certificate-identity "https://github.com/nearai/golden-measurements/.github/workflows/publish.yml@refs/heads/main" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## How to read the file

The file is one JSON object. Four tables hold the approved values. A verifier looks a value up in a table and
accepts it only if the entry counts at the time of the check. The details are in
[docs/reading.md](docs/reading.md#4-layout).

| Table | What it holds | What a verifier looks up |
| --- | --- | --- |
| `images` | Container images, by name and then digest. A built image records its repository, commit and workflow; an image built by someone else is marked `upstream`. See [4.1](docs/reading.md#41-images). | `images[name][digest]` for each image a VM starts. |
| `compose_files` | Compose files, by the SHA-256 of their bytes, with the repository, commit and path they come from. See [4.2](docs/reading.md#42-compose_files). | `compose_files[sha256]` for each compose file a VM runs. |
| `os_images` | Operating system images, by image hash, with the boot measurements for each VM shape. See [4.3](docs/reading.md#43-os_images). | `os_images[os_image_hash]`, then the shape whose measurements and VM configuration match the report. |
| `keys` | Key material: the accepted KMS measurements, the application ids and the KMS root key. See [4.4](docs/reading.md#44-keys). | The application id and the KMS measurement from the report. |

For example, a VM reports the OS image hash `3bb7d262…`. The verifier reads `os_images["3bb7d262…"]`, checks that it
exists and counts now, and then finds the item in its `shapes` whose measurements equal the report's.

**When an entry counts.** Every entry in `images`, `compose_files` and `os_images` has a `valid_from`. It may also have
a `revoked_at`. Accept an entry when `valid_from` is not later than now, and the entry has no `revoked_at` or now is
before it. All times are UTC (`YYYY-MM-DDTHH:MM:SSZ`). Use a trustworthy clock. For an entry that a release adds,
`valid_from` is the file's `published_at` plus four hours, which gives everyone four hours to review it first. See
[section 5](docs/reading.md#5-when-an-entry-counts).

**The file is append-only.** Several digests of one image can be valid at the same time, and the file does not say
which one is current. Nothing is deleted. To stop accepting an entry, a later file adds a `revoked_at` to it. See
[section 5](docs/reading.md#5-when-an-entry-counts).

**Use the newest release.** An older copy is a subset of a newer one, but it lacks later revocations. Fetch the
newest release before a decision that matters, and verify it as above. See
[section 2](docs/reading.md#2-getting-the-file).

**Checking a confidential VM, in short.** Get an attestation report from the VM. Look up its OS image and match the
boot measurements to one shape. Look up every image in its boot compose file. Look up every compose file it runs,
and every image in those files. Check the application id and KMS measurement. Each lookup must find an entry that
counts. The file does not cover the Intel TDX quote, the GPU attestation, the nonce binding or the event log replay;
the verifier does those. See [section 6](docs/reading.md#6-checking-a-confidential-vm-step-by-step).

## Kept simple in v1

Version 1 leaves some things out on purpose, to keep the file small and easy to check. A later version may add some of
them.

- **No expiry.** The file has no expiry date, and an entry stops counting only when a later file revokes it. A release
  is made only when the content changes, so the newest release can be days or weeks old and still current. Fetch the
  newest release before a decision that matters (see [section 2](docs/reading.md#2-getting-the-file)).
- **Automatic publishing.** A scheduled run publishes a new release when the content changes. No person approves each
  release. Changes to the inputs and to the publish code go through a reviewed pull request, and the four hours before
  a new entry counts are the time to review what a run added (see [docs/reviewing.md](docs/reviewing.md)).
- **One fixed notice.** Every entry a release adds to `images`, `compose_files` or `os_images` counts four hours after
  that release's `published_at`, whatever the day or time. There is no business-day or holiday calendar.
- **Built from sources only.** A run builds the file from its inputs, source repositories, build provenance and
  registry tags. It does not look at running VMs or deployments, so the file says what is approved, not what is
  running.
- **No "current" or "retiring" state.** The file does not say which approved version should run, or when one will stop
  counting. The only way to stop accepting an entry is a revocation.
- **No hold on a disputed entry.** A report does not pause an entry, and we do not promise a response time. If a
  concern is upheld, the entry is revoked in a new release
  (see [step 6 of docs/reviewing.md](docs/reviewing.md#6-what-happens-next)).

## Tests

```
python -m pip install -r requirements.txt
python -m unittest discover -s tests
```
