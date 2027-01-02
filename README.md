# Golden measurements

This repository publishes the golden measurements file: a signed, append-only JSON list of what production is
allowed to run. It lists container images (by digest, with their build provenance), compose files (by the SHA-256 of
their bytes), operating system images with the boot measurements they produce for each VM shape, and some key
material. Verifiers use it to decide whether a confidential VM runs approved code.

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

## More

- [docs/reading.md](docs/reading.md): what the file contains and how to use it to check a confidential VM.
- [docs/build.md](docs/build.md): how the file is built, validated, signed and released.

## Tests

```
python -m pip install --require-hashes --only-binary=:all: -r requirements.txt
python -m unittest discover -s tests
```
