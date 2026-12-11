# Releases

Every version is one tag. Pushing `vX.Y.Z` to `master` runs
[`.github/workflows/release.yml`](../.github/workflows/release.yml), which runs
the checks, publishes the image and the binaries, signs them and creates the
GitHub Release. Nothing is published by hand and no secret is configured: the
workflows use only the `GITHUB_TOKEN` of the repository.

## One-time setup

Do these two steps once, before the first release.

1. **Make the package public.** The first push to GHCR creates the package as
   private. Open
   https://github.com/orgs/thewisematrix/packages/container/idunio-vault/settings,
   choose **Change visibility**, pick **Public** and confirm. Until then every
   deployment guide pulls an image that needs a GitHub login. The setting
   applies to the package, not only to the next version, so it is needed once.
2. **Give Renovate access to this repository.** The Renovate app is already
   installed on the `thewisematrix` organization for selected repositories.
   In the organization settings open **GitHub Apps**, choose **Renovate**,
   **Configure**, then **Repository access**, and add `idunio-vault` to the
   list. [Renovate](https://docs.renovatebot.com/) reads
   [`renovate.json`](../renovate.json) on the default branch and opens pull
   requests; it never merges them.

## What runs on every pull request

[`checks.yml`](../.github/workflows/checks.yml) runs on pull requests and on
every push to `master`, in five parallel jobs:

| Job | What it checks |
|---|---|
| Go | `gofmt` is clean, `go mod tidy` changes nothing, `go vet ./...`, `go test -race ./...` |
| govulncheck | Known vulnerabilities in the Go modules and the standard library |
| Terraform | `terraform fmt -check -recursive`, then `terraform init -backend=false` and `terraform validate` in `deploy/terraform/aws` and `deploy/terraform/gcp` |
| VM scripts | `deploy/terraform/aws/scripts/smoke-test-vm-scripts.sh` and `deploy/terraform/gcp/scripts/smoke-test-vm-scripts.sh` |
| Docker | `docker build` with Buildx, without pushing: `linux/amd64` on pull requests, `linux/amd64` and `linux/arm64` on `master` |

A new push to the same pull request cancels the run that was still going.

## Release a version

1. Merge what you want to release into `master`.
2. Tag the commit and push only the tag:

   ```sh
   git tag -a v1.2.3 -m "v1.2.3" <commit>
   git push origin v1.2.3
   ```

3. Wait for the **release** workflow. It has four jobs: **Checks** (the same five
   jobs above), **Image**, **Binaries** and **GitHub Release**.

If a job fails, nothing is published twice: the tag stays, the workflow can be
re-run from the failed job, and the GitHub Release is only created at the end.
To release again with the same number, delete the tag and the release first.

## What the release publishes

- **Image** `ghcr.io/thewisematrix/idunio-vault` for `linux/amd64` and
  `linux/arm64`, with the tags `vX.Y.Z` and `X.Y`. Tags move; the digest does
  not. Deployments pin the digest.
- **Signature** of the image digest, made with cosign in keyless mode through
  the OIDC token of GitHub.
- **SBOM and build provenance** attached to the same digest by Buildx.
- **Binaries** `idunio-vault-X.Y.Z-linux-amd64` and
  `idunio-vault-X.Y.Z-linux-arm64`: static, for a host without Docker.
  `checksums.txt` holds their SHA-256 sums and is signed by cosign.
- **GitHub Release** with the digest, the verification commands and the
  binaries as assets.

## Verify the image

The signature certificate carries the identity of the workflow and the tag it
ran for, and GitHub as the issuer.

```sh
cosign verify \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity https://github.com/thewisematrix/idunio-vault/.github/workflows/release.yml@refs/tags/vX.Y.Z \
  ghcr.io/thewisematrix/idunio-vault@sha256:<digest>
```

The release notes carry the same command with the tag and the digest filled
in. To read the SBOM and the provenance:

```sh
cosign download sbom ghcr.io/thewisematrix/idunio-vault@sha256:<digest>
cosign download attestation ghcr.io/thewisematrix/idunio-vault@sha256:<digest>
```

## Verify a binary

Download the binary, `checksums.txt`, `checksums.txt.sig` and
`checksums.txt.bundle.pem` from the release.

```sh
sha256sum -c checksums.txt --ignore-missing
cosign verify-blob \
  --bundle checksums.txt.bundle.pem \
  --signature checksums.txt.sig \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity https://github.com/thewisematrix/idunio-vault/.github/workflows/release.yml@refs/tags/vX.Y.Z \
  checksums.txt
```

Both commands must pass before the binary is run.

## Get the digest for the Terraform modules and Compose

Take the digest from the GitHub Release of the version, or from the registry:

```sh
docker buildx imagetools inspect ghcr.io/thewisematrix/idunio-vault:vX.Y.Z
```

The first line is the digest of the multi-architecture manifest list. It is
the one to use, never the digest of a single architecture that appears under
it. Put it in `image` in `terraform.tfvars` (AWS and Google Cloud) or in
`VAULT_IMAGE` in `deploy/compose/.env`:

```
ghcr.io/thewisematrix/idunio-vault@sha256:<64 hexadecimal characters>
```

The image is public, so neither the instances nor the host need to log in to
GHCR, and no credential for it goes into any file.

## Updates

Renovate opens pull requests for Go modules, base images and their digests in
the `Dockerfile`, GitHub Actions (pinned by commit SHA) and the Terraform
providers. Minor and patch updates arrive together in one weekly
pull request; major updates and vulnerable dependencies arrive in their own
pull request as soon as they are known. Dependabot is not used. Every pull
request goes through the same checks and is merged by hand.
