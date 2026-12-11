# Releases

Every version is one merge. Every push to `master` runs
[`.github/workflows/release.yml`](../.github/workflows/release.yml), which runs
the checks, picks the next number from the commit prefixes, tags it, publishes
the image and the binaries, signs them and creates the GitHub Release. Nothing
is tagged or published by hand and no secret is configured: the workflows use
only the `GITHUB_TOKEN` of the repository.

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

[`checks.yml`](../.github/workflows/checks.yml) runs on every pull request,
in six parallel jobs. `master` only accepts a pull request with all six green
and up to date, so the release does not run them again:

| Job | What it checks |
|---|---|
| Go | `gofmt` is clean, `go mod tidy` changes nothing, `go vet ./...`, `go test -race ./...` |
| govulncheck | Known vulnerabilities in the Go modules and the standard library |
| Terraform | `terraform fmt -check -recursive`, then `terraform init -backend=false` and `terraform validate` in `deploy/terraform/aws` and `deploy/terraform/gcp` |
| VM script smoke tests | `deploy/terraform/aws/scripts/smoke-test-vm-scripts.sh` and `deploy/terraform/gcp/scripts/smoke-test-vm-scripts.sh` |
| Docker build and scan | `docker build` for `linux/amd64`, then a Trivy scan of the image |
| Config scan | Trivy on the `Dockerfile` and both Terraform modules for misconfiguration |

Both scans fail on a `HIGH` or `CRITICAL` finding, and the image scan only
counts vulnerabilities that have a fix. Their results also go to **Security**,
**Code scanning**, on every pull request. A finding that is a known false
positive goes into `.trivyignore` with its ID.

A new push to the same pull request cancels the run that was still going.

## Release a version

There is no tag to push. A version comes out of the merge: every push to
`master` runs [`release.yml`](../.github/workflows/release.yml), which reads
the commits since the last release and decides the next number
from their [Conventional Commits](https://www.conventionalcommits.org/) prefix.

What counts is the prefix of each commit on `master`, which is the pull request
title when GitHub squashes or the merge commits carry it:

| Commit prefix | Bump |
|---|---|
| `feat:` | minor |
| `fix:`, `perf:`, `security:`, `deps:`, with any scope, as in `fix(deps):` | patch |
| a `!` before the `:`, as in `feat!:`, or `BREAKING CHANGE:` in the body | major, or minor while the version is below `1.0.0` |
| any other prefix (`docs`, `test`, `ci`, `chore`, `style`, `refactor`) | none |

- Only the highest bump of the batch counts: one `feat!` makes the whole
  release a major.
- Commits with no version prefix alone produce nothing: the workflow runs the
  checks and stops.
- The first release is `v0.1.0`, whatever the commits are.
- While the version is `0.x`, a breaking change bumps the minor: `0.3.2`
  becomes `0.4.0`.

So write pull request titles as `feat: ...` or `fix: ...`. The releases only
run one at a time, in the order the commits reach `master`.

The workflow has four jobs: **Next version**, **Image**, **Binaries** and
**GitHub Release**. The image is built for each architecture and scanned with
Trivy under the same rule as the pull request before anything is tagged or
published: a fixable `HIGH` or `CRITICAL` vulnerability stops the release. If
one fails, re-run it from the failed jobs of the same
run: the workflow takes up where it stopped and does not publish twice. The
tag and the image stay without a GitHub Release until that run finishes, so do
not start a second release before it does.

**Run workflow** on the Actions page runs the same logic by hand, as a
fallback for a run that was lost.

## What the release publishes

- **Tag** `vX.Y.Z` on the commit that triggered the release.
- **Image** `ghcr.io/thewisematrix/idunio-vault` for `linux/amd64` and
  `linux/arm64`, with the tags `vX.Y.Z` and `X.Y`. Tags move; the digest does
  not. Deployments pin the digest.
- **Signature** of the image digest, made with cosign in keyless mode through
  the OIDC token of GitHub.
- **SBOM and build provenance** attached to the same digest by Buildx.
- **Binaries** `idunio-vault-X.Y.Z-linux-amd64` and
  `idunio-vault-X.Y.Z-linux-arm64`: static, for a host without Docker.
  `checksums.txt` holds their SHA-256 sums and is signed by cosign.
- **GitHub Release** with the commits grouped as Breaking changes, Features,
  Bug fixes and performance, Security and Dependencies, the link to the full
  changelog, the digest, the verification commands, and as assets the binaries,
  the Trivy report and the CycloneDX SBOM of each architecture.

## Verify the image

The signature certificate carries the identity of the workflow on `master` and
GitHub as the issuer, so the same identity verifies every release.

```sh
cosign verify \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity https://github.com/thewisematrix/idunio-vault/.github/workflows/release.yml@refs/heads/master \
  ghcr.io/thewisematrix/idunio-vault@sha256:<digest>
```

The release notes carry the same command with the digest filled in. To read the
SBOM and the provenance:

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
  --certificate-identity https://github.com/thewisematrix/idunio-vault/.github/workflows/release.yml@refs/heads/master \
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

Renovate titles its pull requests `fix(deps): ...`, so a merged dependency
update, alone or with others, comes out as a patch release by itself: no one
needs to change the title to get the version out.
