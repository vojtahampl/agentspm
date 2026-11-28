#!/usr/bin/env bash
# agentspm release build (B10): wheel + sdist, CycloneDX SBOM, checksums.
#
# SBOM tool choice (deliberate): cyclonedx-py over the *locked* dependency
# export, not syft. Rationale: cyclonedx-bom is a pinned dev dependency in
# uv.lock, so the generator arrives through the same locked, auditable channel
# as every other tool (`uv sync --locked`) and works from an offline
# wheelhouse/mirror — no extra binary download, no separate sha256 pin to
# maintain, and the SBOM describes exactly the dependency set a release
# resolves to (uv.lock), not whatever happens to sit in a container image.
#
# Signing is NOT done here — the release workflow signs the artifacts with
# KEYLESS cosign (the job's OIDC token IS the signing identity; no key secret),
# producing .sigstore.json bundles (.github/workflows/release.yml).
set -euo pipefail

cd "$(dirname "$0")/.."

VERSION="$(python3 -c 'import tomllib,pathlib;print(tomllib.loads(pathlib.Path("pyproject.toml").read_text())["project"]["version"])')"
echo "==> building agentspm ${VERSION}"

rm -rf dist
uv build # wheel + sdist into dist/

echo "==> SBOM (CycloneDX 1.6, from the locked dependency export)"
uv export --locked --no-emit-project --no-dev \
  --format requirements.txt -o dist/requirements.lock.txt
uv run cyclonedx-py requirements dist/requirements.lock.txt \
  --pyproject pyproject.toml \
  --sv 1.6 --of JSON --output-reproducible \
  -o "dist/agentspm-${VERSION}-sbom.cdx.json"

echo "==> checksums"
(
  cd dist
  sha256sum -- *.whl *.tar.gz *.cdx.json requirements.lock.txt > SHA256SUMS
)

echo "==> dist/ contents:"
ls -l dist/
echo "==> OK — artifacts ready for signing + release upload"
