#!/bin/sh
# Install pqtsa from GitHub Releases.
#
#   curl -fsSL https://raw.githubusercontent.com/cB-Sigma/pqtsa/main/install.sh | sh
#
# Settings, as environment variables:
#   PQTSA_VERSION            a release tag such as v0.1.0 (default: the latest release)
#   PQTSA_INSTALL_DIR        where to put the binary (default: /usr/local/bin)
#   PQTSA_REQUIRE_SIGNATURE  set to 1 to refuse to install unless the release's
#                            signature or provenance can be checked
#
# The archive is always checked against the release's checksums.txt. That
# only proves the download is intact. To prove the release was built by this
# repository's release workflow, the script also checks, when it can:
#   - with cosign: the keyless signature on checksums.txt;
#   - else with the GitHub CLI (gh): the build provenance of the archive.
set -eu

# Everything runs from main, called on the last line, so a download cut off
# part-way runs nothing.
main() {
  repo="cB-Sigma/pqtsa"
  dir="${PQTSA_INSTALL_DIR:-/usr/local/bin}"
  version="${PQTSA_VERSION:-}"
  require_sig="${PQTSA_REQUIRE_SIGNATURE:-0}"

  os=$(uname -s | tr '[:upper:]' '[:lower:]')
  case "$os" in
    linux|darwin|freebsd) ;;
    *) die "no build for $os; download one from https://github.com/$repo/releases" ;;
  esac

  machine=$(uname -m)
  case "$machine" in
    x86_64|amd64) arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    armv7*|armv8l) [ "$os" = linux ] || die "no build for $os on $machine"; arch=armv7 ;;
    *) die "no build for $machine; download one from https://github.com/$repo/releases" ;;
  esac

  name="pqtsa_${os}_${arch}.tar.gz"
  if [ -n "$version" ]; then
    base="https://github.com/$repo/releases/download/$version"
  else
    base="https://github.com/$repo/releases/latest/download"
  fi

  if command -v curl >/dev/null 2>&1; then
    fetch() { curl -fsSL -o "$2" "$1"; }
  elif command -v wget >/dev/null 2>&1; then
    fetch() { wget -q -O "$2" "$1"; }
  else
    die "needs curl or wget"
  fi

  if command -v sha256sum >/dev/null 2>&1; then
    sha256() { sha256sum "$1" | cut -d' ' -f1; }
  elif command -v shasum >/dev/null 2>&1; then
    sha256() { shasum -a 256 "$1" | cut -d' ' -f1; }
  elif command -v sha256 >/dev/null 2>&1; then
    sha256() { sha256 -q "$1"; }            # FreeBSD
  else
    die "needs sha256sum, shasum or sha256 to check the download"
  fi

  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT

  say "downloading $name"
  fetch "$base/$name" "$tmp/$name" || die "download failed: $base/$name"
  fetch "$base/checksums.txt" "$tmp/checksums.txt" || die "download failed: $base/checksums.txt"

  want=$(awk -v n="$name" '$2 == n { print $1 }' "$tmp/checksums.txt")
  [ -n "$want" ] || die "$name is not in checksums.txt"
  [ "$(sha256 "$tmp/$name")" = "$want" ] || die "checksum mismatch for $name"

  if command -v cosign >/dev/null 2>&1; then
    fetch "$base/checksums.txt.sigstore.json" "$tmp/checksums.txt.sigstore.json" || die "no signature for checksums.txt"
    # Only the release workflow, run by a pushed v* tag in this repository.
    cosign verify-blob "$tmp/checksums.txt" --bundle "$tmp/checksums.txt.sigstore.json" \
      --certificate-identity-regexp "^https://github\\.com/cB-Sigma/pqtsa/\\.github/workflows/release\\.yml@refs/tags/v" \
      --certificate-oidc-issuer https://token.actions.githubusercontent.com \
      --certificate-github-workflow-repository "$repo" \
      --certificate-github-workflow-trigger push >&2 \
      || die "checksums.txt is not signed by $repo's release workflow"
    say "signature verified: built by $repo's release workflow"
  elif command -v gh >/dev/null 2>&1 && gh attestation verify "$tmp/$name" --repo "$repo" \
      --signer-workflow "$repo/.github/workflows/release.yml" >/dev/null 2>&1; then
    say "build provenance verified with gh"
  elif [ "$require_sig" = 1 ]; then
    die "PQTSA_REQUIRE_SIGNATURE=1, but neither cosign nor gh could verify the release"
  else
    say "checksum verified; install cosign or gh to also verify who built it"
  fi

  tar -xzf "$tmp/$name" -C "$tmp" pqtsa

  sudo=""
  target="$dir"
  [ -d "$target" ] || target=$(dirname "$dir")
  if [ ! -w "$target" ] && [ "$(id -u)" != 0 ]; then
    command -v sudo >/dev/null 2>&1 || die "$dir is not writable; set PQTSA_INSTALL_DIR"
    sudo=sudo
  fi
  $sudo mkdir -p "$dir"
  $sudo install -m 0755 "$tmp/pqtsa" "$dir/pqtsa"
  say "installed $("$dir/pqtsa" version) to $dir/pqtsa"
  say "next: pqtsa init -name NAME (to run a TSA) or pqtsa stamp -tsa URL FILE"
}

say() { printf 'pqtsa install: %s\n' "$*" >&2; }
die() { say "$*"; exit 1; }

main "$@"
