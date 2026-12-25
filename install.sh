#!/usr/bin/env bash
# Install the Tallow compiler.
#
#   ./install.sh                     # latest release for this machine into ~/.local
#   ./install.sh --prefix /usr/local # system-wide (run with sudo)
#   ./install.sh --from dist/tallow-linux-aarch64-1.5.0.tar.gz
#   ./install.sh --version 1.5.0
#
# Two files are installed, always into the same directory:
#   tallow        the compiler
#   libtallow.a   the runtime archive it links compiled programs against
# Losing the second one is not a visible error until a program calls a runtime
# symbol; the installer keeps them together and then proves the pair by
# compiling and running a program.
set -eu
(set -o pipefail) 2>/dev/null && set -o pipefail

VERSION="${TALLOW_VERSION:-}"
PREFIX="${PREFIX:-$HOME/.local}"
FROM=""
REPO="${TALLOW_REPO:-aamirmanisa/tallowsphere}"

usage() { sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }

while [ $# -gt 0 ]; do
    case "$1" in
        --prefix)  PREFIX="$2"; shift 2 ;;
        --version) VERSION="${2#v}"; shift 2 ;;
        --from)    FROM="$2"; shift 2 ;;
        -h|--help) usage 0 ;;
        *) echo "unknown argument: $1" >&2; usage 1 ;;
    esac
done

# The default is "the latest published release", resolved at run time. Pinning a
# literal version here is how this script came to advertise "latest" while
# installing 1.1.1 three releases after it stopped being current — and after the
# tag it named had no assets at all.
if [ -z "$VERSION" ] && [ -z "$FROM" ]; then
    _api="https://api.github.com/repos/$REPO/releases/latest"
    VERSION="$(curl -fsSL "$_api" 2>/dev/null \
        | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"v\{0,1\}\([^"]*\)".*/\1/p' \
        | head -n 1)"
    if [ -z "$VERSION" ]; then
        echo "cannot determine the latest release of $REPO (no network, or none published yet)" >&2
        echo "  pass --version <v> or --from <archive>" >&2
        exit 2
    fi
fi

case "$(uname -s)" in
    Linux)  os=linux ;;
    Darwin) os=macos ;;
    *) echo "unsupported OS $(uname -s); on Windows unpack the .zip and keep tallow.exe beside tallow.lib" >&2; exit 1 ;;
esac
case "$(uname -m)" in
    x86_64|amd64) arch=x86_64 ;;
    aarch64|arm64) arch=aarch64 ;;
    *) echo "unsupported architecture $(uname -m)" >&2; exit 1 ;;
esac
label="$os-$arch"
asset="tallow-$label-$VERSION.tar.gz"

# ── Provenance: Sigstore signature / GitHub build attestation ──────────────
# The .sha256 sidecar is served by the same host as the archive, so it proves
# the bytes arrived intact, not who built them. release.yml therefore also signs
# every archive keylessly with cosign (bundle: <asset>.sigstore.json; signer
# identity = $REPO's release workflow on a v* tag, issued by GitHub Actions
# OIDC) and records a GitHub build-provenance attestation. This script uses
# whichever verifier the machine has:
#
#   cosign   cosign verify-blob --bundle <asset>.sigstore.json (identity pinned)
#   gh       gh attestation verify <asset> --repo $REPO (needs 'gh auth login')
#   neither  a notice, then the sha256 checksum alone (which fails closed)
#
# A verifier that is present and rejects the archive, or finds nothing to
# verify, stops the install (exit 4) — a missing signature is treated like a
# bad one, so an attacker cannot downgrade the check by deleting the bundle.
#   TALLOW_VERIFY=auto      default, as above
#   TALLOW_VERIFY=require   also fail when no verifier is installed
#   TALLOW_VERIFY=checksum  skip the signature step on purpose (e.g. a release
#                           published before signed bundles existed)
TALLOW_VERIFY="${TALLOW_VERIFY:-auto}"
OIDC_ISSUER="https://token.actions.githubusercontent.com"
SIGNER_WORKFLOW=".github/workflows/release.yml"

verify_provenance() {   # $1 = archive, $2 = sigstore bundle path ("" if none)
    local f="$1" bundle="$2" name tried="" repo_re
    name="$(basename "$f")"
    case "$TALLOW_VERIFY" in
        checksum)
            echo "notice: TALLOW_VERIFY=checksum — signature verification skipped; relying on the sha256 checksum only" >&2
            return 0 ;;
        auto|require) ;;
        *) echo "error: TALLOW_VERIFY must be auto, require or checksum (got '$TALLOW_VERIFY')" >&2; exit 1 ;;
    esac
    if command -v cosign >/dev/null 2>&1; then
        tried="cosign"
        if [ -n "$bundle" ] && [ -s "$bundle" ]; then
            repo_re="$(printf '%s' "$REPO" | sed 's/[.]/\\./g')"
            if cosign verify-blob --bundle "$bundle" \
                    --certificate-oidc-issuer "$OIDC_ISSUER" \
                    --certificate-identity-regexp "^https://github\.com/$repo_re/\.github/workflows/release\.yml@refs/tags/v" \
                    "$f" >"$tmp/cosign.out" 2>&1; then
                echo "signature ok — cosign verified $name was signed by $REPO's release workflow"
                return 0
            fi
            echo "error: cosign REJECTED the signature on $name — refusing to install" >&2
            sed 's/^/  /' "$tmp/cosign.out" >&2
            exit 4
        fi
        echo "notice: cosign is installed but no signature bundle ($name.sigstore.json) was published" >&2
    fi
    if command -v gh >/dev/null 2>&1 && gh attestation --help >/dev/null 2>&1; then
        if gh auth status >/dev/null 2>&1; then
            tried="${tried:+$tried and }gh"
            if gh attestation verify "$f" --repo "$REPO" \
                    --signer-workflow "$REPO/$SIGNER_WORKFLOW" >"$tmp/gh.out" 2>&1; then
                echo "attestation ok — gh verified $name was built by $REPO's release workflow"
                return 0
            fi
            echo "error: gh could not verify a build attestation for $name — refusing to install" >&2
            sed 's/^/  /' "$tmp/gh.out" >&2
            echo "  if this release predates attestations, set TALLOW_VERIFY=checksum to install on the checksum alone" >&2
            exit 4
        fi
        echo "notice: gh is installed but not logged in ('gh auth login'), so it cannot fetch attestations" >&2
    fi
    if [ -n "$tried" ]; then
        echo "error: $tried found no signature to verify for $name — refusing to install" >&2
        echo "  if this release predates signed bundles, set TALLOW_VERIFY=checksum to install on the checksum alone" >&2
        exit 4
    fi
    if [ "$TALLOW_VERIFY" = "require" ]; then
        echo "error: TALLOW_VERIFY=require but neither cosign nor a logged-in gh is installed — refusing to install" >&2
        exit 4
    fi
    echo "notice: neither cosign nor a logged-in gh CLI is available, so the release signature was NOT checked." >&2
    echo "  Falling back to the sha256 checksum (fails closed, but is served by the same host as the archive)." >&2
    echo "  Install cosign (https://docs.sigstore.dev/cosign/system_config/installation/) or run 'gh auth login'" >&2
    echo "  to verify who built this release." >&2
    return 0
}

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

if [ -n "$FROM" ]; then
    src="$FROM"
    # An archive you fetched yourself is checked when its bundle sits beside it
    # (or always, with TALLOW_VERIFY=require); otherwise it is installed as given.
    if [ -f "$FROM" ] && { [ -f "$FROM.sigstore.json" ] || [ "$TALLOW_VERIFY" = "require" ]; }; then
        verify_provenance "$FROM" "$( [ -f "$FROM.sigstore.json" ] && echo "$FROM.sigstore.json" )"
    else
        echo "note: --from archive: provenance not checked (no $FROM.sigstore.json beside it)" >&2
    fi
else
    base="${TALLOW_RELEASE_BASE:-https://github.com/$REPO/releases/download/v$VERSION}"
    echo "fetching $base/$asset"
    if ! curl -fsSL --retry 3 -o "$tmp/$asset" "$base/$asset"; then
        cat >&2 <<EOF
no release to install: v$VERSION has no asset $asset
  looked in  $base
  platform   $label

Nothing was installed. Options:
  --version <v>        a release that exists
  --from <archive>     a .tar.gz you built or downloaded yourself
  build from source    https://github.com/aamirmanisa/tallowsphere
EOF
        exit 2
    fi
    if curl -fsSL --retry 3 -o "$tmp/$asset.sha256" "$base/$asset.sha256" 2>/dev/null; then
        (cd "$tmp" && sha256sum -c "$asset.sha256")
    elif [ "${TALLOW_ALLOW_UNVERIFIED:-}" = "1" ]; then
        echo "warning: no checksum published for $asset — installing unverified bytes (TALLOW_ALLOW_UNVERIFIED=1)" >&2
    else
        # Fail closed. release.yml refuses to publish an asset without its
        # .sha256, so a missing checksum means the download is not what the
        # release pipeline produced (truncated mirror, wrong base, tampering).
        echo "error: no checksum published for $asset at $base — refusing to install unverified bytes" >&2
        echo "  set TALLOW_ALLOW_UNVERIFIED=1 to override, or use --from <archive> you verified yourself" >&2
        exit 3
    fi
    bundle=""
    if curl -fsSL --retry 3 -o "$tmp/$asset.sigstore.json" "$base/$asset.sigstore.json" 2>/dev/null; then
        bundle="$tmp/$asset.sigstore.json"
    fi
    verify_provenance "$tmp/$asset" "$bundle"
    src="$tmp/$asset"
fi

[ -f "$src" ] || { echo "missing archive $src" >&2; exit 1; }
tar xzf "$src" -C "$tmp"
[ -x "$tmp/tallow" ] || { echo "archive has no tallow binary" >&2; exit 1; }
[ -f "$tmp/libtallow.a" ] || { echo "archive has no libtallow.a — the compiler cannot link programs" >&2; exit 1; }

# Smoke-run the binary BEFORE installing it (CPU-1). A build compiled for CPU
# features this machine lacks dies with SIGILL (exit 132) and no message; say so.
set +e
smoke="$("$tmp/tallow" --version 2>&1)"
rc=$?
set -e
if [ "$rc" -ne 0 ]; then
    if [ "$rc" -eq 132 ]; then
        echo "this CPU cannot run $(basename "$src"): the binary died with SIGILL (illegal instruction)." >&2
        echo "  It was compiled for CPU features this machine lacks; see docs/ops/platform-build.md," >&2
        echo "  or build from source for this CPU. Nothing was installed." >&2
    else
        echo "the tallow binary in $(basename "$src") failed to run (exit $rc): $smoke" >&2
        echo "  Nothing was installed." >&2
    fi
    exit 1
fi

mkdir -p "$PREFIX/bin"
install -m 0755 "$tmp/tallow" "$PREFIX/bin/tallow"
install -m 0644 "$tmp/libtallow.a" "$PREFIX/bin/libtallow.a"

echo "installed $("$PREFIX/bin/tallow" --version | head -1) into $PREFIX/bin"

# Prove the pair: a program that needs a runtime symbol, compiled and run.
cat > "$tmp/probe.tl" <<'TL'
fn find(hit: bool) -> i64? {
    if hit { return 7 }
    return nil
}
fn main() {
    print(find(true))
}
TL
out="$(cd "$PREFIX/bin" && ./tallow run --require-native "$tmp/probe.tl")"
[ "$out" = "7" ] || { echo "installed compiler failed its own probe (got '$out')" >&2; exit 1; }
echo "probe ok — native compile and run work"
case ":$PATH:" in
    *":$PREFIX/bin:"*) ;;
    *) echo "note: add $PREFIX/bin to PATH" ;;
esac
