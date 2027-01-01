#!/usr/bin/env bash
# Install the local run command, leaving the system Tau and mprd untouched.
set -euo pipefail
umask 077
project=$(cd "$(dirname "$0")/.." && pwd)
prefix=${MPRD_PREFIX:-"$HOME/.local"}
fail() { printf '%s\n' "$*" >&2; exit 1; }
if [[ $# != 0 ]]; then
    fail "Use MPRD_PREFIX to select an installation directory. See docs/SDK_QUICKSTART.md."
fi
mkdir -p "$prefix/bin" "$prefix/lib/mprd-local"
prefix=$(cd "$prefix" && pwd)
launcher="$prefix/bin/mprd-local"
if [[ -e $launcher || -L $launcher ]]; then
    [[ -f $launcher && ! -L $launcher ]] && grep -Fxq '# MPRD local launcher v1' "$launcher" ||
        fail "Refusing to replace an unrelated file at $launcher"
fi
stage=$(mktemp -d "$prefix/lib/mprd-local/build.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
verify() {
    local hash
    if command -v sha256sum >/dev/null; then
        hash=$(sha256sum <"$1")
    else
        hash=$(shasum -a 256 <"$1")
    fi
    [[ ${hash%% *} == "$2" ]] || fail "Checksum mismatch. No changes to the launcher."
}

# Only an authorized person may agree to IDNI's terms. Pin the exact text
# independently of both the release package and the caller's acknowledgement.
tau_terms_sha256=2b7f7abfabd69a5214781d4b1327f0c559d1d2dabfe579b84afde2a4132c4632
tau_terms_url=https://raw.githubusercontent.com/IDNI/tau-lang/v0.8.6/LICENSE.md
require_tau_license() {
    local answer
    printf 'Tau 0.8.6 is separately licensed by IDNI AG. Review %s\n' "$tau_terms_url" >&2
    if [[ -n ${MPRD_TAU_ACCEPTED_LICENSE_SHA256:-} ]]; then
        [[ $MPRD_TAU_ACCEPTED_LICENSE_SHA256 == "$tau_terms_sha256" ]] ||
            fail "The previously accepted license does not match Tau 0.8.6."
        return
    fi
    [[ -t 0 && -t 2 ]] || fail "Automatic Tau installation requires prior agreement. See docs/SDK_QUICKSTART.md or provide your licensed TAU_BIN."
    if [[ -n ${MPRD_TAU_LICENSE_FILE:-} ]]; then
        cp -- "$MPRD_TAU_LICENSE_FILE" "$stage/terms"
    else
        curl --proto '=https' --proto-redir '=https' -fsSL --retry 2 "$tau_terms_url" -o "$stage/terms"
    fi
    verify "$stage/terms" "$tau_terms_sha256"
    cat "$stage/terms" >&2
    printf '\nIf authorized, type ACCEPT to agree to the Tau 0.8.6 license and install Tau. Any other response cancels.\n> ' >&2
    IFS= read -r answer && [[ $answer == ACCEPT ]] || fail "Cancelled before installing Tau."
}

# Select the official release archive for this host. Retain libraries and notices.
if [[ -n ${TAU_BIN:-} ]]; then
    tau=$(command -v "$TAU_BIN") || fail "TAU_BIN is unavailable"
    tau=$(cd "$(dirname "$tau")" && pwd)/$(basename "$tau")
else
    case "$(uname -s)-$(uname -m)" in
        Linux-x86_64)
            asset=tau-0.8.6_amd64.deb
            digest=6bf73009802803d8e8cebbae8f061f95a830478fcae6b1764e52f5d545cc85f2 ;;
        Linux-aarch64|Linux-arm64)
            asset=tau-0.8.6_arm64.deb
            digest=df6ee80d6b6ae7abc86905f318bd0e432bb091ff1e60e1486e7ef09680a8a7d0 ;;
        Darwin-arm64)
            asset=tau-0.8.6-darwin-arm64-MacOSFiles.zip
            digest=37c33c92b60ac78c3d0f6fa19fcfb3724a4d0ae39797a00bcfa16fff903da139 ;;
        Darwin-x86_64)
            asset=tau-0.8.6-darwin-x86_64-MacOSFiles.zip
            digest=8c2cc097cac0a4c5be90245ab15018d8ad0c4f4345799167f6a2a28dc40e8e08 ;;
        *) fail "Use TAU_BIN with a compatible Tau 0.8.6 executable on this host." ;;
    esac
    require_tau_license
    package=${MPRD_TAU_ARCHIVE:-"$stage/$asset"}
    if [[ -z ${MPRD_TAU_ARCHIVE:-} ]]; then
        printf 'Fetching the official Tau 0.8.6 release. Its license and notices apply.\n' >&2
        curl --proto '=https' --proto-redir '=https' -fsSL --retry 2 \
          "https://github.com/IDNI/tau-lang/releases/download/v0.8.6/$asset" -o "$package"
    fi
    verify "$package" "$digest"
    case "$asset" in
        *.deb)
            dpkg-deb -x "$package" "$stage/runtime"
            verify "$stage/runtime/usr/share/doc/tau/LICENSE.md" "$tau_terms_sha256"
            tau="$stage/runtime/usr/bin/tau" ;;
        *.zip)
            unzip -q "$package" -d "$stage/runtime"
            verify "$stage/runtime/LICENSE.md" "$tau_terms_sha256"
            tau="$stage/runtime/tau" ;;
    esac
    if [[ -z ${MPRD_TAU_ARCHIVE:-} ]]; then rm -- "$package"; fi
fi
version=$("$tau" --version 2>&1) || fail "Tau could not run. Check runtime libraries."
[[ $version == *"version 0.8.6 ("* ]] || fail "Expected Tau 0.8.6. Received $version"
if [[ -n ${MPRD_PREBUILT:-} ]]; then
    verify "$MPRD_PREBUILT" "${MPRD_PREBUILT_SHA256:?provide the binary digest}"
    install -m 700 "$MPRD_PREBUILT" "$stage/mprd"
else
    command -v cargo >/dev/null || fail "Install Rust with rustup to build from source."
    (
        cd "$project"
        export RISC0_SKIP_BUILD=1 CARGO_PROFILE_DEV_DEBUG=0
        cargo build --locked -p mprd-cli
        install -m 700 "${CARGO_TARGET_DIR:-target}/debug/mprd" "$stage/mprd"
    )
fi

install -m 600 "$project/LICENSE" "$stage/LICENSE"

# Exercise real inputs before selecting this installation. No queue is created.
(
    unset MPRD_CONFIG
    TAU_BIN="$tau" "$stage/mprd" run --state "$project/examples/dispatch/state.json" \
        --candidates "$project/examples/dispatch/proposals.json" --format json
) | grep -q '"status":"preview".*"label":"review"' || fail "Dispatch smoke test failed"
{
    printf '%s\n' '#!/usr/bin/env bash' '# MPRD local launcher v1' 'set -euo pipefail'
    printf 'default_tau=%q\n' "$tau"
    printf 'cli=%q\n' "$stage/mprd"
    cat <<'WRAPPER'
export TAU_BIN=${TAU_BIN:-"$default_tau"}
case "${1:-}" in
    run) exec "$cli" "$@" ;;
    policy)
        case "${2:-}" in
            validate|verify) exec "$cli" "$@" ;;
            *) echo "Use mprd-local policy validate or mprd-local policy verify." >&2; exit 2 ;;
        esac ;;
    --license)
        cat "$(dirname "$cli")/LICENSE"
        echo "Tau 0.8.6 is separately licensed by IDNI AG."
        echo "https://github.com/IDNI/tau-lang/blob/v0.8.6/LICENSE.md" ;;
    --tau-bin) printf '%s\n' "$TAU_BIN" ;;
    ""|-h|--help)
        echo "Also available: mprd-local policy validate, policy verify, --license and --tau-bin"
        exec "$cli" run --help ;;
    *) echo "Use mprd-local run, policy validate or policy verify." >&2; exit 2 ;;
esac
WRAPPER
} >"$stage/launcher"
chmod 700 "$stage/launcher"
mv -f "$stage/launcher" "$launcher"
trap - EXIT
printf 'Installed %s\nPreview passed with Tau 0.8.6. Try mprd-local --help.\n' "$launcher"
