#!/usr/bin/env bash
# install-secrets-tools.sh - Install the tools for sops + age encrypted ~/.secrets,
# with an optional YubiKey identity (age-plugin-yubikey).
#
# Installs:
#   age, pcscd, yubikey-manager (ykman)   from apt
#   sops                                   pinned static binary -> /usr/local/bin/sops
#   age-plugin-yubikey                     pinned .deb from GitHub releases
# and enables pcscd. For YubiKey use from SSH sessions it also adds:
#   - a polkit rule so this user can reach the smart card (PIV, used by
#     age-plugin-yubikey); pcscd's default policy only allows the active local
#     session.
#   - a udev rule giving the plugdev group the YubiKey's FIDO device nodes
#     (/dev/hidraw*, used by ssh ecdsa-sk / ed25519-sk keys). Without it, SSH
#     sessions only get access while someone is logged in at the console.
#
# Every download is checked against a sha256 pinned below before it is installed.
# Idempotent: re-running skips what is already at the pinned version.
#
# Usage: install-secrets-tools.sh [--no-polkit] [--no-udev]
#
# Version notes:
#   sops 3.13.3: needs >= 3.10 for age plugin support. Upstream's checksums file
#     covers the static binaries but not the .debs, so the binary is installed.
#   age-plugin-yubikey 0.5.0: the newest release with a Linux .deb before 0.6.0.
#     0.6.0 (2026-12-03) defaults to new "tagged" recipient types (age1tag1..,
#     age1tagpq1..) that sops's built-in age library may not handle; revisit it
#     once it has settled and sops is confirmed to work with it.
#     0.5.0 has no arm64 build; on arm64 build it with cargo instead.

set -euo pipefail

# Keep "sops --version" from calling GitHub to check for a newer release.
export SOPS_DISABLE_VERSION_CHECK=1

SOPS_VERSION=3.13.3
declare -A SOPS_SHA256=(
    [amd64]=e5bec3346a873ae91d871550f3e698c1aad962aff462a080e40f25fde17fef6b
    [arm64]=53b0abacd38ef1b12a66d6c100956691b9cefce018d91f81e73ddf7438b94d77
)

AGE_YK_VERSION=0.5.0
declare -A AGE_YK_SHA256=(
    [amd64]=bf7a02418de04b3d3df9791e185d493eb344829bca4009247a41bc4d7630b47f
)

POLKIT_RULE="/etc/polkit-1/rules.d/50-pcscd-${USER}.rules"
UDEV_RULE=/etc/udev/rules.d/70-yubikey-fido.rules
FIDO_GROUP=plugdev

info()  { echo "[INFO]  $*"; }
ok()    { echo "[OK]    $*"; }
warn()  { echo "[WARN]  $*"; }
die()   { echo "[ERROR] $*" >&2; exit 1; }

DO_POLKIT=1
DO_UDEV=1
for arg in "$@"; do
    case "$arg" in
        --no-polkit) DO_POLKIT=0 ;;
        --no-udev)   DO_UDEV=0 ;;
        -h|--help)   sed -n '2,30p' "$0"; exit 0 ;;
        *)           die "unknown argument: $arg" ;;
    esac
done

command -v apt-get >/dev/null || die "this script is for Debian/Ubuntu (no apt-get found)"
command -v curl    >/dev/null || die "curl is required: sudo apt install curl"
[[ $EUID -ne 0 ]] || die "run as your normal user (it uses sudo); the polkit rule is written for \$USER"
command -v sudo    >/dev/null || die "sudo is required"

ARCH="$(dpkg --print-architecture)"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# fetch URL DEST SHA256: download and refuse anything that doesn't match the pin.
fetch() {
    local url="$1" dest="$2" want="$3" got
    curl -fsSL --proto '=https' --tlsv1.2 -o "$dest" "$url" || die "download failed: $url"
    got="$(sha256sum "$dest" | awk '{print $1}')"
    [[ "$got" == "$want" ]] || die "checksum mismatch for $url
  expected $want
  got      $got"
    ok "checksum verified: ${url##*/}"
}

install_apt_packages() {
    local pkgs=(age pcscd yubikey-manager) missing=()
    for p in "${pkgs[@]}"; do
        dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -q 'install ok installed' || missing+=("$p")
    done
    if ((${#missing[@]} == 0)); then
        info "apt packages already installed: ${pkgs[*]}"
    else
        info "Installing from apt: ${missing[*]}"
        sudo apt-get update
        sudo apt-get install -y "${missing[@]}"
    fi
    sudo systemctl enable --now pcscd.socket
    ok "pcscd.socket enabled"
    # pcscd runs as its own user; libccid's udev rule gives smart-card devices
    # to group pcscd, but only on "add". Re-run it for a YubiKey that was
    # already plugged in, or PIV fails with LIBUSB_ERROR_ACCESS until a replug.
    sudo udevadm trigger --action=add --subsystem-match=usb --attr-match=idVendor=1050

}

install_sops() {
    local want="${SOPS_SHA256[$ARCH]:-}"
    [[ -n "$want" ]] || die "no pinned sops build for architecture $ARCH"
    if command -v sops >/dev/null && sops --version 2>/dev/null | grep -q "sops ${SOPS_VERSION}\b"; then
        info "sops ${SOPS_VERSION} already installed at $(command -v sops)"
        return
    fi
    if dpkg-query -W -f='${Status}' sops 2>/dev/null | grep -q 'install ok installed'; then
        warn "a sops .deb is installed; /usr/local/bin/sops will shadow it on PATH"
    fi
    local name="sops-v${SOPS_VERSION}.linux.${ARCH}"
    info "Installing sops ${SOPS_VERSION} (${ARCH})"
    fetch "https://github.com/getsops/sops/releases/download/v${SOPS_VERSION}/${name}" "$TMP/sops" "$want"
    sudo install -m 0755 "$TMP/sops" /usr/local/bin/sops
    ok "sops installed: $(/usr/local/bin/sops --version 2>/dev/null | head -1)"
}

install_age_plugin_yubikey() {
    local want="${AGE_YK_SHA256[$ARCH]:-}"
    if [[ -z "$want" ]]; then
        warn "no pinned age-plugin-yubikey ${AGE_YK_VERSION} .deb for $ARCH; skipping."
        warn "build it instead: sudo apt install libpcsclite-dev pkg-config && cargo install --locked age-plugin-yubikey"
        return
    fi
    local have
    have="$(dpkg-query -W -f='${Version}' age-plugin-yubikey 2>/dev/null || true)"
    if [[ "$have" == "${AGE_YK_VERSION}-1" ]]; then
        info "age-plugin-yubikey ${have} already installed"
        return
    fi
    local deb="age-plugin-yubikey_${AGE_YK_VERSION}-1_${ARCH}.deb"
    info "Installing age-plugin-yubikey ${AGE_YK_VERSION}"
    fetch "https://github.com/str4d/age-plugin-yubikey/releases/download/v${AGE_YK_VERSION}/${deb}" "$TMP/$deb" "$want"
    # apt resolves the libpcsclite1 dependency; the path must look like a path.
    sudo apt-get install -y "$TMP/$deb"
    ok "age-plugin-yubikey installed: $(age-plugin-yubikey --version 2>/dev/null || echo "$AGE_YK_VERSION")"
}

install_polkit_rule() {
    if ((DO_POLKIT == 0)); then
        info "Skipping polkit rule (--no-polkit)"
        return
    fi
    # pcscd asks polkit before each client connects. Ubuntu's default allows only
    # the active local session, so ykman / age-plugin-yubikey fail over SSH with
    # "access denied". This allows only this one user, from any session.
    local rule
    rule="$(cat <<EOF
// Installed by install-secrets-tools.sh: let ${USER} use the smart card
// (YubiKey PIV) from SSH sessions as well as the local desktop.
polkit.addRule(function(action, subject) {
    if ((action.id == "org.debian.pcsc-lite.access_pcsc" ||
         action.id == "org.debian.pcsc-lite.access_card") &&
        subject.user == "${USER}") {
        return polkit.Result.YES;
    }
});
EOF
)"
    if [[ -f "$POLKIT_RULE" ]] && [[ "$(sudo cat "$POLKIT_RULE")" == "$rule" ]]; then
        info "polkit rule already in place: $POLKIT_RULE"
        return
    fi
    printf '%s\n' "$rule" | sudo tee "$POLKIT_RULE" >/dev/null
    sudo chmod 0644 "$POLKIT_RULE"
    ok "polkit rule written: $POLKIT_RULE (polkit reloads rules automatically)"
}

install_udev_rule() {
    if ((DO_UDEV == 0)); then
        info "Skipping udev rule (--no-udev)"
        return
    fi
    # Yubico's vendor ID is 1050. TAG+="uaccess" keeps the usual desktop-session
    # access; MODE/GROUP add access for SSH sessions via the group.
    local rule
    rule="$(cat <<EOF
# Installed by install-secrets-tools.sh: let the ${FIDO_GROUP} group use YubiKey
# FIDO devices (ssh -sk keys) from SSH sessions, not only the console session.
KERNEL=="hidraw*", SUBSYSTEM=="hidraw", ATTRS{idVendor}=="1050", MODE="0660", GROUP="${FIDO_GROUP}", TAG+="uaccess"
EOF
)"
    if [[ -f "$UDEV_RULE" ]] && [[ "$(cat "$UDEV_RULE")" == "$rule" ]]; then
        info "udev rule already in place: $UDEV_RULE"
    else
        printf '%s\n' "$rule" | sudo tee "$UDEV_RULE" >/dev/null
        sudo chmod 0644 "$UDEV_RULE"
        sudo udevadm control --reload-rules
        sudo udevadm trigger --subsystem-match=hidraw
        ok "udev rule written: $UDEV_RULE (applied to plugged-in devices)"
    fi
    if ! id -nG "$USER" | tr ' ' '\n' | grep -qx "$FIDO_GROUP"; then
        sudo usermod -aG "$FIDO_GROUP" "$USER"
        warn "added $USER to $FIDO_GROUP; log out and back in (or start a new SSH session) for it to apply"
    fi
}

report() {
    echo ""
    echo "================================================================"
    printf '  %-22s %s\n' "age"                "$(age --version 2>/dev/null || echo MISSING)"
    printf '  %-22s %s\n' "sops"               "$(sops --version 2>/dev/null | head -1 || echo MISSING)"
    printf '  %-22s %s\n' "age-plugin-yubikey" "$(age-plugin-yubikey --version 2>/dev/null || echo MISSING)"
    printf '  %-22s %s\n' "ykman"              "$(ykman --version 2>/dev/null || echo MISSING)"
    echo ""
    # Read-only probes. No YubiKey yet is normal; these only report.
    if ykman list 2>/dev/null | grep -q .; then
        ok "YubiKey detected:"
        ykman list | sed 's/^/          /'
        if ykman fido info >/dev/null 2>&1; then
            ok "FIDO2 reachable (ssh -sk keys will work from this session)"
        else
            warn "FIDO2 not reachable from this session; check $UDEV_RULE and $FIDO_GROUP membership"
        fi
    else
        info "No YubiKey detected (fine until the key arrives)."
    fi
    echo ""
    echo "  Next steps (see the sops + age plan in ~/dotfiles/docs/superpowers/plans/):"
    echo "    1. offline backup key:     age-keygen   (store the private half offline)"
    echo "    2. host passphrase key:    age-keygen | age -p -o ~/.config/sops/age/$(hostname -s).age"
    echo "    3. YubiKey (when it arrives): age-plugin-yubikey   (touch policy: always)"
    echo "================================================================"
}

install_apt_packages
install_sops
install_age_plugin_yubikey
install_polkit_rule
install_udev_rule
report
