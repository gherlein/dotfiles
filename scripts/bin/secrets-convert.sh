#!/usr/bin/env bash
# secrets-convert.sh - Encrypt plaintext ~/.secrets/*.env files with sops (age).
#
# For each SRC file: source it in a clean shell, collect only the variables it
# defines, and pipe them as KEY=value lines straight into "sops encrypt". No
# plaintext is written to disk. Recipients come from the .sops.yaml that
# applies to DEST_DIR (sops --filename-override).
#
# Then it decrypts each new file once and compares every value with the
# original by sha256 (values are never printed). Decrypting uses the host's
# passphrase key (~/.config/sops/age/<host>.age, asks once) unless
# SOPS_AGE_KEY_FILE is already set.
#
# Usage: secrets-convert.sh [--verify] [--exclude VAR]... DEST_DIR SRC.env...
#   --exclude VAR   leave VAR out (e.g. UNIFI_CONSOLE_ID, which unifi.env
#                   computes from the network instead of storing)
#   --verify        do not encrypt; only check existing DEST files against SRC
#
# Refuses to overwrite an existing DEST file, and refuses values containing a
# newline (sops dotenv cannot hold them).

set -euo pipefail
umask 077
export SOPS_DISABLE_VERSION_CHECK=1

die() { echo "secrets-convert: $*" >&2; exit 1; }
tmpfile=""
trap '[[ -n "$tmpfile" ]] && rm -f "$tmpfile"' EXIT

excludes=()
verify_only=0
while [[ "${1:-}" == --* ]]; do
    case "$1" in
        --exclude) excludes+=("$2"); shift 2 ;;
        --verify)  verify_only=1; shift ;;
        *)         die "unknown option: $1" ;;
    esac
done
[[ $# -ge 2 ]] || { sed -n '2,20p' "$0"; exit 2; }
dest_dir="$(cd "$1" 2>/dev/null && pwd)" || die "no such folder: $1"; shift
command -v sops >/dev/null || die "sops not installed"

# sops looks for .sops.yaml from the current directory; find the one that
# governs DEST_DIR instead, by walking up from it.
sops_config=""
d="$dest_dir"
while [[ "$d" != / ]]; do
    [[ -f "$d/.sops.yaml" ]] && { sops_config="$d/.sops.yaml"; break; }
    d="$(dirname "$d")"
done
[[ -n "$sops_config" ]] || die "no .sops.yaml above $dest_dir"

# Prints the variables SRC exports, NUL-separated as KEY=value. Only exported
# names count (the files use export or are sourced under set -a), so bash
# internals such as PIPESTATUS are never picked up.
dump_vars() {
    env -i PATH=/usr/bin:/bin HOME="$HOME" bash --noprofile --norc -c '
        before=$(compgen -e | sort)
        set -a; . "$1" >/dev/null 2>&1 || exit 3; set +a
        comm -13 <(printf "%s\n" "$before") <(compgen -e | sort) | while IFS= read -r k; do
            printf "%s=%s\0" "$k" "${!k}"
        done' _ "$1"
}

# Prints "KEY sha256" lines for NUL-separated KEY=value input, sorted.
hash_vars() {
    while IFS= read -r -d '' kv; do
        printf '%s %s\n' "${kv%%=*}" "$(printf '%s' "${kv#*=}" | sha256sum | cut -d' ' -f1)"
    done | sort
}

is_excluded() { local e; for e in "${excludes[@]}"; do [[ "$1" == "$e" ]] && return 0; done; return 1; }

declare -A expected
for src in "$@"; do
    [[ -r "$src" ]] || die "cannot read $src"
    dest="$dest_dir/$(basename "$src")"
    if ((verify_only)); then
        [[ -f "$dest" ]] || die "$dest does not exist"
    else
        [[ ! -e "$dest" ]] || die "$dest already exists; not overwriting"
    fi

    lines=()
    while IFS= read -r -d '' kv; do
        k="${kv%%=*}"
        is_excluded "$k" && continue
        [[ "${kv#*=}" != *$'\n'* ]] || die "$src: $k contains a newline"
        lines+=("$kv")
    done < <(dump_vars "$src")
    ((${#lines[@]} > 0)) || die "$src defines no variables"
    if ((verify_only)); then
        expected["$dest"]=$(printf '%s\0' "${lines[@]}" | hash_vars)
        continue
    fi

    tmpfile="$dest.tmp"
    printf '%s\n' "${lines[@]}" \
        | sops --config "$sops_config" encrypt --input-type dotenv --output-type dotenv \
               --filename-override "$dest" /dev/stdin > "$tmpfile" \
        || die "$src: sops encrypt failed"
    grep -q '^sops_mac=' "$tmpfile" || die "$src: sops output looks wrong"
    mv "$tmpfile" "$dest"; tmpfile=""
    expected["$dest"]=$(printf '%s\0' "${lines[@]}" | hash_vars)
    echo "encrypted: $src -> $dest (${#lines[@]} values)"
done

# Verify: decrypt each file and compare hashes. The unlocked key goes to a
# file in the private runtime dir that is opened and deleted at once; sops
# gets /dev/fd/N. Not a pipe: sops reads the key file once per recipient it
# tries, and a pipe is empty after the first read.
keyfd=""
if [[ -n "${SOPS_AGE_KEY_FILE:-}" ]]; then
    echo "verifying with SOPS_AGE_KEY_FILE=$SOPS_AGE_KEY_FILE (unset it to use the passphrase key)"
else
    pass="$HOME/.config/sops/age/$(hostname -s).age"
    [[ -r "$pass" ]] || die "cannot verify: no SOPS_AGE_KEY_FILE and no $pass"
    tmpfile=$(mktemp "${XDG_RUNTIME_DIR:-/dev/shm}/.secrets-key.XXXXXX")
    age -d "$pass" > "$tmpfile" || die "could not unlock $pass"
    exec {keyfd}<"$tmpfile"
    rm -f "$tmpfile"; tmpfile=""
fi
decrypt() {
    if [[ -n "$keyfd" ]]; then
        SOPS_AGE_KEY_FILE="/dev/fd/$keyfd" sops decrypt --input-type dotenv --output-type dotenv "$1"
    else
        sops decrypt --input-type dotenv --output-type dotenv "$1"
    fi
}

fail=0
for dest in "${!expected[@]}"; do
    out=$(decrypt "$dest") || { echo "VERIFY FAILED (decrypt): $dest" >&2; fail=1; continue; }
    got=$(printf '%s\n' "$out" | grep -v '^#' | grep -v '^$' | tr '\n' '\0' | hash_vars)
    if [[ "$got" == "${expected[$dest]}" ]]; then
        echo "verified:  $dest (every value matches by sha256)"
    else
        echo "VERIFY FAILED (values differ): $dest" >&2; fail=1
    fi
done
exit $fail
