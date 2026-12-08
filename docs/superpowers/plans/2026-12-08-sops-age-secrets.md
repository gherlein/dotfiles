# sops + age encrypted secrets Implementation Plan

> **For agentic workers:** Steps use checkbox (`- [ ]`) syntax for tracking. Steps marked **(user)** need a human at the terminal or at the YubiKey; an agent must not try them, and by design cannot complete them.

**Goal:** Encrypt the per-service credential files in `~/.secrets/*.env` with sops + age so a process running as the user (including a coding agent) can no longer read them. Decrypting needs a YubiKey touch, or a passphrase typed at the terminal.

**Architecture:** Encrypted sops dotenv files live in a shared stow package in `~/dotfiles-private` (`secrets/.secrets/*.env`) and are stowed as symlinks into `~/.secrets/`. `_with_secrets` in `~/dotfiles/bash/.bash_common` decrypts them on demand inside a subshell and `exec`s the wrapped command. Each file is encrypted to several age recipients; any one of them can decrypt it.

**Tech Stack:** sops 3.13.3 (static binary), age 1.2.x (apt), age-plugin-yubikey 0.5.0, pcscd, yubikey-manager, GNU Stow, bash.

**Background:** `~/gch-notes/securing-secrets.md`.

**Installer:** `~/dotfiles/scripts/bin/install-secrets-tools.sh`. It installs all of the above with pinned sha256s, enables `pcscd.socket` and adds a polkit rule so the YubiKey works from SSH sessions.

## Decisions

- **europa goes first.** helios and io follow by adding recipients with `sops updatekeys`; nothing needs re-encrypting by hand.
- **The YubiKey plugs into europa.** BrightSign is expected to supply company YubiKeys. The user is next to europa even when working over SSH from helios, so touch policy is **`always`**, PIN policy `once`.
- **Recipients for europa:**

  | Recipient | Role |
  |---|---|
  | `europa-yubikey` | Normal use: PIN + touch per decrypt. Added when the key arrives. |
  | `europa-passphrase` | Fallback when the key is unplugged, broken or returned. age key encrypted with `age -p`. |
  | `offline-backup` | Recovery only. Private half kept offline, never on a host. |

- **No backup YubiKey is needed.** The offline backup key covers a lost or reclaimed YubiKey. Worst case if every key is lost: reset the device and service passwords (all of them can be reset).
- **Company YubiKey caveats:** use a retired PIV slot (82-95, the age-plugin-yubikey default) so BrightSign's own slots stay free. Ask IT before generating if they set the PIV PIN or management key. Check that personal secrets on company hardware are acceptable. BrightSign can take the key back, which is why the passphrase and backup recipients are required.
- **Passphrase prompts never cache.** A cached unlock would give agents access again.
- **age-plugin-yubikey is pinned to 0.5.0, not 0.6.0.** 0.6.0 was released 2026-12-03 and defaults to new tagged recipients (`age1tag1..`, `age1tagpq1..`) that sops's built-in age library may not support. Revisit later.

## Global Constraints

- No plaintext secret is ever written inside a git working tree. Conversions pipe straight into `sops encrypt`.
- Secret values are never printed; comparisons use sha256 per key.
- Commit only when the user asks. `~/dotfiles` and `~/dotfiles-private` are separate repos.
- No `eval` or `source` of decrypted content anywhere.

## Review Focus

- **Values with `$ # ; " '`, spaces, `=` and a trailing backslash** must round-trip exactly through encrypt, decrypt and the loader. (Task 2)
- **A missing file, failed decrypt, wrong passphrase or cancelled touch** must stop the wrapper, and the wrapped command must not run. (Task 5)
- **No terminal (agent shell):** the passphrase fallback must fail at once, not hang. (Task 5)
- **The decrypted passphrase key** must not appear in any process's environment (`/proc/<pid>/environ`) or on disk. (Task 4)

---

### Task 1: Install the tools on europa

- [ ] **(user)** Run `~/dotfiles/scripts/bin/install-secrets-tools.sh` (needs sudo).
- [ ] Check versions: `sops --version` shows 3.13.3, `age --version`, `age-plugin-yubikey --version` shows 0.5.0, `ykman --version`.
- [ ] `systemctl status pcscd.socket` is active. The polkit rule `/etc/polkit-1/rules.d/50-pcscd-$USER.rules` exists.
- [ ] Once a YubiKey is plugged in: `ykman list` and `ykman piv info` work **from an SSH session** (this tests the polkit rule).

### Task 2: Check sops behavior on this version

Work in a scratch directory with throwaway keys and fake values.

- [ ] Dotenv comments survive encrypt and decrypt.
- [ ] Values with `$ # ; " '`, spaces, `=`, a trailing backslash and a leading `#` come back exactly (compare by sha256).
- [ ] An empty value round-trips.
- [ ] Find out whether sops can decrypt with a **passphrase-protected identity file** in `SOPS_AGE_KEY_FILE` (it should prompt on the terminal). If it can, the Task 4 loader can set `SOPS_AGE_KEY_FILE` directly and skip the `age -d` step.
- [ ] Find out whether `SOPS_AGE_KEY_FILE=/dev/fd/N` (a process substitution) works, so an unlocked key can be passed without being exported.
- [ ] With a YubiKey identity file listed alongside another identity and the key **unplugged**: does sops fall through to the other identity, or stop? This decides whether the loader must pick the identity itself.

### Task 3: Keys and repo layout

- [ ] **(user)** Offline backup key: `age-keygen -o backup.txt` on a machine you trust. Write down the public key (`age1...`). Print the private key or store it offline, then `shred -u backup.txt`.
- [ ] **(user)** europa passphrase key: `mkdir -p ~/.config/sops/age && age-keygen | age -p -o ~/.config/sops/age/europa.age`. Use a long passphrase. Note the public key age-keygen prints on stderr.
- [ ] Create `~/dotfiles-private/.sops.yaml`:

  ```yaml
  creation_rules:
    - path_regex: secrets/\.secrets/.*\.env$
      age: >-
        <offline-backup public key>,
        <europa-passphrase public key>
  ```

- [ ] Create the stow package folder `~/dotfiles-private/secrets/.secrets/`. Make sure `~/.secrets` stays a real folder (permissions 700) so stow fills it with symlinks instead of replacing it with one symlink to the repo. If needed, keep a tracked placeholder in `~/.secrets` or use stow's `--no-folding`.

### Task 4: Loader in `.bash_common`

Replace `_with_secrets` in `~/dotfiles/bash/.bash_common`:

- [ ] Syntax: always `_with_secrets FILE... -- CMD...`. Without `--`, error out.
- [ ] Choose the identity:
  - If `ykman list` shows a YubiKey and `~/.config/sops/age/europa-yubikey.txt` exists, use `SOPS_AGE_KEY_FILE` set to that file.
  - Otherwise, if stdin or `/dev/tty` is unavailable, fail with a clear message (agent shells end here).
  - Otherwise unlock `~/.config/sops/age/europa.age` **once per wrapper call** with `age -d` (it prompts on `/dev/tty`). Keep the key in a local shell variable and hand it to sops through `/dev/fd` (from Task 2), not an exported `SOPS_AGE_KEY`.
  - If Task 2 shows sops handles both cases itself, simplify to match.
- [ ] For each file: a missing or unreadable file stops with an error. Run `sops decrypt --input-type dotenv --output-type dotenv FILE`; a non-zero exit stops with an error.
- [ ] Parse the output with `while IFS= read -r line`: skip blank lines and `#` comments, split at the first `=`, check the key matches `^[A-Za-z_][A-Za-z0-9_]*$`, then `export "$key=$value"`.
- [ ] Wrappers:
  - `pctl()`: `netgear.env shelly.env -- pctl`. Two files means two YubiKey touches with policy `always`. Either accept that or merge them into one `pctl.env`.
  - `gofi()`: `unifi.env -- gofi`. Fixes the missing `--`. Move the UniFi console picker (shell code, which dotenv cannot hold) out of `unifi.env` into `gofi()`.
  - `gogl()` and `withbsn`: unchanged apart from the new loader.
- [ ] Check: while a wrapped command runs, `cat /proc/<sops pid>/environ` and `/proc/<wrapped pid>/environ` show no age key.

### Task 5: Convert and cut over on europa

- [ ] europa clean-up first: delete the commented-out `#export UNIFI_PASSWORD=...` line from `~/.secrets/unifi.env` (do not encrypt it). Change the UniFi password if it is still in use.
- [ ] For each `~/.secrets/*.env`, in a clean `env -i bash`: source it, dump only its own variables as `KEY=value`, and pipe that into `sops encrypt --input-type dotenv --output-type dotenv /dev/stdin > ~/dotfiles-private/secrets/.secrets/<name>.env`. Skip `envrc.backup-*` and `jira-from-home-envrc.env`, or decide on each.
- [ ] Compare each key's sha256 with the plaintext original.
- [ ] `grep` the repo for any plaintext values (from the sha256 list, not by printing them): none found. Every value line contains `ENC[AES256_GCM,`.
- [ ] Move the plaintext files to `~/.secrets/plaintext-pre-sops-2026-12-08/` (permissions 700).
- [ ] `make -C ~/dotfiles-private install`, then open a new shell.

### Task 6: Verify on europa

- [ ] A new interactive shell and an agent shell have none of the credential variables.
- [ ] `sops decrypt` works on every file with the passphrase key.
- [ ] In an agent shell, a wrapped command fails at once without hanging.
- [ ] Read-only live checks: `gofi clients list`, `pctl config check` (also answers why the Shelly passwords show as unset), `gogl clients list` where reachable, one `withbsn` listing.
- [ ] Temporarily rename one encrypted file: the wrapper fails and the command does not run.
- [ ] **(user)** After a few days of normal use: `shred -u` the plaintext backups.

### Task 7: Add the YubiKey (when the company key arrives)

- [ ] **(user)** Check with IT about the PIV PIN and management key and whether personal use is allowed.
- [ ] **(user)** `age-plugin-yubikey` (interactive): pick a retired slot, touch policy **always**, PIN policy **once**. Save the identity stub to `~/.config/sops/age/europa-yubikey.txt` (the stub only names the slot; it is not secret).
- [ ] Add its `age1yubikey1...` recipient to `.sops.yaml`, run `sops updatekeys` on every file, and commit.
- [ ] Verify: with the key plugged in, a wrapped command asks for the PIN once and a touch for each file. Without the key, it falls back to the passphrase.

### Task 8: Other hosts (later)

- [ ] helios: run the installer, create a passphrase key (and a YubiKey identity if helios gets a key), add the recipients, run `sops updatekeys`, then pull, stow and verify as in Task 6.
- [ ] io: same, when wanted.
- [ ] Removing a host: remove its recipient, run `sops updatekeys`, **and change the secrets**, because the old ciphertext stays in git history.
