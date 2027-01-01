# Installing pezate

This page describes every way to install pezate, how the install script works, and how to configure pezate by hand. For the short version, see [Install and first steps](README.md#install-and-first-steps) in the README.

pezate v0.5 is a preview release for test, development and personal machines (protection levels Protect-0 and Protect-1) only. Read [This is a preview](README.md#this-is-a-preview) before you install it.

## Contents

- [Before you install](#before-you-install)
- [Install with the install script](#install-with-the-install-script)
- [Build from source](#build-from-source)
- [After installing](#after-installing)
- [Configure by hand](#configure-by-hand)

## Before you install

pezate v0.5 runs on Ubuntu 24.04 LTS (amd64) only, with `/` on btrfs and snapper. Prepare the machine as described in [Preparing Ubuntu Server for pezate](docs/prepare-btrfs-ubuntu.md). On hosts declared Protect-0 (disposable machines you can rebuild from scratch) whose `/` is on ext4 or another file system where pezate cannot take a snapshot, pezate can use the experimental diff backup instead, which may not put the system back completely; see [Diff backup (experimental)](README.md#diff-backup-experimental). Try pezate on a throwaway virtual machine first, and back up anything you want to keep before letting pezate change a machine.

The pezate package depends, among others, on PackageKit, on openssh-client (approvals are signed with `ssh-keygen`), on apt and on passwd (the guided setup adds you to the `pezate-admin` group with `usermod`), and recommends snapper, btrfs-progs and sudo; apt installs recommended packages by default. The guided setup uses sudo when you run `pezate` as a user other than root; without sudo, an administrator can run `pezate` as root to start it.

## Install with the install script

pezate is not in Ubuntu's own archive. It is published as `.deb` packages for Ubuntu 24.04 LTS in pezate's own apt repository, whose index is signed. The install script `install_pezate.sh`, attached to each release, adds that repository and its repository key and installs pezate with apt. It checks the key against this fingerprint, which is also in [SECURITY.md](SECURITY.md) and in the release notes:

```
9AFB01870A1386AD32A69A8C2ABA31D12F40F71B
```

The same fingerprint is written in the script. If you download the script and read it before you run it, check that the fingerprint in the script is this value.

If a signing key we use for release tags or the apt repository is exposed or replaced, we publish a security advisory in this repository and a note on the releases page, with the new key fingerprint and the steps to remove the old key and check the new one by another way. We do not promise how quickly.

Run the script as your normal user, not with `sudo`; it asks for `sudo` once, for the steps that need root. It shows what it will add and asks `Continue? [Y/n]` before it changes anything: Enter alone or `y` goes on; `n`, any other answer, or the end of input stops, and nothing has been changed. `-y` skips the question and is passed to `apt-get install`; through a pipe, use `... | bash -s -- -y`. It asks on the terminal: without a terminal and without `-y`, it stops. If the key cannot be fetched, or does not match the fingerprint, it stops before `sudo`, and nothing has been changed. If `apt-get update` then reports any error (also one from another apt source on your system), or the repository's index cannot be found, it removes the files it added in this run and installs nothing. If `apt-get install` itself fails, the repository stays configured; run `sudo apt-get install pezate` again. If, when you run it again, it finds the key, the source or the pin file already there with other content, or as a symbolic link, it stops and leaves the decision to you. It installs the newest pezate in the repository, which can be newer than the release the script is attached to. Later fixes arrive with `apt upgrade`. At the end, under the heading `== Next steps ==`, it prints three short paragraphs on what to do next, in the language of your locale (the first of `LC_ALL`, `LC_MESSAGES` and `LANG` that is set; UTF-8 locales only) when that is Chinese, French, German, Spanish, Japanese or Korean, and in English otherwise or if that fails. Going back to an earlier version is not supported: an earlier executor that finds the state this version wrote approves and applies nothing, and `pezate status` warns `state_from_newer_version`. An earlier version may instead refuse the saved state as `bad_state` and not start (the journal shows `restore_failed (bad_state)`). Upgrade forward instead.

To remove pezate and the repository later, run `sudo apt purge pezate`, then `sudo rm /etc/apt/sources.list.d/pezate.sources /etc/apt/preferences.d/pezate /etc/apt/keyrings/pezate.gpg` and `sudo apt update`; [After installing](#after-installing) lists these steps too. See [Stopping and uninstalling](README.md#stopping-and-uninstalling) for what removal keeps.

### Verify it, read it, then run it

Each release attaches `SHA256SUMS` and its signature `SHA256SUMS.asc`. `SHA256SUMS` lists the sha256 of three files: `install_pezate.sh`, the `.deb` and its SBOM (`.spdx.json`). The signature is made with the same repository key whose fingerprint is shown above; `SHA256SUMS.asc` itself is not listed in `SHA256SUMS`. Check the key, the signature and the script before you run it:

```sh
V=v0.5.2
B=https://github.com/pezate/pezate/releases/download/$V
curl --proto '=https' --tlsv1.2 -fsSLO "$B/install_pezate.sh"
curl --proto '=https' --tlsv1.2 -fsSLO "$B/SHA256SUMS"
curl --proto '=https' --tlsv1.2 -fsSLO "$B/SHA256SUMS.asc"
curl --proto '=https' --tlsv1.2 -fsSL -o pezate-archive-key.asc https://pezate.github.io/packages/pezate-archive-key.asc
G=$(mktemp -d)
gpg --homedir "$G" --batch --no-autostart --show-keys --with-colons pezate-archive-key.asc | grep '^pub:'
gpg --homedir "$G" --batch --no-autostart --show-keys --with-colons pezate-archive-key.asc | awk -F: '$1 == "fpr" { print $10 }'
gpg --homedir "$G" --batch --no-autostart --dearmor < pezate-archive-key.asc > pezate.gpg
gpgv --homedir "$G" --keyring ./pezate.gpg SHA256SUMS.asc SHA256SUMS
grep ' install_pezate.sh$' SHA256SUMS | sha256sum --strict --check -
rm -r "$G"
less install_pezate.sh
bash install_pezate.sh
```

Check each result. If one of them is wrong, stop: do not run the script, and report it as described in [SECURITY.md](SECURITY.md).

- The first `gpg` line must print exactly one line, starting with `pub:`: the file holds exactly one key (gpg may also print notes such as `gpg: keybox ... created`; these are not part of the output checked here). In this first `gpg` output, the second field of the `pub:` line must be `-`, `o` or `q`, or empty; the script refuses any other value, such as `r` (revoked) or `e` (expired).
- The second `gpg` line must print exactly one line: the fingerprint shown above. A second line means the file holds a subkey; the script refuses that too. Compare the fingerprint with [SECURITY.md](SECURITY.md) as well, not only with this page.
- `gpgv` must print `Good signature` and exit with 0 (`echo $?` right after it prints `0`). `--keyring ./pezate.gpg` makes gpgv use only this key; without `--keyring`, gpgv reads its default trusted keyring. `--homedir "$G"` points it at an empty directory, so your own keyrings stay out as well. Keep the `./` in `./pezate.gpg`: without a slash, gpgv looks for the keyring in its home directory.
- `sha256sum` must print `install_pezate.sh: OK`. The `grep` passes it only the line for the file you downloaded.
- Reading the script is the last step: check that the fingerprint written in it is the one above.

The packages the script installs are checked by apt itself: apt accepts them only from the repository index signed with the same key, on every `apt update`. They need no `sha256sum` step.

To install a downloaded `.deb` by hand instead, fetch the key, `SHA256SUMS` and `SHA256SUMS.asc` and check them as above, then:

```sh
curl --proto '=https' --tlsv1.2 -fsSLO "$B/pezate_0.5.2-1.ubuntu24.04.1_amd64.deb"
grep ' pezate_0.5.2-1.ubuntu24.04.1_amd64.deb$' SHA256SUMS | sha256sum --strict --check -
sudo apt-get install ./pezate_0.5.2-1.ubuntu24.04.1_amd64.deb
```

The file name has a `.` where the package version has a `~`; once installed, `apt` and `dpkg` show the version as `0.5.2-1~ubuntu24.04.1`.

A `.deb` installed this way does not add the repository, so later fixes do not arrive with `apt upgrade`. You have to fetch and check each new release yourself.

### Or in one line

If you accept running the script without verifying or reading it first:

```sh
curl --proto '=https' --tlsv1.2 -fsSL https://github.com/pezate/pezate/releases/download/v0.5.2/install_pezate.sh | bash
```

This trusts HTTPS and the GitHub release page, and nothing above is checked. The key check inside the script still runs, but it compares the key with a fingerprint written in the same script, so it does not protect you against a replaced script.

### Check the pinning

The script also pins the pezate repository so that apt takes only pezate from it. To check, run `apt-cache policy pezate`: it shows priority 500 on the line with the pezate version (for example `*** 0.5.2-1~ubuntu24.04.1 500`). The file `/etc/apt/preferences.d/pezate` holds the rule that gives every other package from that repository priority `-1`, so apt never installs them.

### Add the repository by hand

To add the repository without the script, first fetch the key and check it as in [Verify it, read it, then run it](#verify-it-read-it-then-run-it): the `curl` line for `pezate-archive-key.asc`, `G=$(mktemp -d)`, the three `gpg` lines and their results. Then write the same three files the script writes:

```sh
sudo install -d -o root -g root -m 0755 /etc/apt/keyrings
sudo install -o root -g root -m 0644 pezate.gpg /etc/apt/keyrings/pezate.gpg
printf '%s\n' \
  '# Added by install_pezate.sh: the pezate preview repository.' \
  '# Remove this file, /etc/apt/keyrings/pezate.gpg and /etc/apt/preferences.d/pezate to remove it.' \
  'Types: deb' 'URIs: https://pezate.github.io/packages' 'Suites: noble' \
  'Components: main' 'Architectures: amd64' 'Signed-By: /etc/apt/keyrings/pezate.gpg' \
  | sudo tee /etc/apt/sources.list.d/pezate.sources > /dev/null
printf '%s\n' \
  'Explanation: Added by install_pezate.sh. From the pezate repository only the' \
  'Explanation: package pezate may be installed; any other package from it is refused.' \
  'Package: pezate' 'Pin: origin "pezate.github.io"' 'Pin-Priority: 500' '' \
  'Explanation: Every other package from the pezate repository.' \
  'Package: *' 'Pin: origin "pezate.github.io"' 'Pin-Priority: -1' \
  | sudo tee /etc/apt/preferences.d/pezate > /dev/null
sudo apt-get update --error-on=any
sudo apt-get install pezate
rm -r "$G"
```

The files must end up `root:root` and mode `0644`, as the script places them. Check with `ls -l /etc/apt/keyrings/pezate.gpg /etc/apt/sources.list.d/pezate.sources /etc/apt/preferences.d/pezate`.

These lines write the same bytes as the script, comment lines included. That is why the comments name `install_pezate.sh`. If you run the script later, it finds the same content and keeps it; it stops when a file is already there with other content, or as a symbolic link. Later fixes arrive with `apt upgrade`, as with the script.

## Build from source

Instead of the install script, you can build pezate from this source tree and install it as a local Debian package with `./install.sh`. This works on **Ubuntu 24.04 amd64 only** for now; on other systems the script says why and stops.

1. **Verify the source first.** The script cannot verify itself. Check the signed release tag before you run it; only the signed tag covers the source (the release hashes cover the published files, not the source tree). The tag is signed with the maintainer's release tag key; its fingerprint is in [SECURITY.md](SECURITY.md#release-tag-signing-key). Check that the fingerprint has the same value through a path outside this repository, such as the GitHub release page. Comparing it only with a value in the same checkout is not enough, because whoever replaced the tree could replace that value too. After the clone in step 2, and before `./install.sh`, import the key and check the tag:

   ```sh
   gpg --show-keys keys/release-tag-key.asc   # compare the fingerprint
   gpg --import keys/release-tag-key.asc
   git tag -v v0.5.2
   ```

   Read `install.sh` before running it.
2. **Run it as your normal user**, not as root (it refuses root and asks for `sudo` once, for `apt-get install` only):

   ```sh
   git clone https://github.com/pezate/pezate.git
   cd pezate
   ```

   Check the tag as in step 1 here, then:

   ```sh
   git checkout v0.5.2
   ./install.sh
   ```

If no new enough Rust toolchain or build package is installed, the script prints one `sudo apt-get install ...` line (for example `sudo apt-get install cargo-1.85 rustc-1.85`) and stops; run it, then run `./install.sh` again. The script shows what it will do and waits for Enter, builds with `cargo build --release --locked` as you, packages a `.deb` with the same file list as the release package, and runs `sudo apt-get install` on it (this is when `sudo` asks for your password, after the build). It never downloads Rust tools, never adds apt sources or keys, and never asks for or places a key for an AI service. Removal and upgrades are plain apt (removal is refused while a diff backup is being restored; see [Stopping and uninstalling](README.md#stopping-and-uninstalling)); an official package of the same or a later version replaces the local build.

**Upgrading from a build earlier than this preview.** At its first start the new executor moves its saved state to format 19, which an older executor does not read. Procedures that carry the step words of before the rename to Level-A and Level-B are set aside: one still waiting (`pending`, `awaiting_second` or `approved`) becomes `invalid` with the reason `plan_words_renamed` and is not applied, so it has to be planned again; a hand-off that carries such a word is dropped. A procedure that was being applied is rolled back in full to its snapshot, and one that was rolling back needs attention (`rollback_interrupted`). The audit log records this in the `state_upgraded` event.

For every step and option, see [Getting started](docs/getting-started.md#install-from-source).

## After installing

Run `pezate` in a terminal. Until a configuration has been applied, it starts the guided setup; see [First steps](README.md#first-steps) in the README. When `/etc/pezate/pezate.toml` declares no protection level, the setup asks you to choose one (it keeps a level that is declared). Do not run `sudo pezate-config-apply` first: once a configuration has been applied, the setup no longer starts. The setup also creates your approval key `~/.config/pezate/approval_ed25519` as you with `ssh-keygen` (or checks the pair already there) and, after your `y` on its root screen, registers its public key in `/etc/pezate/signers.d/` and adds you to `pezate-admin`; log out and log in again before you approve. The setup does not turn on automatic approval and prints nothing about it; `pezate help` names the command for that, `sudo pezate-config-apply --auto-policy` (see [Automatic approval](README.md#automatic-approval-protect-0-only)). After your `y` on the root screen, it also creates the snapper configuration for `/` when there is none, adds the executor's user to its `ALLOW_USERS` and restarts the executor, where the host allows it; see [Run the guided setup](docs/getting-started.md#run-the-guided-setup) for what it does and what you do by hand when it cannot. Before `ssh-keygen` makes a new key, the setup drops anything typed ahead and waits for Enter. When the AI service gave no proposal, the setup's stop line names the code, the HTTP status's three digits when there is one, and what to check (exit status 29). Every stop before the root screen, and an answer other than `y` on the root screen, ends with `pezate did not change anything in /etc/pezate during this setup, so there is nothing to remove or undo. Run pezate again to start over.` and `To configure pezate by hand instead, see pezate help.`, and, when the approval key the setup made stays in `~/.config/pezate`, a line that says so (see [If it stops](docs/getting-started.md#if-it-stops)). To configure pezate without the guided setup, follow [Configure by hand](#configure-by-hand) instead.

Later fixes arrive with your usual system updates: `sudo apt update && sudo apt upgrade`.

To remove pezate, run `sudo apt purge pezate`. If you installed it with `install_pezate.sh` or added the repository by hand, then also remove the repository: `sudo rm /etc/apt/sources.list.d/pezate.sources /etc/apt/preferences.d/pezate /etc/apt/keyrings/pezate.gpg` and `sudo apt update`. See [Stopping and uninstalling](README.md#stopping-and-uninstalling) for what removal keeps.

## Configure by hand

Use this if you have no AI API key, or prefer not to use the guided setup. Use it also to change the configuration later: once a configuration has been applied (step 2 below does that), `pezate setup` says so and stops (exit status 6), and `pezate` alone prints the usage text instead of starting the setup.

**1. Allow yourself to approve.** Only members of the `pezate-admin` group can approve, and each approval is signed with a key you hold. The guided setup does this step for you: it creates your approval key at the default path below (or checks the one there) and, after your `y` on its root screen, registers its public key in `/etc/pezate/signers.d/` and adds you to `pezate-admin`. Do it by hand, as below, when you configure without the setup, when the setup could not do it and printed how to do it by hand, or to add another approver later. The full steps are in [2. Allow yourself to approve](docs/getting-started.md#2-allow-yourself-to-approve).

```sh
sudo usermod -aG pezate-admin "$USER"   # log out and back in afterwards
```

Until you log in again, the `pezate` commands stop with `permission denied` and ask whether this user is in the `pezate-admin` group.

Approvals are signed with an SSH key. We recommend an ed25519 key at the default path, `~/.config/pezate/approval_ed25519`: `pezate approve`, `pezate rollback` and `pezate keep` use it when you leave out `--key`. Run this as yourself, not with `sudo`; `ssh-keygen` asks you to choose a passphrase. The passphrase is required: the guided setup, `pezate approve`, `pezate rollback`, `pezate keep` and the signing of an automatic-approval policy refuse an approval key without one (`approval_key_no_passphrase`). You type it at your terminal each time you sign; pezate does not read or keep it, only `ssh-keygen` does. pezate checks only that the key does not open with an empty passphrase; it cannot see how strong the passphrase is. If you forget it, pezate cannot recover it: make a new key and register it again. The `chmod go-w` lines take write access for group and others away from your home directory, `~/.config`, `~/.config/pezate` and the `.pub` file, which pezate requires:

```sh
mkdir -p ~/.config/pezate
chmod go-w ~ ~/.config ~/.config/pezate
ssh-keygen -t ed25519 -f ~/.config/pezate/approval_ed25519
chmod go-w ~/.config/pezate/approval_ed25519.pub
```

To sign with a key you already have (for example `~/.ssh/id_ed25519`), skip this and pass `--key <path>` to each of those commands instead. pezate does not read the private key; `ssh-keygen` does when it signs.

Register the public key you will sign with. pezate packages do not create `/etc/pezate/signers.d/`; create it as root, and place the key there as a file of its own:

```sh
sudo install -d -o root -g root -m 0755 /etc/pezate/signers.d
sudo install -o root -g root -m 0644 ~/.config/pezate/approval_ed25519.pub /etc/pezate/signers.d/alice.pub
```

The rules for the files in that directory are in [Approvers and signing keys](README.md#approvers-and-signing-keys). Until a key is there, nobody can approve.

**2. Configure** the AI endpoint (`[ai] endpoint`, the base URL; pezate adds `/chat/completions` itself), the model name (`[ai] model`), the protection level of this machine (`[host] protection_level`, `"PL0"` or `"PL1"`) and your allowlist in `/etc/pezate/pezate.toml` (see [Configuration](README.md#configuration)). [Getting started](docs/getting-started.md#3-configure) lists the few lines you need to change; the other settings can keep their defaults. Then apply the allowlist:

```sh
sudo pezate-config-apply
```

This turns the allowlist of units into polkit rules. polkit does not limit package updates; pezate's planner checks them against the package allowlist, and the executor also checks each package step against the packages you list (`allow.packages`): it refuses a procedure with a package step that your configuration does not allow (`package_not_allowed`) and checks again just before it runs (see [Limits we accept](docs/security-model.md#limits-we-accept)).

**3. Place the API key.** Put the model endpoint's API key in its own file, readable only by root (the format of the file is in [AI model](README.md#ai-model)):

```sh
sudo install -o root -g root -m 0600 <file> /etc/pezate/ai.d/api-key
```

Then continue with [Your first procedure](README.md#your-first-procedure) in the README.
