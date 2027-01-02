# Getting started

> [!WARNING]
> **Preview release: for test, development and personal machines (protection levels Protect-0 and Protect-1) only. Do not use pezate, or the procedures it writes, on business or production systems (Protect-2 and above).**
> It runs only on Ubuntu 24.04 LTS. With snapper (the default restore method), `/` must be on btrfs with snapper, prepared as described in [Preparing Ubuntu Server for pezate](prepare-btrfs-ubuntu.md); the experimental diff backup is for a host declared Protect-0 (a disposable machine you can rebuild from scratch) whose `/` is not btrfs with snapper, and there the btrfs, boot-layout and rolled-back-host rules do not apply (see [Before you start](#before-you-start)). In this preview, pezate applies changes only on hosts whose configuration declares protection level Protect-0 or Protect-1 (see [Declare the protection level](#declare-the-protection-level)). On any other host, including one with no declaration, it collects advisories but does not apply changes. Back up anything you want to keep before letting pezate change a machine. The preview is maintained on a best-effort basis. Commands, file names, options and stored data may change before version 1.0. pezate is provided "AS IS", without warranties of any kind, under the [Apache License 2.0](../LICENSE); see sections 7 and 8.

This page takes you from installation to your first approved procedure, and shows how to try a rollback on a test machine.

In this version the planner asks the model you configure in the guided setup or in step 3, over the OpenAI-compatible chat completions API. When there is nothing to plan, it calls no model. When nothing changed since its last plan and the executor still shows that plan as waiting for approval, it does not call the model again for up to 23 hours; in other cases it calls the model (see [If the planner cannot use the model](#if-the-planner-cannot-use-the-model)).

## Before you start

You need:

- **A supported system:** Ubuntu 24.04 LTS. Debian 12 or later is not supported in this version and is planned for 1.0. RHEL 9 or later (including Rocky Linux and AlmaLinux) is planned for 1.1, not 1.0.
- **btrfs with snapper on the root file system**, if you want pezate to apply changes. By default, pezate takes a restore point before it changes anything, and refuses to apply changes where it cannot take one (an administrator will be able to choose explicitly to apply without one, and changes made that way cannot be rolled back; even then, changes that take effect outside the machine, such as firmware updates or key replacements, are not applied but only handed over to you; *planned*). In this version, btrfs with snapper is the supported way to take a snapshot. On a host declared Protect-0, an administrator can instead choose, explicitly, the experimental diff backup (`[snapshot] backend = "diff-backup"`): pezate saves only what a procedure changes, the upgraded packages and their configuration files, and a rollback puts back only that; it does not undo changes made by hand. Without either, pezate still investigates and writes procedures for you to review, but it does not apply them and says what is missing. When the executor finds, as a procedure arrives, that it cannot make a restore point that takes effect, it keeps the procedure as one prepared for you to run (see [Procedures pezate does not apply](#procedures-pezate-does-not-apply)). `pezate status` and `pezate integrity` still work. The setting for applying without a restore point, `[snapshot] backend = "none"`, is not recommended, and this version does not accept it yet: the configuration loads, but the executor refuses every procedure before its first step (`backend_none_not_ready`), and `pezate status` warns. It is planned; see [Configuration](../README.md#configuration).
- **A prepared btrfs layout.** If you are installing Ubuntu Server for pezate, put swap and pezate's state and log directories on their own subvolumes. See [Preparing Ubuntu Server for pezate](prepare-btrfs-ubuntu.md).
- **For rollback with snapper (the default), in this version, one boot layout:** Ubuntu on x86_64 or aarch64, booted with UEFI and GRUB, with `/` on the top-level subvolume of the btrfs file system and `/boot` on that same file system (only the EFI system partition mounted at `/boot/efi`), and no subvolume named in the boot configuration. pezate checks this itself and refuses plans on any other host before anything changes. With the diff backup, this boot-layout rule and the rule for a rolled-back host do not apply. Some Ubuntu cloud images set `GRUB_FORCE_PARTUUID`, which pezate refuses; see [GRUB settings](#grub-settings) for how to remove it. On Ubuntu 24.04 Server installed on btrfs with the installer's defaults, the swap file `/swap.img` is in use on the same subvolume as `/`, and btrfs cannot take a snapshot of a subvolume that holds an active swap file, so pezate cannot take the snapshot it needs before a change on such a host. pezate also keeps the executor's state and audit log out of the snapshot, so that a rollback does not rewind its own record: `/var/lib/pezate-exec` and `/var/log/pezate-exec` must be on a subvolume other than the one holding `/` (or on another local file system), mounted by its own line in `/etc/fstab` (for btrfs with `subvol=` or `subvolid=`, and without `noauto`, so that it is mounted at every boot). A subvolume that is only nested under `/` is not enough: after a rollback it shows up as an empty directory, and the executor's record of the rollback is lost. Only these two directories need this. pezate's other data stays in `/` and is rolled back with it: the advisories the collector fetched are fetched again, but the collector's and the planner's logs go back to what they were at the snapshot. To look into what happened after a rollback, read the executor's audit log in `/var/log/pezate-exec` (`pezate audit` checks its hash chain). If the two directories are not placed this way, the executor does not start (exit status 7); if this is found while it runs, it approves and runs nothing (`state_inside_snapshot` or `state_location_unknown`) until they are fixed and the executor is restarted, and `pezate status` shows the code. See [The executor's state and audit log](#the-executors-state-and-audit-log) for what pezate checks, and [Rollback](../README.md#rollback) for the full list of what it checks before a change.
- **An AI model pezate can reach:** in this version the planner can reach only public addresses (it refuses an endpoint whose name resolves to a loopback, private, link-local or cloud metadata address, and its service denies those addresses too), so the model must be an external API over HTTPS. A model server on your own network or on the same host is *planned*. pezate does not create procedures without a model.
- **An SSH key** for each person who will approve procedures. Approvals are signed with it. The guided setup creates one for the person who runs it; other approvers make their own (see [2. Allow yourself to approve](#2-allow-yourself-to-approve)).
- **Root access** for installation and configuration.

If you are trying pezate for the first time, use a throwaway virtual machine, not a server you depend on. [contrib/try-vm/](../contrib/try-vm/README.md) has a script that builds one on your own computer, laid out as pezate needs; read its README first.

## The executor's state and audit log

The checks in this section are made when `/` is btrfs. With snapper (the default), on a host whose `/` is another file system, the executor approves and runs nothing: `pezate status` warns `state_location_unknown`, with the detail `root_not_btrfs` (or `fs_own_storage`, `fs_type_unknown` or `sandbox_hidden` for a directory on network storage or in memory, on a file system pezate does not know, or under a directory the executor's service hides, such as `/home` or `/root`). With the experimental diff backup (`[snapshot] backend = "diff-backup"`), a host where both directories give `root_not_btrfs` is not stopped for this reason.

pezate checks `/var/lib/pezate-exec` and `/var/log/pezate-exec` when the executor starts, when an approval arrives, and just before a run. Each directory passes only when all of these hold:

- **A mount of its own:** the directory, or a directory above it other than `/` (for example `/var`), is a mount point, and no mount made later on that path covers it.
- **An allowed kind of mount:** a different subvolume of the same btrfs file system as `/` (not the subvolume of `/` itself, and not a bind mount of a directory of `/`), or a btrfs, ext4 or XFS file system on another local block device (`/dev/...`).
- **Exactly one matching line in `/etc/fstab`:** one line for that mount point, of the same type, naming the same device by its `/dev/...` path, by `UUID=` or `LABEL=`, or by `/dev/disk/by-uuid/` or `/dev/disk/by-label/`. For btrfs, the line has `subvol=` or `subvolid=`, and it names the subvolume that is mounted; a btrfs line without either mounts the default subvolume, which a rollback changes. `/etc/fstab` must be a regular file (not a symbolic link), owned by root and not writable by group or others.
- **Mounted at boot:** the line does not have `noauto`, because a mount made by hand is not made again at the boot after a rollback. `nofail` is accepted. The line must not have `x-systemd.automount` either, with or without `noauto`: systemd makes such a mount only when the path is first used, so pezate refuses it.

For a new Ubuntu Server installation, the steps are in [Preparing Ubuntu Server for pezate](prepare-btrfs-ubuntu.md#3-put-varlog-and-the-executors-state-on-their-own-subvolumes).

When a directory fails, the code is `state_inside_snapshot`, followed by one of these details:

- `not_separately_mounted`: no mount point other than `/` is above the directory. A subvolume that was only created below `/` gives this too.
- `same_subvolume`: the mount is the subvolume of `/` (for example a bind mount of a directory of `/`).
- `mount_covered`: a mount made later on the directory or on a directory above it hides the mount that holds it.
- `fs_type_not_allowed`: the mount is not btrfs, ext4 or XFS (for example tmpfs, NFS, CIFS/SMB, overlay or FUSE).
- `not_block_device`: the mount is btrfs, ext4 or XFS, but its source is not a local block device under `/dev`.
- `not_in_fstab`: `/etc/fstab` has no line for the mount point.
- `fstab_mismatch`: the line names another device, type or subvolume than the one mounted, or there is more than one line for the mount point.
- `fstab_subvol_missing`: the btrfs line has neither `subvol=` nor `subvolid=`.
- `fstab_noauto`: the line has `noauto`.
- `fstab_automount`: the line has `x-systemd.automount`, with or without `noauto`.

When pezate cannot tell, the code is `state_location_unknown`, followed by one of these details:

- `fstab_unreadable`: `/etc/fstab` could not be read, is not owned by root, is writable by others, is too large, or could not be parsed.
- `fstab_device_unchecked`: pezate could not tell whether the device the line names is the one mounted (for example a line with `PARTUUID=`, `PARTLABEL=` or another `/dev/disk/` path).
- `mountinfo_unreadable`: `/proc/self/mountinfo` could not be read or parsed.
- `stat_failed`: the directory or `/` could not be opened or examined.
- `missing`: the directory does not exist.

### If the executor does not start

If a directory fails these checks when the executor starts, the executor writes nothing, exits with status 7 and logs one line. Read it with:

```sh
journalctl -u pezated-exec.service -b
```

The line has the form `pezated-exec: <code> (<detail>)`, for example `pezated-exec: state_inside_snapshot (not_in_fstab)`. Fix the mount or the `/etc/fstab` line so that the conditions above hold, then start the executor again:

```sh
sudo systemctl start pezated-exec.service
```

`pezate status` also says that the executor is down. It does not read the journal: it asks systemd, read only, for the unit's state and its exit status (`ExecMainStatus`). After status 7 it shows:

```
Executor: not running
Reason: the executor refused to start (exit status 7): its state or audit log directory is not kept apart from / as pezate needs (state_inside_snapshot or state_location_unknown, the usual cause on btrfs), or its state could not be used. Its code is in its journal: journalctl -u pezated-exec.service -b
Fix: prepare the host as in "The executor's state and audit log" of the getting-started guide (mount /var/lib/pezate-exec and /var/log/pezate-exec through /etc/fstab), then run: sudo systemctl reset-failed pezated-exec.service; sudo systemctl start pezated-exec.service
```

The exact code is only in the journal. When the unit failed for another reason, or is inactive, the `Reason:` line says that the reason is not known to `pezate status` and points to the same journal command, and the `Fix:` line gives the same preparation for the case where the journal shows `state_inside_snapshot` or `state_location_unknown`. With `--json`, the unit's state is in `executor_service`, including `exec_main_status`.

systemd does not restart the executor by itself after status 7. If `systemctl` says that the start request was repeated too quickly (more than 5 starts in 10 minutes, including starts by hand), run `sudo systemctl reset-failed pezated-exec.service` first. If a mount in `/etc/fstab` for one of these directories failed, systemd does not start the executor at all; `systemctl status pezated-exec.service` shows that a dependency failed.

Status 7 with `state_missing` means that the state in `/var/lib/pezate-exec` is gone while audit log files are left in `/var/log/pezate-exec`; the executor does not start a new record over them. Check that the right subvolume is mounted at `/var/lib/pezate-exec`.

If the executor stops with status 9 (`log_mismatch`) or with status 10 and `log_invalid`, its audit log does not match its state or does not verify. Do not delete, edit or recreate anything in `/var/lib/pezate-exec` or `/var/log/pezate-exec`: that would remove the evidence of what happened. Leave the server as it is and report it in an issue on the pezate repository, giving only the code and the pezate version: do not paste the audit log, host names or package lists into a public issue. If you suspect that someone tampered with the server (for example a `log_mismatch` you cannot explain), report it privately as described in [SECURITY.md](../SECURITY.md) instead.

On its first start, the executor logs `pezated-exec: new audit chain started: file=<file> genesis=<hash>`, and `pezate status` shows the line `Audit log genesis:`. If you see that journal line on a host where the executor ran before, it found neither its earlier state nor its earlier audit log, for example because an empty subvolume is mounted there.

### Rollback tombstones

Just before a rollback switches the default subvolume, the rollback helper also leaves a tombstone, a file in `/var/lib/pezate-runner/rolled_back/` named after the procedure, that records that it was rolled back. It is written only when `/var/lib/pezate-runner` is on a mount of its own other than `/` (it may be the mount of a directory above it, such as `/var`) that is btrfs, ext4 or XFS on a local block device and not the subvolume of `/`. Otherwise the rollback is not stopped: it goes on, and the helper records `tombstone_unwritten` with a reason (for a directory left on `/`, `not_separately_mounted`) in its journal (`journalctl -u pezate-rollback@<plan_id>.service`) and in the `rollback_result` event of the executor's audit log. In this version nothing reads a tombstone, because the executor refuses every procedure with a Level-B step (script step) when it arrives (`level_b_unsupported`), so a missing tombstone has no effect yet. The reasons and the directory checks are listed under `/var/lib/pezate-runner/rolled_back/` in FILES of pezate(1).

## 1. Install

There are two ways: from the signed pezate package repository (see [INSTALL.md](../INSTALL.md)), or by building a package from source with `install.sh` on Ubuntu 24.04 amd64. Both install the same Debian package `pezate`, and steps 2 to 7 are the same for both.

### Install from the package repository

pezate is not in Ubuntu's own archive. Follow [Install with the install script](../INSTALL.md#install-with-the-install-script) in INSTALL.md: `install_pezate.sh` checks pezate's repository key against the published fingerprint, adds the repository and installs pezate. Do not run `sudo apt install pezate` before the repository is added. After that, fixes arrive with `sudo apt upgrade`. The packages are `.deb` files, and the repository's index is signed (`.rpm` packages are planned for 1.1).

### Install from source

`install.sh`, at the top of the source tree, builds pezate as you and installs it as a Debian package, so that users, systemd units, polkit rules and directory modes are those of the distributed package, and removal and upgrades are plain apt. No file is placed by hand. It supports **Ubuntu 24.04 amd64 only** for now: on any other release or architecture it prints why (for example `install.sh: this preview supports Ubuntu 24.04 only; this system is ID=debian VERSION_ID=12`) and stops.

**1. Get the source.** On a clean Ubuntu 24.04 amd64 system, as your normal user:

```sh
sudo apt-get install git
git clone https://github.com/pezate/pezate.git
cd pezate
```

**2. Verify the source before you run anything in it.** `install.sh` cannot verify itself, and it prints a line saying so. Check the signed release tag first; only the signed tag covers the source (the release hashes cover the published files, not the source tree):

```sh
gpg --show-keys keys/release-tag-key.asc   # compare the fingerprint
gpg --import keys/release-tag-key.asc
git tag -v vX.Y.Z        # or: git verify-tag vX.Y.Z
git checkout vX.Y.Z
```

Release tags, from v0.5.1, are signed with the maintainer's release tag key; its fingerprint is in [SECURITY.md](../SECURITY.md#release-tag-signing-key). Check that the fingerprint has the same value through a path outside this repository, such as the GitHub release page. Comparing it only with a value in the same checkout is not enough, because whoever replaced the tree could replace that value too. Check this before you trust the result of `git tag -v`, and check that the key `git tag -v` names as the signer has that fingerprint: a good signature by another key in your keyring is not enough. The first two lines of the block above show the fingerprint of the key file `keys/release-tag-key.asc` in the tree and import it. Then read `install.sh` before you run it. Use a throwaway virtual machine, as for any preview software.

**3. Run `install.sh` as your normal user**, not as root and not with `sudo`. It refuses root, and asks for `sudo` once, for `apt-get install` only:

```sh
./install.sh
```

It also refuses a work tree with uncommitted changes or untracked files (see `--allow-dirty` below).

**4. Install the build tools it asks for.** `install.sh` looks for `cargo` and `rustc` of at least the workspace `rust-version` (from `Cargo.toml`): first on `PATH`, then in `/usr/lib/rust-1.NN/bin/`, where the Ubuntu archive packages `cargo-1.NN` and `rustc-1.NN` put them. The default Ubuntu `cargo` and `rustc` (1.75) are too old. It also checks for `dpkg-dev`, `pkg-config`, `libdbus-1-dev`, `libssl-dev` and `gcc`. When anything is missing, it prints one command and stops, for example:

```text
No Rust toolchain of at least 1.85 (the workspace rust-version) was found on PATH or in /usr/lib/rust-*/bin.
Install the missing packages from the Ubuntu archive, then run ./install.sh again:
  sudo apt-get install cargo-1.85 rustc-1.85 dpkg-dev pkg-config libdbus-1-dev libssl-dev gcc
```

The first line is printed only when no usable Rust toolchain was found. The command names only what is missing on your system. Run it, then run `./install.sh` again. `install.sh` never downloads or installs Rust tools itself. A Rust toolchain you installed yourself (for example with rustup) is used as it is, if it is new enough.

**5. Read the plan, then press Enter.** Before building, `install.sh` prints what it will do: the toolchain, the private build directory, the package version, the one `sudo` command, the installed pezate version if there is one (with a warning if apt would downgrade it), and the cargo configuration files and build variables of yours that the build uses (variables by name only, never their values). Then it waits:

```text
Press Enter to continue, or Ctrl-C to stop:
```

The build runs in your environment, with your cargo configuration (for example a source replacement or a `RUSTC_WRAPPER`), as any build of yours would. `install.sh` lists what it found and refuses none of it, so run it only from an account you trust.

**6. Let it build and install.** After Enter, `install.sh`:

- runs `cargo build --release --locked` as you, in a private directory made with `mktemp -d` (a fresh build, never the tree's `target/`);
- packages the binaries into a local `.deb` with the same file list as the release package (unsigned, without the license notices of the bundled crates, which the official release package has). The build prints a note that the package ships no THIRD_PARTY_NOTICES, and `dpkg-shlibdeps` may print `warning: diversions involved - output may be incorrect`; both are expected;
- prints what the package depends on, then runs, once, as root: `sudo apt-get install <absolute path of the .deb>`. This is when `sudo` asks for your password, after the build, which takes several minutes. apt-get lists what it installs and asks only when it also installs or removes other packages. apt may print a notice that the file is read unsandboxed as root (for example when `TMPDIR` is under your home directory, which apt's own user cannot enter); that is expected;
- prints the next steps and how to remove the package, then deletes the private directory.

It never adds apt sources or keys, never changes the configuration of other packages, and never asks for or places a key for an AI service.

Options:

- `--yes`: do not wait for Enter.
- `--no-install`: build the package, print its path, keep the private directory and stop.
- `--allow-dirty`: build a work tree with uncommitted changes or untracked files; the version then ends in `.dirty`.
- `--keep-deb DIR`: also copy the `.deb` into `DIR` (an existing directory).

**Version, upgrade and removal.** The package version is `<version>~local<commit time>.g<commit>`, for example `0.5.0~local20261125080000.g891469a1b2c3` (the commit time in UTC, never the build time). Because `~` sorts before the end of a version, an official pezate package of the same or a later version replaces this local build through apt. Installing a local build over a newer installed version is a downgrade; see the upgrade notes in [packaging/README](../packaging/README). To remove it:

```sh
sudo apt remove pezate     # keeps /etc/pezate/pezate.toml, the automatic-approval policy and the diff backup's copies
sudo apt purge pezate      # deletes them too
```

Neither deletes the audit log `/var/log/pezate-exec`, the state `/var/lib/pezate-exec`, `/var/lib/pezate`, `/var/lib/pezate-collect`, or `/var/lib/pezate-hold` and `/var/lib/pezate-runner/hold-used` (the record of the packages pezate holds and the approvals already used). A purge also keeps `/etc/pezate/notify.d` and `/etc/pezate/ai.d` while they hold secret files, and prints the list of what it kept. The diff backup's copies are in `/var/lib/pezate-diffbackup` and may hold copies of configuration files with secrets. While pezate is restoring a diff backup (`pezate-diffbackup-restore@<plan_id>.service` is active), removing or purging the package is refused, also with `PEZATE_FORCE_REMOVE=1`; wait until it ends (see `pezate status`) and try again. Do not remove pezate while you are running `restore --by-hand` yourself: the package cannot see it. See "Install from source" and "Removal and purge" in [packaging/README](../packaging/README) for the details.

**Then continue with [Run the guided setup](#run-the-guided-setup), or with [2. Allow yourself to approve](#2-allow-yourself-to-approve) and [3. Configure](#3-configure)** (the approval key, the configuration, the AI service key and the snapper permission), as for the package. Until a configuration has been applied (by the guided setup's last step or by `sudo pezate-config-apply`), the executor runs but refuses new runs and approvals.

### Both ways

pezate applies updates only through PackageKit, so installing pezate also installs PackageKit, with its own default polkit rules and update paths (offline updates, for example). pezate does not widen those rules, and it neither enables nor starts the PackageKit daemon; D-Bus starts it when it is needed.

## 2. Allow yourself to approve

If you run the guided setup ([Run the guided setup](#run-the-guided-setup)), it does the steps of this section for you: it creates your approval key at the default path (or checks the one there) and, after your `y` on its root screen, registers its public key in `/etc/pezate/signers.d/` and adds you to `pezate-admin` (see [Your approval key and the group](#your-approval-key-and-the-group)). Do them by hand, as below, when you configure without the setup (for example without an AI key), when the setup could not do them and printed how to do them by hand, after a configuration has been applied (the setup runs only until then), or to add another approver later.

Only members of the `pezate-admin` group can approve procedures:

```sh
sudo usermod -aG pezate-admin "$USER"   # log out and back in afterwards
```

Until you log in again, the `pezate` commands stop with `pezate: cannot connect to the executor: permission denied on <socket>; is this user in the pezate-admin group? (log in again after adding it)`.

Then create the SSH key you will sign approvals with. We recommend an ed25519 key at the default path, `~/.config/pezate/approval_ed25519`: `pezate approve`, `pezate approve --dangerous`, `pezate rollback` and `pezate keep` use it when you leave out `--key`. Run this as yourself, not with `sudo`; `ssh-keygen` asks you to choose a passphrase. The passphrase is required: the guided setup, `pezate approve`, `pezate rollback`, `pezate keep` and the signing of an automatic-approval policy refuse an approval key without one (`approval_key_no_passphrase`). You type it at your terminal each time you sign; pezate does not read or keep it, only `ssh-keygen` does. pezate checks only that the key does not open with an empty passphrase; it cannot see how strong the passphrase is. If you forget it, pezate cannot recover it: make a new key, register its `.pub` file in `/etc/pezate/signers.d/` as below, and remove the file of the old key from `/etc/pezate/signers.d/`. To add a passphrase to a key that has none, run `ssh-keygen -p -f ~/.config/pezate/approval_ed25519`; `ssh-keygen` asks for it on your terminal. Keys held in `ssh-agent` are not used: pezate runs `ssh-keygen` without the agent, so you type the passphrase at every signature. A passphrase protects your approval key if the key file is copied. A passphrase makes it harder for programs that run as you, such as an AI agent, to approve on their own: they cannot sign without it. It does not stop a program that can watch your terminal or your keystrokes from capturing the passphrase when you type it. It does not protect you if someone has taken over your login. The `chmod go-w` lines take write access for group and others away from your home directory, `~/.config`, `~/.config/pezate` and the `.pub` file, which pezate requires; they matter when your umask lets the group write new files:

```sh
mkdir -p ~/.config/pezate
chmod go-w ~ ~/.config ~/.config/pezate
ssh-keygen -t ed25519 -f ~/.config/pezate/approval_ed25519
chmod go-w ~/.config/pezate/approval_ed25519.pub
```

To sign with a key you already have (for example `~/.ssh/id_ed25519`), skip this and pass `--key <path>` to each of those commands instead.

Register the public key you will sign with. pezate packages do not create `/etc/pezate/signers.d/`; create it as root:

```sh
sudo install -d -o root -g root -m 0755 /etc/pezate/signers.d
sudo install -o root -g root -m 0644 ~/.config/pezate/approval_ed25519.pub /etc/pezate/signers.d/alice.pub
```

Each key is a file of its own: a regular file owned by root, not writable by group or others, with a name made only of `A-Z a-z 0-9 . _ -`. Anything else in the directory (a link, a subdirectory, another kind of file or a bad name) makes it invalid. Nobody can approve until you add a key. Until then the executor still starts and runs, every approval is refused with `unknown_signer`, and `pezate status` warns `no_approver_keys`; the key you add is read at the next approval, which clears the warning, with no restart. If the directory exists but is invalid when the executor starts, the executor does not start: it exits with status 5 and logs `signers_invalid`.

The executor reads `/etc/pezate/signers.d/` again each time it checks a signature, so you do not need to restart it: a key you remove is refused from the next check on, and a key you add counts at once. A plan that was approved with a key you removed is refused before it starts, and nothing is changed; a plan that is already running is not stopped. If the directory cannot be read, holds the same key twice, has a link, or has the wrong owner or mode, every signature is refused, and a plan about to run becomes invalid, until it is fixed. If a signing key may have been stolen, remove its file. The executor's audit log records which keys were in place, never the keys themselves: a `signers_changed` event, with the fingerprints added and removed and the number of keys now in force (`key_count`), when a read finds another set of keys than the last one; a `key_count` in the `daemon_start` event, the number of keys loaded at start; and in each restore point's `snapshot_recorded` event a `signers_hash` of the key files the approval was checked against.

### The default approval key

When you leave out `--key`, pezate signs with `~/.config/pezate/approval_ed25519` and reads its public key from `~/.config/pezate/approval_ed25519.pub`. Here `~` is the home directory of your user's entry in `/etc/passwd`, not `$HOME`: setting `HOME` does not choose another key, and a user with no entry in `/etc/passwd` (known only through another name service) has no default key and passes `--key`. Before anything is shown or signed, pezate checks:

- the home directory named in `/etc/passwd` is not itself a link (`approval_key_link`); links above it in the path, such as a `/home` that is a link, are followed;
- the home directory, `~/.config` and `~/.config/pezate` are opened one at a time without following a link (a link at `~/.config` gives `approval_key_link`), and each is a directory owned by you or by root and not writable by group or others (`approval_key_dir_untrusted`; `chmod go-w ~ ~/.config ~/.config/pezate` fixes the mode), so that nobody else can replace the key files before `ssh-keygen` opens them;
- each file is opened without following a link and is a regular file owned by you;
- the private key has no permission bits for group or others (`chmod 600`, as `ssh-keygen` creates it); pezate does not read its bytes, `ssh-keygen` does when it signs;
- the `.pub` file is not writable by group or others, and holds one `ssh-ed25519` or `sk-ssh-ed25519@openssh.com` public key; an `sk-ssh-ed25519@openssh.com` key (a security key) passes this form check, but pezate then refuses it as an approval key (`approval_key_kind_not_supported`);
- that public key is one of the keys in `signers.d` now, compared by the key itself, not by file name or comment. This is the directory named by `approval.signers` in `/etc/pezate/pezate.toml` (by default `/etc/pezate/signers.d/`); it must be owned by root and not writable by group or others (`approval_key_signers_unreadable` otherwise). A `signers.d` that does not exist holds no key, so the command stops with `approval_key_not_in_signers`.

If a check fails, pezate signs nothing, tries no other key, and stops with `pezate: refusing to continue: ` and one of the `approval_key_` codes, followed by a sentence on the next line; the exit status is 1. For example, a private key that group or others can read gives:

```text
pezate: refusing to continue: approval_key_open_to_others
the private approval key is open to group or others, or its .pub file can be written by them. Make the private key readable by you only (chmod 600) and the .pub writable by you only.
```

The refusals of the checks of the files (a link, the owner, the mode, the directories on the way) name only how to fix the files. The other sentences point to this section, "2. Allow yourself to approve", or to `--key`, which uses a key at another path; pezate does not make these checks of the files on a key you pass with `--key`. With no key at the default path:

```text
pezate: refusing to continue: approval_key_missing
there is no approval key at ~/.config/pezate/approval_ed25519 and ~/.config/pezate/approval_ed25519.pub (in the home directory of /etc/passwd, not $HOME). To make one by hand, see "2. Allow yourself to approve" in the getting-started guide (create the key with ssh-keygen, then an administrator puts the .pub file in signers.d and adds you to pezate-admin), or pass --key <path>.
```

Every code and its sentence are in `pezate(1)`, under EXIT STATUS. pezate does not check that the `.pub` file is the half of the private key: a signature made by another private key is refused by the executor. This check only refuses early: the executor still checks the signature against `signers.d`. When you pass `--key`, pezate uses that key as it is and does not look at the default key.

## Run the guided setup

Instead of writing the configuration by hand ([3. Configure](#3-configure)), you can let pezate propose one. The guided first-time setup collects a closed list of facts about this server, asks the AI model you choose for one configuration proposal, shows you each proposed change, and writes only what you approve on its last screen, which runs as root. What it sends to the model, and what it does not send, is described in [What the guided setup sends](ai-inputs.md#what-the-guided-setup-sends).

The setup also gives you what you need to approve: it creates your approval key (or checks the one you have) and, after your `y` on the root screen, registers its public key and adds you to `pezate-admin` (see [Your approval key and the group](#your-approval-key-and-the-group)). You do not need [2. Allow yourself to approve](#2-allow-yourself-to-approve) before it.

After the install, you run `pezate`, give the AI model's key, endpoint and model, choose the protection level (when none is declared), and approve the changes on the root screen; then you log out and log in again. In the usual case you type no configuration commands yourself; the sections below say when the setup leaves a step to you.

The root screen also shows the system changes that the configuration needs, each on its own line, and makes them only after your `y` (in line form to that line and to the whole change, on the full-screen view to the final check):

- **The protection level:** when `/etc/pezate/pezate.toml` declares no level, the setup asks you for one (see [Protection level](#protection-level)), and the root screen asks you to approve it. When the file declares one, the setup keeps it and does not ask. The AI model does not choose the level, and its proposal cannot name it.
- **Snapshots:** on a host at Protect-0 or Protect-1 with `[snapshot] backend = "snapper"`, where `/` is btrfs and snapper is installed, the setup creates the snapper configuration `root` for `/` when there is none (with timeline snapshots off), and adds the executor's user `pezate-exec` to that configuration's `ALLOW_USERS` (see [The root screen](#the-root-screen)).
- **The executor:** it restarts `pezated-exec.service`, so that the executor uses the new configuration.

You do these by hand only when the setup did not do them; the root screen and the end of the output say so. Do not run `sudo pezate-config-apply` before the setup: once a configuration has been applied, the setup no longer starts.

### When it starts

Until a configuration has been applied on this host, `pezate` with no arguments starts the setup; `pezate setup` does the same. A configuration counts as applied when `/etc/pezate/polkit-applied`, which `pezate-config-apply` writes (by hand or as the last step of the setup), is a regular file owned by root. After that, `pezate` alone prints the usage text, and `pezate setup` prints the following line and exits with status 6:

```text
pezate: a configuration already exists; to change it, edit /etc/pezate/pezate.toml and run: sudo pezate-config-apply
```

Run in a terminal and not as root, `pezate setup` first asks for the language again, as the setup does, and keeps it in `.config/pezate/language` in your home directory; then it prints this line in that language and exits with status 6. Without a terminal, and as root, it only prints the line.

Run it as your own user, in a terminal. If standard input or standard output is not a terminal, it does not start and exits with status 5:

```text
pezate: first-time setup is not done; run pezate in a terminal (or edit /etc/pezate/pezate.toml and run: sudo pezate-config-apply)
```

### Language

The setup first asks for a language:

```text
== Language ==

pezate first-time setup. Choose a language:

  1 English
  2 Chinese (<own name>)
  3 French (<own name>)
  4 German (Deutsch)
  5 Spanish (<own name>)
  6 Japanese (<own name>)
  7 Korean (<own name>)
  8 Other

Language [1-8, Enter for 1]: 
```

Each step of the setup starts with a heading such as `== Language ==`, the step's name between `==` marks; from the next step on, the name follows the language you choose (the marks do not). The setup's own lines are wrapped at the terminal's width, at most 72 columns; a command, a path or a code is never broken. Each language after English is followed by its own name in brackets, written in that language and its own script (for example `4 German (Deutsch)`); this page shows the others as `<own name>`.

The language is for the text the AI model writes (its summary and the reason for each change). The setup shows its fixed texts in the language you choose, and the install script in the language of your locale. These translations have not been checked by a person; the English text is the reference, so if a translation is unclear or seems to say something different, run pezate again and choose 1 (English). The fixed texts follow it from the language menu on, up to the setup's last lines; Enter (English) and `8` (Other) give English. Lines written by the AI keep their `AI> ` prefix and are not translated by pezate. This guide shows the English texts. With `8` (Other), the setup later asks for the name of the language in English (ASCII letters, spaces and `-`, 1 to 32 characters). After three answers that are not 1 to 8, or at the end of input, the setup does not start (`no_language`, exit status 5).

### sudo, once

Then, unless you are already root, `pezate` prints

```text
First-time setup runs as root, in separate unprivileged parts; sudo may
ask for your password once.

To skip it, edit /etc/pezate/pezate.toml and run:
sudo pezate-config-apply

If sudo is not allowed for you, ask an administrator to run pezate.
```

and runs, in place of itself, `/usr/bin/sudo -k -- /usr/libexec/pezate/pezate-setup-root <language>`. sudo may ask for your password, also when it would otherwise remember it (`-k`). Only users who may run commands as root through sudo can run the setup. Run as root (for example `sudo pezate`), it starts the same launcher directly, without sudo.

The launcher, `pezate-setup-root`, runs as root, but the parts that look at the system, show the screens and talk to the AI model run as the unprivileged system user `pezate-setup`. Apart from a new approval key, which `ssh-keygen` writes in your home directory as you (see [Your approval key and the group](#your-approval-key-and-the-group)), only the last step, `pezate-config-apply --from-setup`, writes anything or changes the system, and only after your answers on its own screen.

### Full-screen pages and going back

When `TERM` is set and is not `dumb`, and the terminal is at least 80 columns by 24 rows, the setup shows its questions from the AI service on as full-screen pages instead of lines; this guide shows the line form. The approval key step stays in line form, and the root screen then shows the change on one full-screen page for reading only, followed by root's own final check as text (see [The root screen](#the-root-screen)). The answers go through the same checks and limits. The last line of a page names its keys, for example:

```text
Up/Down Choose  Enter Next  Esc Back  ? Help  Ctrl-C Stop
```

or, on a page where you type the answer, `Type the answer  Enter Next  Esc Back  F1 Help  Ctrl-C Stop`.

Until the facts are sent to the AI service, Esc goes back one screen and keeps your answers. It does so from every page but the first (the AI service, or the name of the language after `8` (Other)), whose key line has no `Esc Back`; there Esc asks whether to stop, as Ctrl-C does: `Stop the setup? Nothing has been written. Your answers so far are not kept.` The page you go back to shows your answer again: the cursor starts on the choice you made, a field starts with what you typed, and the key's page says `A key was received. Press Enter to keep it, or type a new one.` The pages after it are then asked again. When you choose another AI service, the key, endpoint and model given for the one before are dropped. When you change the endpoint, the key is erased, and the key's page says `The endpoint changed, so the earlier API key was erased. Type the API key for the new endpoint.` The consent page starts on `Do not send` each time, and `Send` has the line `You can still go back after this, but the AI service's answer is then dropped.` under it, until the facts were sent again 3 times (see below).

While the setup waits for the AI service, Esc does nothing and Ctrl-C stops the setup. On the page of the proposed changes, whose key line is `Up/Down Move  Space Check  Enter Next  Esc Back  ? Help  Ctrl-C Stop`, Esc asks once before going back: `Go back? The AI service's answer and your choices on this page are dropped. To get a new answer, the facts are sent again, and your AI service may charge for it.`, with the choices `Stay on this page`, where the cursor starts, and `Go back`. Enter on `Stay on this page`, or Esc at the question, leaves the page as it was, with the boxes you checked; Ctrl-C at the question asks whether to stop. `Go back` takes you to the consent page, so that you can change an earlier answer. Going back drops the AI service's answer whole: the proposal, the changes made from it and the boxes you checked are not kept, and nothing of them is written. The setup stops the AI part and starts a new one, and the page shows `Starting a new AI part. This can take up to 15 seconds.` meanwhile. If the new AI part cannot be started, the setup stops with `A new AI part could not be started, so the setup stops here. Nothing was written.` and `To configure by hand, edit /etc/pezate/pezate.toml and run: sudo pezate-config-apply`. Otherwise the consent page starts on `Do not send`, with `You went back, so the AI service's answer was dropped. Choose Send to send the facts again and get a new one.` at its top, and Esc goes further back from it as before. When you choose `Send`, the facts are sent again to the new AI part, with your answers as they are then.

When the AI service refuses the API key (HTTP 401 or 403), the full-screen pages do not stop while a new AI part can be started. The refused key is erased at once, the setup starts a new AI part in the same way, and the API key's page comes back with an empty field, `The AI service refused the API key (HTTP <n>). It may be incomplete, mistyped or revoked, or belong to another service. The key was erased and nothing was written.` under it and the prompt `Type the API key again (shown as * while you type). If you chose the wrong service, press Esc to go back.` Enter with no key typed stays on that page and says `No key was typed. Type the API key, or press Ctrl-C to stop the setup.`; Esc goes back one page and Ctrl-C stops, as on the other pages. Your other answers are kept, and the consent page starts on `Do not send` with `The facts were sent once, and the AI service refused the key. Choose Send to send them again with the new key.` at its top. If you go back and choose another AI service or another endpoint, the refusal is forgotten: nothing was sent to the new one yet, so its key's page and the consent page have no line on the refused key. Choosing the same one again keeps the refusal.

Going back from the page of the proposed changes and a refused key count together: the facts can be sent again at most 3 times in one setup, each time to a new AI part. After that, a refused key stops the setup (see [`ai_unauthorized`](#the-proposal) below). Once the 3 are used, whether by going back, by refused keys or by both, `Send` has the line `The facts can be sent again 3 times in one setup, and this is the third. After you choose Send, you cannot go back.` under it, and the page of the proposed changes has no `Esc Back` in its key line and starts with `You cannot go back from here: the facts can be sent again 3 times in one setup, and all 3 are used. To change an earlier answer, press Ctrl-C to stop (nothing is written), then run pezate setup again.`; Esc there asks whether to stop, with `The facts were already sent, so you cannot go back. To change an earlier answer, stop and start the setup again.` above the question. The help (`?`) says what going back does after the facts were sent, and that the facts can be sent again up to 3 times, a new try after a refused API key included. After the page of the proposed changes, there is no way back.

In line form there is no way back: to change an earlier answer, stop the setup with Ctrl-C and run `pezate` again.

### Key, endpoint and model

The setup checks the facts it collected, then asks which AI service you use:

```text
== AI service ==

Which AI service do you use?

  1  OpenAI
  2  Anthropic (Claude)
  3  Another service with an OpenAI-compatible Chat Completions API

Number: 
```

Type `1`, `2` or `3`; anything else is answered with `That number is not accepted: type 1, 2 or 3.` and asked again. For 1 and 2, the setup then asks for the key and the model name; for 3, it asks for the endpoint first, then the key and the model name. For 1 (OpenAI):

```text
API key for OpenAI (shown as * while you type; press Enter alone to stop
and configure pezate by hand instead): ********************

Endpoint: https://api.openai.com/v1 (set for OpenAI)

Model name: 
```

For 2 (Anthropic):

```text
API key for Anthropic (shown as * while you type; press Enter alone to
stop and configure pezate by hand instead): ********************

Endpoint: https://api.anthropic.com/v1 (set for Anthropic)

Model name [claude-sonnet-5-5] (press Enter to use it): 
```

For 3 (another service):

```text
AI endpoint (the https:// base URL of an OpenAI-compatible Chat
Completions API): 

AI API key (shown as * while you type; press Enter alone to stop and
configure pezate by hand instead): ********************

Model name: 
```

After the model name, whichever service you chose, the setup prints `To change these later, edit [ai] in /etc/pezate/pezate.toml and /etc/pezate/ai.d/api-key, then run sudo pezate-config-apply.`

- The key is asked every time, after the choice (for 3, after the endpoint), and read with terminal echo off; the key itself is never shown. One `*` is shown for each character you type or paste (Backspace removes the last one, Ctrl-U all of them, Ctrl-C stops the setup), and the stars stay on the line after you press Enter. It must be 1 to 512 printable ASCII characters without spaces. If you press Enter alone, the setup stops with `No key was given: the AI is not used and nothing was sent.` and the way to configure by hand; nothing is written, and `pezate` offers the setup again next time.
- For OpenAI and Anthropic, the endpoint is set by the setup and goes through the same checks as a typed one; the configuration holds only the endpoint and the model, as when you type them. For another service there is no default endpoint; the endpoint follows the same rules as `[ai] endpoint` in [3. Configure](#3-configure), and a refused one is shown as `That endpoint is not accepted. Code: ` and a code. Only Anthropic has a default model name, taken when you press Enter alone; a name you type replaces it. The model name is 1 to 128 ASCII letters, digits and `. _ - : /`.
- Each question takes up to three answers (on the full-screen pages, refused answers count over every time you come to the question); after the third refused answer the setup stops with `Too many refused answers; nothing was sent.`

Nothing is sent to the model before the consent screen.

### Protection level

When `/etc/pezate/pezate.toml` declares a protection level, the setup prints, for example, `Protection level: Protect-1, as declared in /etc/pezate/pezate.toml; the setup keeps it.` and does not ask. When the declared value is not one of `"PL0"` to `"PL3"`, the setup stops before it asks for the key (`protection_level_invalid`); fix that line by hand, then run `pezate` again.

When no level is declared, the setup asks for one after the model name:

```text
== Protection level ==

Protection level of this server. pezate applies changes in this version
only on Protect-0 and Protect-1.
You choose it; the AI model does not, and it is not sent to the AI
model.

  1) Protect-0
     a test machine, where a problem affects nobody. pezate applies
     changes here.

  2) Protect-1
     your own machine, where a problem affects only you. pezate applies
     changes here.

  3) Protect-2
     other people depend on this server. pezate does not apply changes
     here in this version: it collects advisories and reports only.

  4) Protect-3
     critical or regulated. pezate does not apply changes here in this
     version: it collects advisories and reports only.

Type the number of the level [1-4]: 
```

There is no default. Protect-1 is offered only when `/` is btrfs and snapper is installed; otherwise three levels are listed. Choose the level that fits how much this server matters (see [Declare the protection level](#declare-the-protection-level)); pezate cannot tell how important this server is. The level goes into the configuration handed to the root screen, which takes it only if this server offers it and asks you to approve it on its own line (see [The root screen](#the-root-screen)).

### The consent screen

The setup then shows where the facts go and what is sent:

```text
== What is sent to the AI ==

Before anything is sent, read what will be sent and where.

Endpoint: <the endpoint set or typed>
Destination host: <its host name>
Model: <the model name>

These facts about this server are sent, and nothing else from it (label
[key in the data]):

  <label> [<key>]: <value>
  ...

Also sent: the model name and the language the AI is to write in. Your
API key is sent to the destination host only, in the request header. The
provider also sees the network address the request comes from, and the
pezate version in the request header.

The AI part adds only a fixed public instruction text to the request:
the system prompt in the source of pezate-setup-ai (prompt.rs).

The AI provider's terms and data policy apply to what is sent. You must
have your own account with that provider and accept its terms yourself;
pezate cannot accept them on your behalf.

Send these facts? Press Enter or type y to send, n to stop, v to view
the exact bytes sent [Y/n/v]: 
```

For packages, units and listening ports, the screen shows only the number of entries. Type:

- Enter alone or `y` to send;
- `v` to see the exact bytes sent as the facts, on one line between `The exact bytes sent as the facts (one line):` and `(end of the exact bytes)`; the question is then asked again;
- `n`, `N` or `no` to send nothing: the setup prints `Nothing was sent.` and the way to configure by hand, and stops.

Any other answer (`Y` and `yes` included) asks again. If the input ends instead, the setup stops as cancelled and sends nothing; the way to configure by hand is printed too. Input typed before the question is shown is dropped, so Enter pressed while the screen was being drawn does not send anything.

### The proposal

After you answer yes, the setup first looks at the time it has left: the part that shows the screens stops by itself 55 minutes after it started, the wait for the answer can take up to 13 minutes, and the setup keeps 2 more minutes for what it does after the answer (checking and showing the proposal, and handing the result over). When less than those 15 minutes is left (for example after a long pause on the screens), it sends nothing, prints the following line and the way to configure by hand, and stops (`pezate-setup-root: setup stopped: too_little_time` on standard error, exit status 29):

```text
Too little time is left in this setup to wait for the AI model's answer, so nothing was sent. Run the setup again.
```

Otherwise it prints `Asking the AI model for one proposal; this can take a few minutes.` and sends one request. When the answer is not in the form of a proposal (not JSON, for example), it prints `The AI answer was not in the form pezate reads; asking the AI once more.` and sends the same request once more, unchanged; there is no third request, and a request that was already sent again because the first never left the host is not sent a third time. If no usable proposal comes back, the setup stops and nothing is changed; when the AI part answered with a refusal code, it shows `No proposal was received. Code: ` with the code, followed by `The AI part stopped with this code (checked for form only). Nothing was changed.`

The launcher then clears the screen and ends with a line on standard error that names the code again and says what to look at, followed by the two lines every stop ends with (exit status 29; see [If it stops](#if-it-stops)):

```text
pezate-setup-root: setup stopped: the AI service gave no usable proposal (<code>). <reason>
pezate did not change anything in /etc/pezate during this setup, so there is nothing to remove or undo. Run pezate again to start over.
To configure pezate by hand instead, see pezate help.
```

`<reason>` depends on the code:

| Code | Reason |
|---|---|
| `ai_resolve_failed`, `ai_resolver_not_stub` | `The endpoint's host name could not be resolved; check this server's DNS and network.` |
| `ai_connect_failed`, `ai_connect_timeout`, `ai_send_failed`, `ai_timeout` | `pezate could not connect to the endpoint in time; check the network and any firewall between this server and the endpoint.` |
| `ai_unauthorized` (HTTP 401 or 403; on the full-screen pages only once no new AI part can be started, see [Full-screen pages and going back](#full-screen-pages-and-going-back)) | `The AI service refused the API key (HTTP <n>). The key may be incomplete, mistyped or revoked, or it may belong to another service. Nothing was written. Check the key, then start the setup again.` |
| `ai_rate_limited` (HTTP 429) | `The AI service asked pezate to wait (HTTP 429); try again later, or check your account's limits.` |
| `ai_server_error` (HTTP 5xx) | `The AI service had an error (HTTP <n>); try again later.` |
| `ai_http_status` (another HTTP status, such as 404) | `The AI service answered HTTP <n>; check the endpoint and the model name.` |
| `proposal_not_utf8`, `proposal_not_json`, `proposal_too_deep`, `proposal_duplicate_key`, `proposal_not_object`, `proposal_unknown_key`, `proposal_missing_key`, `proposal_bad_type`, `proposal_bad_schema`, `proposal_bad_kind` (the answer was not in the form of a proposal) | `The AI answered twice, but not in the form pezate reads. Run pezate again, or choose another model.` |
| `proposal_too_large`, `setup_ai_answer_unreadable` (the answer could not be read, and was not asked for again), and the codes of the answer's envelope: `ai_response_too_large`, `ai_response_not_json`, `ai_response_too_deep`, `ai_response_duplicate_key`, `ai_response_not_object`, `ai_choices_missing`, `ai_choices_many`, `ai_choice_bad`, `ai_finish_reason_bad`, `ai_answer_truncated`, `ai_finish_reason`, `ai_content_missing`, `ai_content_bad`, `ai_usage_bad` | `The AI service answered, but not with a proposal pezate can read. Run pezate again; if it happens again, choose another model.` |
| `ai_model_refused` (the model declined to answer) | `The AI model declined to answer. Run pezate again, or choose another model.` |
| `ai_timeout_after_send` (the request was sent, but the answer did not end in time) | `The AI service did not finish its answer in time. Run pezate again, or choose a faster model.` |
| any other `proposal_` code, such as `proposal_weakening` (a change pezate does not allow) | `The AI proposed a change pezate does not allow.` |
| any other code | `The AI part refused the answer.` |

`<n>` is the three-digit HTTP status only; nothing of what the AI service returned (its message or body) is shown. The part that shows the screens passes the code and the status to the launcher, which shows them only when the code is one of its own list and the status has three digits that fit the code; otherwise it shows `ai_refused` and the last sentence of the table.

The proposal is shown as below (an example with one marked change of four):

```text
== Proposed changes ==

Information from the AI is shown with "AI>" at the start of each line.
pezate checks only the form of these lines, not whether they are right.
AI> ...the model's summary...

Some changes carry a mark; pezate asks about each of them on its own:
  [WIDEN]   lets pezate do more than now (for example, more packages it
            may update)
  [NARROW]  turns off something that protects this server
  [LOWER]   lowers a protection (rollback, snapshots, health checks or
            watching)
  [REMOVE]  takes out an entry

Change 2 of 4: [WIDEN] allow.packages
  now:      openssl
  proposed: openssl, curl
AI> curl is exposed to the network and gets security fixes often.

Apply this change? [Y/n]: 
```

Every line of the model's text, the summary and each change's reason, wrapped lines included, starts with `AI> `; no line of pezate's own starts with it. The summary is shown once, before the changes. The legend of the marks is shown only when at least one change carries a mark. When the protection level you chose will show as a line marked `[LOWER]` (Protect-0 or Protect-1), one more line follows the legend: `The protection level line carries [LOWER] when the level you chose is below Protect-2, the level pezate assumes when none is declared; it is always asked on its own.` Then each change comes one at a time: pezate's heading `Change <k> of <n>: ` with the mark, if any, and the setting's name, the setting's value now and with this change (`(none)` for an empty list), the model's reason, and the question, which comes after the model's last line. pezate sets the marks itself, from the values before and after, not from the model's words. A mark says what kind of change a line is, not whether the new value suits your server; read every change, and the model's text only as a reference.

Every change, marked or not, is asked as `Apply this change? [Y/n]: `: Enter alone or `y` includes it, `n`, `N` or `no` leaves it out, and any other answer (`Y` and `yes` included) asks again. Input typed before the question is shown is dropped, so it never answers it.

After the model's changes, pezate adds one change of its own as the last one: `allow.packages_all_security = true`. Without it, pezate plans and applies updates only for the packages named in `allow.packages`, so a proposal that names only a few packages leaves most security updates unplanned. With it, a security update of any package may be planned and applied, and if you set up automatic approval, it may also be approved automatically. The change is counted with the others in `Change <k> of <n>`, always carries `[WIDEN]` (so the legend of the marks is shown), and has no `AI> ` line:

```text
Change 4 of 4: [WIDEN] allow.packages_all_security
  now:      false
  proposed: true
    Packages not named in allow.packages may also be upgraded.

pezate adds this change itself; the AI did not propose it.
This lets pezate plan and apply security updates for every package, not
only those named in allow.packages. If you set up automatic approval,
these updates may also be approved automatically.

Plan updates for every package with a security update? [Y/n]: 
```

Enter alone or `y` includes it, `n`, `N` or `no` leaves it out (the file then keeps `packages_all_security = false`, which you can change by hand later), and any other answer asks again. pezate does not add it when the current configuration already holds `packages_all_security = true`, or when the model proposed the same change: that one is then asked once, as any other change. Like every marked line, it is shown and asked again on the root screen.

The model can propose only a closed list of settings (the allowlists, Level-B steps on or off (`[level_b] enabled`, which has no effect in this version), the second signer, the rollback mode, the snapper configuration name and retention, and the health checks). The endpoint and model come from what you chose and typed; who approves, the protection level, the restore method, the repositories and the notifications are not proposed. A proposal that does not pass pezate's checks is not used: the setup stops with `The proposal did not pass pezate's checks and is not used. Nothing was changed. Code: ` and a code.

The setup then prints `The change handed to the root screen (from the current configuration):`, the difference, and `Handing over to the root screen. It shows the change again and asks you before anything is written.`

### Your approval key and the group

After the proposal, once every part that talked to the AI model has stopped, the launcher turns to your approval key. It works only for the user who ran `sudo` (named by `SUDO_UID` and checked against `/etc/passwd`), and only with one fixed place in that user's home directory from `/etc/passwd`: `~/.config/pezate/approval_ed25519` and `~/.config/pezate/approval_ed25519.pub`, the default approval key of `pezate approve`, `pezate rollback` and `pezate keep` (see [The default approval key](#the-default-approval-key)).

- **Neither file exists:** the setup prints:

  ```text
  pezate setup: creating your approval key with ssh-keygen as you (not as root), in ~/.config/pezate/approval_ed25519. pezate does not read the private key or its passphrase (only ssh-keygen does).
  Choose a passphrase for this key. You type it at every approval, and pezate refuses an empty one. If you forget it, nobody can recover it: you then make a new key and register it again (see "2. Allow yourself to approve" in the getting-started guide).
  ```

  Before it runs `ssh-keygen`, the setup drops anything typed ahead (so that a key pressed while the proposal was on the screen does not become an empty passphrase) and waits for Enter:

  ```text
  Do not type the passphrase yet. After you press Enter, ssh-keygen starts and asks for it 3 times: twice to make the key and once to check it. Nothing appears while you type, not even *; ssh-keygen works that way, and it does receive what you type. Press Enter to start ssh-keygen > 
  ```

  Enter alone goes on. The setup reads this line with terminal echo off: anything typed there (for example the passphrase meant for `ssh-keygen`) is not shown and is discarded, the setup asks again with `ssh-keygen has not started yet, so what you typed was discarded (it was not shown). Type the passphrase only after ssh-keygen asks for it. Now press Enter alone > `, and after 3 such lines in a row it stops as `too_many_tries` (exit status 29). When the terminal ends (end of file, for example Ctrl-D) or you press Ctrl-C there, the setup stops as `cancelled` (exit status 29) and writes nothing to `/etc/pezate`. It then runs `/usr/bin/ssh-keygen -t ed25519 -C pezate-approval -f ~/.config/pezate/approval_ed25519` as your user and primary group, with no other group, after creating `~/.config` and `~/.config/pezate` with mode 0700 where they are missing. `ssh-keygen` asks for the passphrase on the terminal itself; the setup's own processes do not see it. The step starts on a cleared screen (the lines above are scrolled up first) with the heading `== Approval key ==`, an empty line and the line `pezate setup: approval key step`; each of the setup's lines of the step comes after an empty line; the screen is not cleared again during the step: `ssh-keygen`'s questions, the fingerprint it prints for the new key and the setup's lines stay on the screen until the root screen starts, or until the setup stops (it then scrolls them up, so you can scroll back to the fingerprint). When the key step stops, the screen is cleared first; then come the step's own line on why it stopped and what to do (for example to delete a key without a passphrase, or the `ssh-keygen -p` command), the `refused:` line and the lines on what was not saved, on standard error. If the new key has no passphrase, the setup deletes it and runs `ssh-keygen` again, up to 3 times in all; when the third key has none either, it writes nothing to `/etc/pezate` and exits with status 36 (`approval_key_no_passphrase`). Then it checks the new key as it checks one that was there (next item), so that a `.pub` file put there in the meantime is not registered, and first prints:

  ```text
  pezate setup: the key was made. To check it, ssh-keygen -y asks you for the same passphrase once more. Nothing appears while you type.
  ```

- **Both files exist as regular files:** the setup prints:

  ```text
  pezate setup: checking your approval key ~/.config/pezate/approval_ed25519 with ssh-keygen -y as you (not as root); type its passphrase if ssh-keygen asks for it. pezate does not read the private key (ssh-keygen reads it). Nothing appears while you type.
  ```

  It runs `/usr/bin/ssh-keygen -y -f ~/.config/pezate/approval_ed25519` as you, which prints the public key of the private key (`ssh-keygen` asks for its passphrase), and checks that the `.pub` file holds that same key. Before that, and before any other part of the setup starts, it checks that the key has a passphrase and is not a security key; if not, it leaves the key as it is, writes nothing to `/etc/pezate` and exits with status 36 (`approval_key_no_passphrase`) or 37 (`approval_key_kind_not_supported`).
- **Only one of them, or a link or another kind of file at either name:** the setup stops before it starts any other part, writes nothing and exits with status 27 (`approval_key_unusable`):

  ```text
  pezate-setup-root: ~/.config/pezate/approval_ed25519 and approval_ed25519.pub must be two regular files, or both absent; nothing was written. Move them away (pezate does not replace a key), then run the setup again.
  ```

- **`/usr/bin/ssh-keygen` is missing, is not a regular file owned by root that group and others cannot write, or is not executable:** the setup stops before it starts any other part, writes nothing and exits with status 27 (`approval_key_no_ssh_keygen`):

  ```text
  pezate-setup-root: /usr/bin/ssh-keygen is missing, is not a regular file of root that only root may change, or is not executable, so the approval key cannot be made or checked; nothing was written. Install the package openssh-client and run the setup again, or do both steps by hand as in "2. Allow yourself to approve" of the getting-started guide.
  ```

  See [2. Allow yourself to approve](#2-allow-yourself-to-approve) for the steps by hand.

pezate does not read the private key; `ssh-keygen` reads it when it creates or checks it here, and when it signs later. Root reads only the public key: through no link and across no mount point, a regular file of yours not writable by group or others and not on a FUSE file system, at most 1024 bytes, holding one `ssh-ed25519` or `sk-ssh-ed25519@openssh.com` key. An `sk-ssh-ed25519@openssh.com` key (a security key) passes this form check, but the setup then refuses it as an approval key, writes nothing to `/etc/pezate` and exits with status 37 (`approval_key_kind_not_supported`). Its type and key (not its comment) and your user name go to the root screen, not to the AI model.

If the key step fails, nothing is written and the setup ends:

- the `.pub` file does not hold the public key of the private key (exit status 27, `approval_key_mismatch`):

  ```text
  pezate-setup-root: ~/.config/pezate/approval_ed25519.pub is not the public key of ~/.config/pezate/approval_ed25519; it was not used and nothing was written. Move both files away, or fix the pair by hand, then run the setup again.
  ```

  `ssh-keygen -y -f ~/.config/pezate/approval_ed25519 > ~/.config/pezate/approval_ed25519.pub` writes the matching public key again. This also stops a key that the setup has just created, when the `.pub` file changed before the check;
- the private key was replaced by another file during the step: the setup notes the private key's device and inode right after `ssh-keygen` created it (for a pair that was there, before `ssh-keygen -y` reads it) and looks again after it has read the public key, so that a swap of both files for another matching pair that is still in place when the public key has been read stops the setup (exit status 27, `approval_key_mismatch`):

  ```text
  pezate-setup-root: ~/.config/pezate/approval_ed25519 was replaced by another file while the setup was checking it; it was not used and nothing was written. Run the setup again.
  ```

- `ssh-keygen` did not finish: you stopped it, typed a wrong passphrase (also when it checks a key it has just created), or did not answer within 15 minutes (exit status 28, `approval_key_failed`):

  ```text
  pezate-setup-root: ssh-keygen did not finish; no approval key was registered and nothing was written. Run the setup again.
  ```

- the `.pub` file, after `ssh-keygen`, is not a regular file of yours that group and others cannot write, is on a FUSE file system, or does not hold one such key (exit status 27, `approval_key_unusable`);
- the kernel has no `openat2(2)`, which the setup needs to read the public key without following links or crossing mount points (exit status 27, `approval_key_no_openat2`); register the key by hand as in [2. Allow yourself to approve](#2-allow-yourself-to-approve):

  ```text
  pezate-setup-root: this kernel does not have openat2(2), so the approval key's public key cannot be read with the checks the setup needs; no approval key was registered and nothing was written. Do both steps by hand as in "2. Allow yourself to approve" of the getting-started guide.
  ```

Each of these stops, and those with status 27 above, is followed by `pezate-setup-root: refused: <code>` on standard error.

A key that `ssh-keygen` created stays in `~/.config/pezate` when the setup stops later or you do not approve on the root screen; the next run checks it instead of creating another.

There is no key step when there is no such user: when you run the setup as root without `sudo`, when the user is `root` or one of pezate's service users, has a uid outside 1000 to 59999, has root's group (gid 0) as primary group or has no login shell, or when the home directory, `~/.config` or `~/.config/pezate` cannot be used: a link anywhere in the path from `/` to them, also above the home directory (for example a `/home` that is a link, which `pezate approve` follows), or one of these three directories not owned by you or writable by group or others (`chmod go-w ~ ~/.config ~/.config/pezate` fixes the mode). In that case, do the steps of [2. Allow yourself to approve](#2-allow-yourself-to-approve) by hand. Then the root screen, and the end of the output, say:

```text
No approval key was registered and nobody was added to pezate-admin: to approve plans, do both by hand as in "2. Allow yourself to approve" of the getting-started guide (put an ed25519 public key in /etc/pezate/signers.d/ and run: sudo usermod -a -G pezate-admin <your user>, then log in again).
```

### The root screen

`pezate-config-apply --from-setup`, running as root, checks the proposed file with the same checks as a configuration you write by hand (and stricter ones for `[ai]`), then shows its own difference on the terminal:

```text
== Review and save ==

pezate setup: review the change to /etc/pezate/pezate.toml.
```

followed by an empty line and one line per changed setting, with the marks above and `[DESTINATION]` for a change of where data is sent (the AI provider, endpoint or model; the line of `host.protection_level` names the level as the screens do, with the word of the file after it, for example `+ host.protection_level Protect-1 (PL1 in the file)`), and, after one more empty line, `AI key: will be placed (not shown)` (or `AI key: will replace the key placed now (neither is shown)`) and the lines on the protection level; an empty line comes before each question. On a host declared Protect-0 whose `/` is not btrfs, it may first offer, from pezate's own fixed code and not from the model, the experimental diff backup, marked `[LOWER]` (see `pezate-config-apply(8)`); that offer then comes right under the heading, and the screen of the difference after it does not show the heading again.

With a key and a user from the key step, the root screen checks them again before it asks anything: the user against `/etc/passwd` and `SUDO_UID` (`approver_refused`), the key as the executor parses a key of `signers.d` (`launcher_invalid`), `approval.signers` is the default `/etc/pezate/signers.d/` (`signers_not_default`), every file in `signers.d` reads as the executor reads it and, with the new key, there are at most 256 files, the executor's own limit (`signers_invalid`), a `signers.d/<user>.pub` with another key in it is not replaced (`signer_exists`), and the group `pezate-admin` exists (`admin_group_missing`). When the key is already in `signers.d`, under any file name, or you are already a member of the group, it shows one of these lines and does not ask about it:

```text
Approval key: <fingerprint> is already registered as /etc/pezate/signers.d/<file>; not written again.
Group: <user> is already in pezate-admin; not changed.
```

Then two lines give the protection level of the configuration written and whether pezate applies changes at it, for example:

```text
Protection level: Protect-1 (chosen by you in this setup; pezate cannot tell how important this server is).
    Protect-1: your own machine, where a problem affects only you. pezate applies changes here.
```

For a level kept from the file, the first line ends `(declared in /etc/pezate/pezate.toml; the setup keeps it).` The root screen cannot see which number you typed in the setup: it receives the level from the setup's unprivileged parts. Compare the level shown here with the one you chose, and answer `n` if they differ.

In line form, when at least one line is asked on its own, a line after an empty line first says how many, for example `pezate now asks about 5 lines, one at a time: 2 from the list above and 3 changes to this server outside pezate.toml.` Each marked line is then shown again on its own and asked:

```text
Approve this marked change? [Y/n]: 
```

A level chosen in this setup is shown on its own line in the same way, also when it carries no mark, and asked:

```text
Approve this protection level? [Y/n]: 
```

After the marked lines of the configuration come, each asked the same way and counted with them (at most 20 lines asked on their own in all), the approval key and the group:

```text
+ signers.d/<user>.pub <user> SHA256:<fingerprint> [APPROVER]
+ pezate-admin <user> [GROUP]
```

Under the `[APPROVER]` line:

```text
Registers this public key in /etc/pezate/signers.d: plans signed with its private key can be approved. The private key stays in the person's ~/.config/pezate; pezate does not read it (ssh-keygen reads it when it signs).
```

A second note follows it. It says that the fingerprint shown is that of the public key `ssh-keygen -y` printed from your private key, and that for a key the setup has just created it should be the same as the one `ssh-keygen` printed when it created the key; if the two differ, answer `n`.

Under the `[GROUP]` line:

```text
Adds this person to the group pezate-admin: they can then ask pezate to check, approve, roll back and keep. It takes effect after they log in again.
```

Then the snapper lines, on a host where the configuration written is at Protect-0 or Protect-1 with `[snapshot] backend = "snapper"`, root itself finds that `/` is btrfs and snapper is installed, `pezate-exec` is a system user and `/etc/snapper/configs` exists. When there is no configuration named by `[snapshot] config` and that name is `root`:

```text
+ snapper create-config root / [SNAPPER]
```

with the note `Creates the snapper configuration "root" for / (and its .snapshots subvolume), with timeline snapshots off. pezate takes one snapshot before each change it applies.` Then, unless `pezate-exec` is listed already:

```text
+ snapper ALLOW_USERS pezate-exec (config <name>) [SNAPPER]
```

with the note `Lets pezate's executor (the user pezate-exec) take and remove snapshots of / with this configuration. Users already listed stay: <users>.` The users listed now stay in the list. `ALLOW_USERS` lets `pezate-exec` create, delete, undo changes of and roll back snapshots of `/` with that configuration (see snapper(8), PERMISSIONS). When the setup does not do this step, the screen says why in a line that begins `Snapper: not set up by this setup, because `; for an `ALLOW_USERS` line of another form than `ALLOW_USERS="name name ..."` it leaves the line alone and shows the command to run by hand. Then do the snapper step of [3. Configure](#3-configure) by hand.

Last among the lines asked on their own:

```text
+ restart pezated-exec.service [RESTART]
```

with the note `Restarts pezate's executor so that it uses this configuration. No procedure can be running now: none starts before the setup is finished.`

Then the whole change:

```text
Write this configuration, make the system changes above and restart the executor? [Y/n]: 
```

Enter alone or `y` approves. `n`, `N` or `no`, to any of these questions, or the end of input prints `Nothing was written.`; nothing is written or changed. Any other answer (`Y` and `yes` included) asks again, up to three times in all, then writes nothing in the same way. Input typed before a question is shown is dropped, so it never answers it. When the proposed file acts as the current one, the screen shows `The configuration is unchanged.` and, in line form, asks only `Finish the setup with this configuration (place the AI key, if any, make the system changes above, apply the polkit rules and restart the executor)? [Y/n]: `.

On a terminal where the setup shows full-screen pages, the root screen is not asked line by line. After the approval key step, the setup starts its draw role, an unprivileged process that did not talk to the AI service, and the root screen has it show the lines above (without their questions), every file the setup writes with its content (the AI key file by its path only) and a check code, on one page titled `Review and save`, for reading only. Down, PgDn or Space read on. Only after the last line was shown can you choose `Do not write` (chosen at the start) or `Continue to the final check` with Left, Right or Tab and Enter; `Do not write`, Esc, `q`, Ctrl-C or the end of input prints `Nothing was written.` and writes nothing. The page's own lines are in English in this version. Nothing is approved on the page: the root screen then stops the draw role and prints its own final check:

```text
== Final check (printed by pezate's root part) ==

Approval key:     <fingerprint>
AI destination:   <host>
Protection level: <level>
Files to write:   <n>   check code <code> (as on the review screen)
```

followed by `These <total> changes need your approval:` and each line that line form asks on its own, with its `[<i>/<total>]`, its mark and its notes, and then one question:

```text
Write all of this? Type y to write; Enter alone writes nothing [y/N]: 
```

Check that the lines match what you chose and that the check code is the one on the page. Only `y` or `yes` writes; Enter alone, any other answer (`Y` included) or the end of input prints `Nothing was written.` and writes nothing; the question is asked once. When the final check does not fit the terminal, it is printed in parts, each but the last followed by `-- <shown> of <all> lines shown. Press Enter for the next lines; the question comes after the last line. --`; what you type there only shows the next lines. When the setup itself offers the diff backup, or the full-screen view cannot be used, the root screen is in line form as above, after the line `The full-screen view did not start. The setup continues here as text.` when the draw role had started.

### What is written

After the last yes, `pezate-config-apply`:

- writes the key to `/etc/pezate/ai.d/api-key`, owned by root with mode 0600, and prints `wrote /etc/pezate/ai.d/api-key (mode 0600; the key is not shown)`. The key is not written to `pezate.toml` or to any log;
- writes your public key, without its comment, to `/etc/pezate/signers.d/<user>.pub` (root:root, mode 0644; it creates `/etc/pezate/signers.d/` as root:root, mode 0755, when it is missing) and prints `wrote /etc/pezate/signers.d/<user>.pub`; it does not write over a file that is already there, also one that appeared a moment before (`signer_exists`), and no temporary file appears in `signers.d`, which the executor reads;
- writes `/etc/pezate/pezate.toml` (root:root, mode 0644), after keeping the previous file, if there was one, as `/etc/pezate/pezate.toml.before-setup`;
- adds you to `pezate-admin` with `/usr/sbin/usermod -a -G pezate-admin -- <user>`, reads `/etc/group` again to check that you are a member (`group_add_failed`, exit status 7, otherwise), and prints `added <user> to the group pezate-admin`;
- runs the snapper step: `snapper -c root create-config /` and `snapper -c root set-config TIMELINE_CREATE=no` (printing `created the snapper configuration root`), then `snapper -c <name> set-config "ALLOW_USERS=<users> pezate-exec"` (printing `added pezate-exec to ALLOW_USERS of <name>`), each only when it was on the screen;
- restarts the executor with `systemctl restart pezated-exec.service`, waits up to 10 seconds for it to be active, and prints `restarted pezated-exec.service`;
- writes the polkit rules and `/etc/pezate/polkit-applied`, as `sudo pezate-config-apply` does, so the setup is done;
- sends one line to the system log with the hashes of the old and new configuration, the names of the changed settings, your user name, the SHA256 fingerprint of your approval key, whether the key was registered, the file in `signers.d` that holds it, whether you were added to the group, whether the snapper configuration was created and `pezate-exec` added to its `ALLOW_USERS`, whether the executor was restarted, and the protection level written (not their text values, not the AI key and not the public key);
- at the end, when everything above succeeded, starts the first download with `systemctl start --no-block pezate-fetch.service` (the unit the hourly timer starts) and does not wait for it; if that fails, it prints `pezate could not start the first download now. The timer pezate-fetch.timer starts it within an hour.` and ends as it would have.

If a write fails after your last yes, it puts back the files it wrote, sets `ALLOW_USERS` back to the users listed before, takes you out of `pezate-admin` again (`/usr/bin/gpasswd -d <user> -- pezate-admin`) and removes the public key it registered (and `/etc/pezate/signers.d/` when this run created it, only if it is still that directory, compared by device and inode, and it is empty), or lists what it could not put back and how to do it by hand; a snapper configuration this run created is kept, and the next run uses it. The details are in `pezate-config-apply(8)`.

If the restart fails, or the executor is not active within 10 seconds, nothing is undone: the files stay written, the setup goes on to the polkit rules, and in place of the last screen below it prints its warnings and, as its last line:

```text
pezate setup wrote the configuration, but pezated-exec did not start again. See: journalctl -u pezated-exec.service. When it is fixed: sudo systemctl restart pezated-exec.service
```

with exit status 32 (`executor_restart_failed`).

After the paths written, it says what it did with the approval key:

```text
Approval key registered: <user> SHA256:<fingerprint> in /etc/pezate/signers.d/<user>.pub. Your private key stays in ~/.config/pezate/approval_ed25519, where pezate approve, rollback and keep look for it.
```

The setup asks nothing and prints nothing about automatic approval, does not change `[approval] mode` and signs no policy; see [Automatic approval on a test machine (Protect-0)](#automatic-approval-on-a-test-machine-protect-0), and the line on it in `pezate help`.

When this run added you to `pezate-admin`, its last screen is:

```text
pezate setup is complete. Log in again for the group pezate-admin to take effect.
pezate now downloads vulnerability information for the first time. This usually takes 2 to 3 hours (about 2.5 hours in our tests); most of this time is spent downloading data, and pezate asks the AI only when there is something to plan from. To see the progress, run pezate status.
```

Log out and log in again before you use the `pezate` commands that need the group; until then they stop with `permission denied` (see [2. Allow yourself to approve](#2-allow-yourself-to-approve)). When you were a member already, or there was no key step, the last screen is:

```text
pezate setup is complete.
pezate now downloads vulnerability information for the first time. This usually takes 2 to 3 hours (about 2.5 hours in our tests); most of this time is spent downloading data, and pezate asks the AI only when there is something to plan from. To see the progress, run pezate status.
```

Then continue with [4. Create a procedure](#4-create-a-procedure).

### If it stops

Every stop before the last yes on the root screen writes nothing to `/etc/pezate`, and prints the way to configure by hand. The setup is then not done, so `pezate` offers it again. When the launcher stops before the root screen (any of its stops or refusals below, but not exit status 24 when a configuration already exists), the last two lines it prints, right after its `setup stopped:` or `refused:` line on standard error, are:

```text
pezate did not change anything in /etc/pezate during this setup, so there is nothing to remove or undo. Run pezate again to start over.
To configure pezate by hand instead, see pezate help.
```

When the setup made an approval key with a passphrase in this run and the key stays in `~/.config/pezate` (a stop after the key step), the next line is:

```text
Your approval key stays in ~/.config/pezate; the next run checks it and asks for its passphrase.
```

The next run finds that pair and checks it with `ssh-keygen -y` (which asks for its passphrase) instead of making another; delete both files first if you want a new key.

`pezate-config-apply` prints the same line last, after its own `refused:` line, when the root screen stops before it begins to write its first file: an answer of `n` there, or the end of input (exit status 14, after `Nothing was written.`) or a refusal before the writing, followed by the line on the approval key whenever its key step ran. Once it has begun to write, it does not print these lines, whatever the result.

- **Exit status 5** (`setup_needed`): the setup is not done and was not started, because standard input or output is not a terminal, no language was chosen, or sudo or the launcher is missing, is not a regular file of root, can be written by group or others, or could not be executed. Apart from the terminal case, `pezate` prints `pezate: the setup did not start: <code>; to configure by hand, edit /etc/pezate/pezate.toml and run: sudo pezate-config-apply`. Run `pezate` again in a terminal; if sudo is not allowed for you, ask an administrator to run `pezate`; or configure by hand ([3. Configure](#3-configure)).
- **Exit status 6** (`setup_already_done`): a configuration has already been applied on this host. To change it, edit `/etc/pezate/pezate.toml` and run `sudo pezate-config-apply`, as in [3. Configure](#3-configure).
- **Exit status 27** (`approval_key_unusable`, `approval_key_mismatch`, `approval_key_no_ssh_keygen`, `approval_key_no_openat2`), **28** (`approval_key_failed`), **36** (`approval_key_no_passphrase`) or **37** (`approval_key_kind_not_supported`) from the launcher: your approval key could not be created or checked; see [Your approval key and the group](#your-approval-key-and-the-group).
- **Exit status 26** (`setup_user_invalid`) from the launcher: the system user or group `pezate-setup` is missing or not as the package creates it, or a line of `/etc/passwd` or `/etc/group` stops the check. Every line of both files must have the passwd(5) or group(5) form, no second line may repeat the name or the id of the user or group `pezate-setup`, and no second line of `/etc/passwd` may repeat the user name of the person who ran the setup through `sudo` (`usermod` and the login look that person up by name); the names on the other lines are not checked against pezate's rules for names, which apply only to `pezate-setup` and to the user who ran `sudo`. When a line stops it, the launcher first prints the file and the line number, counted from 1, not the name on that line; either of the first two sentences can name either file, and the third names only `/etc/passwd`:

  ```text
  pezate-setup-root: line <n> of /etc/passwd does not have the passwd(5) or group(5) form (for example a comment, a + line of old NIS setups, or a broken line), so the system user pezate-setup cannot be checked; nothing was written. Fix or remove that line, then run the setup again.
  pezate-setup-root: line <n> of /etc/group repeats the name or the id of the system user or group pezate-setup; nothing was written. Remove the second entry, then run the setup again.
  pezate-setup-root: line <n> of /etc/passwd repeats the user name of the person who ran the setup through sudo, which usermod(8) and the login look up by name; nothing was written. Remove the second entry, then run the setup again.
  ```

- **Exit status 28** (`fds_inherited`) from the launcher: it was started with a file descriptor open other than 0, 1 and 2 that is not close-on-exec, which every part of the setup would inherit. It stops before anything else and prints:

  ```text
  pezate-setup-root: it was started with a file descriptor open other than 0, 1 and 2, which every part of the setup would inherit; nothing was written. Run pezate setup from a shell that holds no other descriptor open (sudo closes them unless told otherwise).
  ```

- **Exit status 29** (`setup_stopped`) from the launcher: the setup stopped before the root screen, for example after `n` on the consent screen, a proposal that did not pass pezate's checks, or `too_little_time` (see [The proposal](#the-proposal)); `pezate-setup-root: setup stopped: <reason>` is printed on standard error (when the AI part gave no proposal, the line with its code and the reason instead; see [The proposal](#the-proposal)). When the launcher had also refused at that point (the AI role could not be started or confirmed not dumpable), a second line `pezate-setup-root: also refused: <code>` follows it, and the exit status stays 29.
- From the root screen, about the approval key and the group: **exit status 4** (`approver_refused`, `signers_not_default`, `admin_group_missing`), **6** (`signer_exists`, `signers_invalid`), **7** (`group_add_failed`, after the writes were put back) or **9** (`launcher_invalid`). For `signer_exists`, move `/etc/pezate/signers.d/<user>.pub` away, or rename it, if you no longer use that key; for `signers_invalid`, fix the directory as in [2. Allow yourself to approve](#2-allow-yourself-to-approve); for `signers_not_default`, the setup registers keys only in the default directory: take the `approval.signers` line out of `/etc/pezate/pezate.toml` (or configure by hand, [3. Configure](#3-configure)). Then run the setup again.
- **Exit status 32** (`executor_restart_failed`) from the root screen: everything was written, but the executor did not start again; see [What is written](#what-is-written).
- Once sudo has run, the exit status is that of sudo, of the launcher (`pezate-setup-root: refused: <code>`, statuses 20 to 31, 36 and 37, listed in `pezate(1)`, EXIT STATUS) or of `pezate-config-apply` (see `pezate-config-apply(8)`).

- If an earlier run was stopped while it was writing the files (for example by a hang-up of the terminal or SIGTERM), the temporary file of that write may be left behind. The next run of the setup looks for such files in `/etc/pezate`, `/etc/pezate/ai.d` and, for the rules file, `/etc/polkit-1/rules.d`, prints one line for each and goes on without removing them:

  ```text
  pezate setup: a temporary file left by an interrupted run was not removed: <path>
  ```

  A file in `/etc/pezate/ai.d` may hold the AI key. Check each file, then remove it by hand (see `pezate-config-apply(8)`).

The by-hand path below stays available: use it when you have no AI key or do not want to send these facts, and for every change after the setup.

## 3. Configure

This is the way to configure pezate by hand: without an AI key, instead of the guided setup, and for every change after it. If you ran the guided setup, you need the snapper step below only when its root screen said `Snapper: not set up by this setup, because ...` or showed a command to run by hand, and the executor restart only when the setup ended with `executor_restart_failed`.

Edit `/etc/pezate/pezate.toml` as root, for example with `sudoedit /etc/pezate/pezate.toml` (opened as your own user, the file is read-only). On a new installation the package copies the example configuration there, and that file declares no protection level, so pezate applies nothing on this host until you declare one (see [Declare the protection level](#declare-the-protection-level) below).

You only need to change a few lines; leave everything else as it is. In the file, find each table below and add these lines under its name, with your own values (the commented lines there, such as `# packages = []` and `# Example: endpoint = ...`, only show the form; removing the `#` from an `# Example:` line does not give a valid line):

```toml
[allow]
packages = ["nginx"]           # the packages pezate may upgrade
units = ["nginx.service"]      # the services it may restart or check

[ai]
endpoint = "https://ai.example.com/v1"   # your model's https endpoint
model = "your-model-name"

[host]
protection_level = "PL1"       # PL0 or PL1; see below
```

Each table name (`[allow]`, `[ai]`, `[host]`) is already in the file once; do not add it a second time. Then place the API key, let pezate take snapshots and apply the configuration, as described below. The rest of this section explains these and the other settings, if you want to change them:

- **`[ai]`**: `provider = "openai"` (the only protocol in this version: OpenAI-compatible chat completions over https; leaving the line out means the same), the model endpoint (the base URL, such as `https://ai.example.com/v1`: an `https://` address on port 443 with a host name, not an IP address, and without user information, `?` or `#`; pezate adds `/chat/completions` itself, so do not include it), the model name (1 to 128 characters: letters, digits and `. _ - : /`), `timeout_sec` (10 to 300, default 180: how long sending a request and reading its answer may take) and `retries` (0 to 3, default 2: how often a request that never left the host is sent again). The endpoint must be trusted by the system's certificate store: `ca_file` is not accepted in this version. `auditor_model` sets a separate model for reviewing Level-B steps (script steps; *planned*, as Level-B steps are not run in this version); if left empty, the same endpoint is used with separate instructions.
- **`[allow]`**: the packages and services pezate may touch, and the directories under which Level-A steps (standard steps) may edit files (`file_paths`, empty by default; a file is allowed only when it is below a listed directory, so list a directory, not the file itself). A file step writes, as root, content that the planner wrote from the AI model's answer. Some places outside the refused ones still hold files that other programs read as code or as settings that can run code, for example `/etc/apache2`, `/etc/rsyslog.d` or `/var/www`; listing such a place in `allow.file_paths` lets content written there run. List only directories whose files hold data, and read the difference `pezate show` prints for each file step before you sign. Level-A steps can never write to certain locations, even if you list them: places where code runs as root (such as cron and service units), permission and authentication settings (sudoers, PAM, SSH configuration and keys), kernel parameters, package trust (repository settings, signing keys, CA certificates) and pezate's own files. Changes there will need a Level-B step and the second approval, in which you explicitly open that location *(planned: Level-B steps are not run in this version)*. A procedure that writes there is refused with `refused_path` when it arrives and again just before its first step. The same goes for anything at or below `/home` or `/root`, which the executor's sandbox hides from it. Level-A steps also never write at or below `/tmp` or `/var/tmp`, where the sandbox gives the executor its own copies, so a file written there would not be the host's (`path_not_allowed`), and never overwrite a file that is executable now (`executable_target`). pezate refuses to stop some units even when you list them (`stop_of_protected_unit`): remote access (`ssh`, `sshd`, their sockets and instances, the console logins `getty@`, `serial-getty@`, `autovt@` and `console-getty`, and the VPN units `wg-quick@`, `tailscaled` and `openvpn`), the network (`systemd-networkd`, `NetworkManager`, `networking`, `systemd-resolved` and others), firewalls (`nftables`, `ufw`, `firewalld`, `netfilter-persistent`, `iptables`, `ip6tables` and others), cloud agents, pezate's own units, and `polkit`, `dbus`, `dbus-broker`, `systemd-journald`, `auditd`, `rsyslog`, `syslog.socket`, `chrony` and `chronyd`; the exact list is in `pezate(1)`. Restarting or reloading them stays allowed when they are listed, and other allowed units can be stopped. Some of them cannot be listed in `[allow] units` at all (`unit_refused`), such as `polkit`, `dbus`, `systemd-journald` and every unit whose name starts with `systemd-` or `pezate`. Stopping a unit that is not on this list can also stop protected units that depend on it, and a restart can stop units that conflict with it. A protected unit that pezate restarts stays stopped if it does not come back up. Checking these dependencies, and allowing restart and reload without stop, are *planned* for 1.0.
- **`[notify]`**: where results should be sent in addition to the system journal. Sending to a webhook (pezate's signed format or Slack) is off by default. To turn it on, set `webhook = true`, list the allowed hosts in `allowed_hosts` and put the URL and signing key in their own files under `/etc/pezate/notify.d/` (`root:pezate-notify`, mode `0640`), not in `pezate.toml`. See [Receiving pezate's webhook](../README.md#receiving-pezates-webhook) for how to check the signature. If these settings or the webhook's files cannot be used, the notifier turns the webhook off and sends to the journal only, and `pezate status` warns `notify_config_fallback`, with the notifier's code and field in brackets (`unknown` when its status file was refused); check `journalctl -u pezate-notify` and the `notify_config_invalid` event in the notifier's audit log, fix the setting or file it names, and the warning clears after the notifier's next run. Email is planned. `journal` and `spool` are on by default: results go to the journal and to a local queue, from which a separate notifier sends them, so the component that changes the system never uses the network.

Put the model endpoint's API key in its own file, readable only by root (not in `pezate.toml`):

```sh
sudo install -o root -g root -m 0600 <file> /etc/pezate/ai.d/api-key
```

The file holds the key on one line: printable ASCII without spaces, at most 4096 bytes; one trailing newline is accepted. No pezate service user can open this file: systemd hands a copy to each planner run, and the planner holds that copy while it runs, so a planner that has been taken over can read the key and send it out (see [Limits we accept](security-model.md#limits-we-accept)). Until the file is there, systemd skips each planner run (the unit has `ConditionPathExists=` on the file), and `pezate status` warns `ai_key_not_placed`. Once it is in place, the next run picks it up, with no reload or restart. pezate does not write the key to any log.

Level-B steps (script steps) are not run in this version, whatever `[level_b] enabled` says. Once they are (*planned*), they are on by default; set `[level_b] enabled = false` if you want pezate to use Level-A steps only. The table was called `[l3]` before; a configuration that still has an `[l3]` table is refused (`config_section_renamed`), so change that line to `[level_b]`.

The restore method, `[snapshot] backend`, is `"snapper"` by default; leave it as it is. `"diff-backup"` is an experimental method for a host declared Protect-0, used only when it is written in the configuration, by you or by the guided first-time setup: on a host declared Protect-0 whose `/` is not btrfs, the setup proposals that `pezate-config-apply --from-setup` shows include `backend = "diff-backup"`, marked `[LOWER]`, and the line is written only when you answer `y` (see [Run the guided setup](#run-the-guided-setup) and `pezate-config-apply(8)`). The diff backup saves and restores only the upgraded packages and their configuration files, and does not undo changes made by hand. Read what `pezate show` says about it before you approve. This version does not accept `"none"` yet. Do not keep an `allow_without_snapshot` line from an older configuration: it is refused (`replaced_key`), see [Configuration](../README.md#configuration).

Let pezate take snapshots. Once, as root, allow the executor's user to use the snapper configuration of the root file system:

```sh
sudo snapper list-configs                          # a configuration for / must exist, named "root" unless you set [snapshot] config
sudo snapper -c root get-config | grep ALLOW_USERS # who may use it already
sudo snapper -c root set-config "ALLOW_USERS=pezate-exec"
```

`set-config` replaces the list, so if other users are already listed, name all of them, separated by spaces (for example `"ALLOW_USERS=alice pezate-exec"`). `ALLOW_USERS` lets each user listed create, delete, undo changes of and roll back snapshots of `/` with that configuration (see snapper(8), PERMISSIONS), including the restore points pezate takes; keep the list to the users who need that. If there is no `root` configuration, `sudo snapper -c root create-config /` creates one. If your configuration for / has another name, set it in `[snapshot] config` and use that name in the commands above. Without this step, a procedure that arrives is kept as one prepared for you to run when the executor can tell that snapper does not let it take a snapshot (see [Procedures pezate does not apply](#procedures-pezate-does-not-apply)); when it cannot tell, the first snapshot of an approved procedure fails with `no_permissions`.

Then apply the configuration:

```sh
sudo pezate-config-apply
```

This turns the allowlist into the polkit rules that limit what the executor may ask the system to do. **Run it again after every change to the configuration.** The executor reads the configuration only when it starts; until it is restarted, `pezate status` warns `executor_config_stale`, and plans made from the new configuration are refused.

After it writes the files, `pezate-config-apply` asks the running executor which configuration it loaded and whether a procedure is running. When the executor still uses the previous settings, no procedure is running or rolling back, and standard input and standard output are both terminals, it asks:

```
The executor still uses the previous settings. Restart it now so they take effect? [Y/n]
```

Enter alone or `y` restarts the executor. `n`, `N`, `no` or the end of input restarts nothing; any other answer asks again, up to three times. After a yes it asks the executor once more, and restarts nothing if a procedure started meanwhile or the executor no longer answers. Otherwise it runs `/usr/bin/systemctl restart pezated-exec.service`, then `/usr/bin/systemctl is-active pezated-exec.service`, sends one line to the system log, and prints as its last line either `The executor restarted and uses the new settings.` or, after the command that failed and its exit status, `The executor did not restart (systemctl reported <state>). Check it with systemctl status pezated-exec, then run sudo systemctl restart pezated-exec.`

It does not ask when standard input or standard output is not a terminal, when a procedure is running, or with `--only-if-unchanged` (the package upgrade path). Then, and after any answer but yes, it restarts nothing and its last line is `The executor still uses the previous settings. When no procedure is running (pezate status), run: sudo systemctl restart pezated-exec`. When the executor gives no answer (it is not running, or too slow), it asks nothing and its last line is `pezate could not ask the executor which settings it uses. If they changed, run sudo systemctl restart pezated-exec when no procedure is running (pezate status shows it).` In these cases, and when the restart failed, restart the executor yourself when no procedure is running (`sudo systemctl restart pezated-exec.service`). When the executor already uses the file as it is, no line is added. The guided setup does not ask this question: it restarts the executor itself (see [Run the guided setup](#run-the-guided-setup)).

Until you run `pezate-config-apply`, pezate will not start new changes, and `pezate status` will remind you. If you narrow the allowlist, the system-level permissions stay as wide as before until you run it.

### Declare the protection level

In this version, pezate applies changes only on hosts whose configuration declares protection level Protect-0 or Protect-1. On any other host, including one with no declaration, it collects advisories but does not apply changes, and in this version it does not keep the procedures it would have applied; handing them over for you to run yourself is *planned*.

The levels say how much a problem on the machine would cost:

- **Protect-0**: a test machine where a problem affects nobody, such as a fresh installation or a test virtual machine.
- **Protect-1**: your own machine, where a problem affects only you, such as your development machine, a home server or a hobby VPS.
- **Protect-2** and **Protect-3**: business systems that other people depend on (Protect-2), and critical or regulated systems (Protect-3). This version does not apply changes on them.

Declare the level in the `[host]` table of `/etc/pezate/pezate.toml` (the guided setup asks for it when none is declared, see [Protection level](#protection-level)):

```toml
[host]
protection_level = "PL1"   # PL0 or PL1: the only levels this version applies changes on
```

The configuration values for Protect-0 to Protect-3 are `"PL0"` to `"PL3"`. Write the value exactly as one of the strings `"PL0"`, `"PL1"`, `"PL2"` or `"PL3"`, in capitals. A missing line counts as not declared, and any other value (another spelling such as `"pl1"`, spaces, or a number) counts as invalid; both are treated as Protect-2. Any other key in `[host]`, such as a misspelled `protection`, makes the executor refuse the whole file (`bad_toml`).

A host that is not declared Protect-0 or Protect-1 still collects advisories, but the planner makes no procedure there and does not ask the AI: it does not read the key or send anything to the endpoint. Each run ends with exit status 0, and the planner's journal (`journalctl -u pezated-plan.service`) says:

```
pezated-plan: this host is not declared Protect-0 or Protect-1 in [host] protection_level, so no plan is made and the AI is not asked (protection_level_not_preview)
```

In this version no procedure is kept on such a host for you to review. If a procedure does reach the executor there, the executor refuses it (`protection_level_not_preview`). A procedure approved earlier is refused before its first step with the same code, and nothing is changed. Rollback is not affected: an automatic rollback after a failed check, and a rollback you sign with `pezate rollback`, work on such a host as before.

`pezate status` shows the declared level right under the executor's state: `Protection level: Protect-0`, `Protect-1`, `Protect-2` or `Protect-3`, `Protection level: not declared (treated as Protect-2)`, `Protection level: invalid (treated as Protect-2)`, or `Protection level: not reported by the executor` (an older executor). On a host that is not declared Protect-0 or Protect-1 it also warns:

```
Warning: protection_level_not_preview: this host is not declared Protect-0 or Protect-1 in [host] protection_level ("PL0" or "PL1"), so changes are not applied on this host: every procedure is refused before it changes anything. This version applies changes only on test or low-importance hosts (Protect-0, Protect-1).
```

`pezate show` and `pezate approve` start with the same `Protection level:` line and, on such a host, the line `This host is not declared Protect-0 or Protect-1 (it is declared Protect-2 or higher, not declared, or invalid); pezate does not apply changes here`. With `--json`, `pezate status` and `pezate show` give the value as `protection_level`: `"PL0"` to `"PL3"`, `"not_declared"` or `"invalid"`, or `null` when the executor did not report it.

The executor reads the declaration only when it starts, like the rest of the file: after you change it, run `sudo pezate-config-apply` and let it restart the executor, or restart it yourself, as described above. Until the executor has restarted, `pezate status` warns `executor_config_stale` and the executor runs no procedure.

Declare the level honestly: pezate cannot tell how important this server is, or that it matters more than you said. The declaration limits where pezate applies changes; it is not a protection against someone who has root on the machine, who can change it.

## 4. Create a procedure

You do not need to start anything: every hour, a timer fetches the latest advisories (`pezate-fetch.timer`), and when the fetch ends the collector checks which ones affect this server and starts the planner, which lets the AI investigate how the affected software is installed and used and writes a procedure. Nothing is applied. So after you install and configure pezate, the first fill usually takes 2 to 3 hours (about 2.5 hours in our tests); most of this time is spent downloading data, and pezate asks the AI only when there is something to plan from. When a procedure appears in `pezate status`, you can read it with `pezate show <plan_id>`. On a new host the first import of advisories takes longer (see [The first import of advisories](#the-first-import-of-advisories)). To start a round now instead of waiting for the timer:

```sh
pezate check    # starts the fetcher and the discovery scanner once; the collector and the planner follow on their own
```

`pezate check` applies nothing and runs at most once in 10 minutes for all users together (`check_rate_limited`). It is refused while `pezate-fetch.timer` or `pezate-scan.timer` is not enabled (`check_timer_disabled`); then start the unit by hand, for example `sudo systemctl start pezate-fetch.service`. Because the AI does real investigation, a new procedure can take a while to appear. A `pezate plan` command that creates a procedure and shows it is *planned*.

After this, pezate keeps collecting on its own. `pezate status` lists the procedures and their state, and its `Last fetch:` and `Last scan:` lines show how the last runs of the fetcher and the scanner ended. `pezate list` lists the procedures with their state (`--state <state>` for one state only). Showing what is unpatched is *planned*.

### If the planner cannot use the model

To start one planner run alone, without fetching and collecting first, use `sudo systemctl start pezated-plan.service`. Its messages are in its journal (`journalctl -u pezated-plan.service`). `pezate status` also shows the planner's warnings about the AI, such as `ai_key_not_placed`, `ai_config_refused`, `ai_endpoint_not_set` and `ai_budget_exceeded` (the full list is in `pezate(1)` under STATUS WARNINGS).

- **A setting in `[ai]` is refused.** On a host declared Protect-0 or Protect-1, the planner checks `[ai]` at every start and stops with exit status 1, for example:

  ```
  pezated-plan: configuration: ai_endpoint_full_path (ai.endpoint)
  ```

  The codes are listed in `pezate(1)` under PLANNER MESSAGES.
- **The model name is not set** (the example configuration sets none). This is a setup failure, as in the next item: `pezated-plan: model setup: ai_model_missing` (or `ai_endpoint_missing` first, when the endpoint is not set either).
- **The model name is invalid.** Two codes tell this apart:
  - `bad_model` is refused when the configuration file is read: `ai.model` or `ai.auditor_model` is longer than 128 bytes or holds a space or a character that is not printable ASCII. The configuration is not used at all: `pezate-config-apply` and the executor refuse it as `config_invalid`, and the planner stops with exit status 1 (`pezate status` then gives `ai_last_attempt_failed` with the code):

    ```
    pezated-plan: configuration: bad_model (ai.model)
    ```

  - `ai_model_bad` is refused by the planner's own check of `[ai]`, before anything is sent: `ai.model` passed the first rule but is not 1 to 128 characters of letters, digits and `. _ - : /` (for example it holds a `+`). This is a refused setting, as in the first item: the run stops with exit status 1, and `pezate status` gives `ai_config_refused` with the code and the field:

    ```
    pezated-plan: configuration: ai_model_bad (ai.model)
    ```

- **The name of the endpoint cannot be resolved.** The planner's service may ask only systemd-resolved's local stub, 127.0.0.53, for names. When a lookup fails and `/etc/resolv.conf` has no `nameserver 127.0.0.53` line, the run fails with `ai_resolver_not_stub` and `pezate status` warns about it; on Ubuntu, `/etc/resolv.conf` is by default a link to `/run/systemd/resolve/stub-resolv.conf`, which has that line. When the line is there, a failed lookup is `ai_resolve_failed`.
- **The model cannot be set up.** When there is something to plan, the planner prepares the model before it sends anything. If that fails, it stops with exit status 1, logs `model_setup_failed` in its audit log and prints one line, for example:

  ```
  pezated-plan: model setup: ai_endpoint_missing
  ```

  `ai_endpoint_missing` means that `[ai] endpoint` is not set; codes starting with `ai_key_` mean that the key file was refused (see `pezate(1)`).
- **The model call fails.** The run stops with exit status 2, logs `model_error` with the code, and prints, for example:

  ```
  model: ai_unauthorized
  ```

  Common codes: `ai_unauthorized` (the endpoint answered 401 or 403: check the key), `ai_rate_limited` (429), `ai_server_error` (5xx), `ai_connect_timeout`, `ai_timeout_after_send` (no answer within `timeout_sec`), `ai_address_refused` (the name resolves to an address the planner does not connect to), and `ai_budget_run` or `ai_budget_day` (the limit of 6 calls in a run or 48 calls in 24 hours was reached; nothing was sent). An HTTP error is not retried.
- **The key file is missing.** The run does not start; see step 3.

A refused setting (also one refused while the configuration file is read, such as `bad_model` or `config_not_world_readable`), a failed setup, a failed call and a refused answer are recorded in `/var/lib/pezate/status/plan-status.json`. After three such failures in a row, or 24 hours of failures without a success, pezate sends an `ai_unavailable` notification (at most once a day). A missing key file stops the run before it starts, so it is not counted.

When nothing changed since the planner's last plan, a run does not ask the model again. It skips the call only when the previous run's plan was accepted by the executor, the executor still shows that plan as waiting for approval (`pending`) when the planner asks it on its plan socket, the request it would send is the same (the facts, the model, the endpoint, the procedure and script formats, the planner's version and the whole configuration file), and that call was less than 23 hours ago. Such a run prints the line below, logs `planning_unchanged`, writes no plan, counts no call toward the limits of 6 and 48, and exits 0:

```
nothing changed since the plan waiting for approval, so the AI is not asked again (planning_unchanged): <plan-id>
```

When the executor shows the plan in any other state (approved, awaiting a second approval, rejected, expired, applied or rolled back) or cannot be asked, when the request changed, after 23 hours, and after any other end of the previous run, the planner calls the model; `model_backend` in its audit log then gives the reason as `last_request`. The executor's answer is used only for this decision and is not sent to the model. While runs are skipped, no connection to the AI endpoint is made, so an endpoint that stopped answering or a TLS problem on the connection is not noticed for up to 23 hours (the key and the local settings are still read at every run); to have the next run call the model after you fix the endpoint or the TLS setup, remove `/var/lib/pezate/ai-last-request.json` as root. That file holds only the request's hash, how the last run ended, the time of the call, the plan's id and how many runs in a row were skipped. When that file is missing or cannot be used, the planner calls the model. See [What the AI reads](ai-inputs.md#what-one-model-request-contains) for the reasons and the file.

### The first import of advisories

The package starts the fetcher's hourly timer when it is first installed, so collecting begins at install time, before you configure anything. On a new host the fetcher first has to download its own copy of the Ubuntu notices from OSV.dev, one record at a time. This first import usually takes **2 to 3 hours (about 2.5 hours in our tests)**. Most of this time is spent downloading data; pezate asks the AI only when there is something to plan from, and a plan made before the first fill ends is marked because it may miss fixes. The fetcher asks for at most 1,000 records per run, at least 0.2 seconds apart, and starts a new run every 5 minutes until the copy is complete; the index listed about 8,500 records in November 2026. The time varies because the number of records grows over time, because each host waits a delay of its own (from 0 to 10 minutes, fixed per host) before the first request, and because the import pauses if the source answers with an error (see below).

While the import goes on, `pezate status` shows how far it has got, for example:

```
Collector warning: feed_first_fill_in_progress: First fill of the vulnerability sources: 1000 of 8500 done (ubuntu-usn). The first fill usually takes 2 to 3 hours (mostly downloading).
```

`1000 of 8500` counts the records fetched out of those the index lists. pezate does not estimate when the import ends: its pace depends on the host and on the source. With `--json`, the same warning in `collector_warnings` has `fetched` and `listed`; its `estimated_end` is kept for compatibility and is always `null`. The collector does not build the Ubuntu data from a partial copy; while it waits for the import, it exits with status 4, which its unit counts as a success.

If the planner runs during the import while there is no data to plan from yet, it makes no procedure and waits: it logs one line in the journal and exits with status 0, so its unit is not shown as failed. For example:

```
nothing to plan yet: waiting for the first fill: First fill of the vulnerability sources: 1000 of 8500 done (ubuntu-usn). The first fill usually takes 2 to 3 hours (mostly downloading).
```

The collector starts the planner again after each of its runs, so the planner plans as soon as there is data to plan from. When there is no data and no import goes on, the planner still fails (`no_feeds` or `no_feed_for_release`, exit status 1).

If it does make a procedure during the import, the procedure is marked as made before all notices were read, and `pezate show` and `pezate approve` warn `feed_first_fill_in_progress` for it, even after the import has ended. A "nothing to plan" result during the import starts with `nothing to plan yet: not all notices have been read yet` instead of saying that no installed package is affected. Likewise, when the Ubuntu OSV index has not changed for longer than the fetcher's limit (`osv_upstream_old` in `pezate status`), a "nothing to plan" result does not say that all is clear:

```
nothing to plan: no installed package is affected by the notices pezate has, but the Ubuntu OSV source has not changed for <hours> hours, so newer notices may be missing. See: pezate status
```

If the source answers with an error (such as `429` or a server error), the run stops and the import continues with a later hourly run, after a longer wait for repeated failures (at most a day) or what the source's `Retry-After` asks. Records already fetched are kept.

An import can leave some notices out and use the rest of the source, for example a notice that lists more CVEs than pezate can hold. Each source's line in `pezate status` then shows `skipped=<n>` with a code, and one line after the source lines says where the IDs of those notices are, since the collector's status file holds only counts:

```
Skipped notices: their IDs are in the collector's journal and in its audit log (event notices_skipped). See: journalctl -u pezated-collect.service, or as root: grep notices_skipped /var/lib/pezate-collect/audit.jsonl
```

When some of those notices are for the Linux kernel (a package named `linux` or `linux-*`), `pezate status` also shows a strong warning near the top of the screen, right after the planner's strong warnings and before the executor's state, with the source and how many kernel notices were left out, for example:

```
Collector warning: kernel_notices_skipped: the collector's last import left out vulnerability notices for the Linux kernel (source and number in brackets), so kernel fixes may be missing from plans; their IDs are in the collector's journal and in its audit log (event notices_skipped). See: journalctl -u pezated-collect.service, or as root: grep notices_skipped /var/lib/pezate-collect/audit.jsonl (ubuntu-usn: 2)
```

With `--json`, that source's `last_import` has `kernel_skipped`, and the warning is in `collector_warnings`. A notice that was not fetched because it is too large (`record_too_large`) is not read, so it is not counted as a kernel notice; large notices are usually kernel notices, so read the journal line for those too.

While the last import of a source has left notices out, pezate also sends an `osv_records_skipped` notification (a warning, at most once a day). It carries only counts and codes, never the notices' IDs or text (see [Receiving pezate's webhook](../README.md#receiving-pezates-webhook)).

After the first import, refreshes are small: once an hour the fetcher asks for the index, which is not downloaded again when it has not changed, and fetches only the records that are new or changed.

## 5. Review the procedure

```sh
pezate show <plan_id>
```

The screen starts with the plan, its validity and a short summary worked out by pezate from the facts below it, for example:

```
Summary: 61 packages to update.
Needs a second approval: 61 steps. Approve the plan with pezate approve <plan_id> first, then run pezate approve --dangerous <plan_id>.
  replaces a build not found in the official repositories (local changes may be lost): steps 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 and 51 more
  apt preferences pin packages by a pattern (pins may not be followed): step 1
```

There is one line per reason, with at most ten step numbers each. When no step needs a second approval, the summary says `No step needs a second approval.` instead. On a host where restore points are turned off, a last line `Cannot be rolled back: <m> steps.` follows. Then the screen has these parts, in this order:

1. **Facts checked by pezate**: what will change, marks on risky operations, and what a rollback would not cover (for Level-B steps, the differences found in a dry run, *planned*). Under "Cannot be rolled back", the paths the executor measured as outside the snapshot come first; then, under "Cannot be checked because of the sandbox; a rollback may restore these too, so assume changes made there after the snapshot are lost", `/home` and `/root`, which the executor's own sandbox hides from it, so it cannot tell whether a rollback puts them back: assume that changes made there after the snapshot are lost. On a server where `/home` and `/root` are on the same btrfs subvolume as `/`, a rollback restores them too: changes made there after the snapshot are lost. Then come places on a file system pezate could not check ("Not checked; may be outside the snapshot and not rolled back"). These are worked out mechanically, and the AI cannot remove them.
2. **Steps**: the procedure itself. In this version Level-B steps are not run: the planner does not offer them, and the executor refuses a procedure that has one (`level_b_unsupported`). Running them is *planned*; the rest of this item describes that design. For Level-B steps you see both the AI's commented version and the normalized version that will actually be signed and run; pezate checks that they match. Each Level-B step starts with a short list of what it will do. This list is written by the AI and may be wrong or misleading. Right below it, pezate shows what it found in the script itself - files written, commands run, what is fetched, services touched - and marks anything the list leaves out. Rely on pezate's list, not on the AI's.
3. **Claims from the planner (checked by the planner only)**: the CVEs the procedure says it fixes. Only the planner matched them against advisories; the host does not check them. When the procedure leaves out affected packages, the line `Affected packages not in this plan (computed by the planner, not checked by the host):` follows the CVEs. The planner lists, from its facts and the procedure's steps and never from the AI's answer, the affected packages that no upgrade step covers, so they stay vulnerable after the procedure runs. A package the procedure only holds is listed too. You see up to 20 names, each with the number of open CVEs the planner counted for it, then `and <n> more` when there are more; the total is at most 4096. The full list is in the planner's audit log (event `affected_not_planned`); `pezate audit --planner <plan_id>`, run as root, shows it. The list is part of the signed procedure, so the AI cannot remove it.
4. **Explanation and risk assessment written by the AI**: for reference only, shown separately. It starts with the lines `Information from the AI is shown with "AI>" at the start of each line.` and `pezate checks only the form of these lines, not whether they are right.`, shown once. As in the setup, every line of it starts with `AI> `, also when pezate wraps a long line to the width of your terminal; no line of pezate's own starts with it. pezate shows the AI's words as it wrote them, codes it mentions included.

Read the facts and the steps first. The explanation is there to help, not to be trusted on its own.

### Procedures pezate does not apply

Some procedures pezate writes but does not apply, because it cannot roll them back. On a host declared Protect-0 or Protect-1, when a procedure arrives, the executor checks whether a rollback could undo it. If not, it keeps the procedure apart from the others, as a hand-off (Depth-B: Prepared for you to run), shown as "Depth-B: Prepared for you to run - outside pezate's checks". The reasons are:

- `restore_point_unavailable`: pezate cannot make a restore point that takes effect on this host, for example because btrfs-progs is not installed, snapper does not let the executor take a snapshot, the boot configuration is not the one pezate accepts, or the host was rolled back (see [A rolled-back host](#a-rolled-back-host)).
- `outside_restore_scope`: the procedure writes where a rollback on this host does not restore: a file outside the snapshot, or the kernel, the boot loader, shim, microcode, firmware or the initramfs.
- `executor_cannot_write`: a rollback would restore a file the procedure writes, but the executor cannot write it itself (for example a file under `/etc`), because this version has no root helper for file steps. The procedure's other checks still apply first: a path in a refused place or not allowed by `allow.file_paths` is refused, not handed off.
- `new_package_unverified`: the procedure installs a package that is not installed yet, whose files pezate cannot check before it is installed. This covers a package that a step names and, on a host that passes the boot configuration check or uses the diff backup, a package that an update pulls in: when the procedure arrives, the executor works out from the host's own package data which packages the update would install. With the diff backup, the cause for such a pulled-in package is `new_package_on_diff_backup_host`. The written-out `run.sh` lists these packages with their versions right after its title.
- `protection_level`: with the diff backup (`[snapshot] backend = "diff-backup"`), the host is not declared Protect-0 (cause `diff_backup_not_pl0`).

With the diff backup, `outside_restore_scope` also covers what the copy would not hold: a step other than a package upgrade, a unit action or a check, such as a file step (`diff_step_not_saved`), and a package change the copy does not cover (`diff_added_removed`, `diff_kernel_boot`, `diff_data_package`, `diff_core_package`, or `diff_previous_deb_missing` when the executor has no installed record it can use for a package). `restore_point_unavailable` also covers a host where the diff backup's store cannot be used (for example its owner, its mode or the space left for it).

With the diff backup, the previous `.deb` packages are checked against the signed package lists only when the copy is saved, at step 0, the restore-point step, after you approve. If a previous `.deb` matches no signed list then, or the signed lists cannot be checked, the procedure is not handed off: it stops at step 0, before it changes any package, and becomes `invalid` with the reason `diff_previous_deb_missing`. When the signed lists could not be checked, the save unit's journal (`journalctl -u pezate-diffbackup-save@<plan_id>.service`) gives the reason as a fixed detail word, for example:

```
pezate-diffbackup code=diff_previous_deb_missing detail=gpgv_failed:drop_failed
```

The detail is the code of the signed-list check, written as `<code>:<word>` with a fixed word for `gpgv_failed`, `inrelease_malformed`, `inrelease_not_signed`, `inrelease_expired`, `keyring_unsafe` and `lists_unreadable`, and as the code alone for the others. For `gpgv_failed`, the word says which part failed: the helper's own preparation (`gpgv_drop_not_permitted` when the helper does not hold the capabilities CAP_SETUID and CAP_SETGID it needs to start `gpgv` as the `pezate-gpgv` user, `gpgv_groups_not_dropped`, or a word starting with `gpgv_user_`, `gpgv_group_` or `gpgv_base_`), the `gpgv` program (`gpgv_diverted`, or a word starting with `program_`, `diversions_` or `homedir_`), or its run (`spawn`, `drop_failed`, `child_not_dropped`, `timeout`, `killed`, `output_too_large`, `io`, `exit_status`, `failure`, `error`, `no_signed_text` or `signed_text_mismatch`). File names, package names and the output of `gpgv` are not written there. `pezate status` and `pezate show` do not show the detail.

For a hand-off, the planner's journal (`journalctl -u pezated-plan.service`) says:

```
plan <plan_id> stored as Depth-B (Prepared for you to run) (hand_off: <reasons>): input_tokens=<n> output_tokens=<n>
```

Then, in the order of the reasons, it prints one line for each of `outside_restore_scope`, `restore_point_unavailable` and `new_package_unverified` among them; each line is a fixed sentence, then the executor's causes as codes in brackets, then what to do next. For `new_package_unverified`:

```
pezate did not apply this plan and handed it off for you to run (Depth-B): it installs a package that is not installed yet, whose contents pezate cannot check before it is installed; write it out with pezate hand-off to see the packages (new_package_on_boot_eligible_host).
```

The code in brackets is the executor's cause: `new_package_on_boot_eligible_host` as above, or `new_package_on_diff_backup_host` on a host with the diff backup (both, in that order, if both are given).

For `outside_restore_scope`:

```
pezate did not apply this plan and handed it off for you to run (Depth-B): it makes changes that a rollback on this host does not restore (<causes>); write it out with pezate hand-off to see them.
```

with the executor's causes among `outside_snapshot`, `boot_outside_snapshot`, `diff_step_not_saved`, `diff_added_removed`, `diff_kernel_boot`, `diff_data_package`, `diff_core_package` and `diff_previous_deb_missing`. For `restore_point_unavailable`:

```
pezate did not apply this plan and handed it off for you to run (Depth-B): pezate cannot make a restore point that takes effect on this host (<causes>); pezate show gives how to fix it.
```

with the executor's causes among `btrfs_not_found`, `snapshot_not_permitted`, `rollback_ineffective_subvol_pinned`, `rollback_boot_config_unknown` and `next_update_pins`. The codes are given in those lists' order, separated by `, `; with none of them, the brackets are left out. Any other cause is left out.

pezate never approves, runs or rolls back a hand-off: `pezate show`, `pezate approve`, `pezate rollback` and `pezate keep` refuse it with `hand_off_not_approvable`. `pezate show` then explains it on standard output, for example:

```
Depth-B (Prepared for you to run), a hand-off: pezate does not apply this procedure; show, approve and rollback refuse it.
Depth-B: Prepared for you to run - outside pezate's checks
pezate does not run this procedure and makes no restore point for it, so pezate's checks and rollback do not cover it.
Hand-off <plan_id>
Why pezate does not apply it:
- outside_restore_scope: It writes to places that a rollback on this host does not restore
To see its summary: pezate status <plan_id>
To write it out as files to read and run by hand: pezate hand-off <plan_id> --out <dir>
```

Each stored reason is given with its fixed sentence. Under `restore_point_unavailable` come how to fix each cause, then the line `Why pezate cannot make one (codes): <codes>` with the causes among `btrfs_not_found`, `snapshot_not_permitted`, `rollback_ineffective_subvol_pinned`, `rollback_boot_config_unknown` and `next_update_pins` (in that order; any other cause is left out, and the line is left out when none is given), then what pezate's check found, as codes. The head of the written-out `run.sh` gives the same lines under that reason. The refusal itself goes to standard error. `pezate show`, `pezate approve` and `pezate approve --dangerous` exit with status 3 for a hand-off, so a script can tell a procedure to hand to a person from an error, which exits with status 1; `pezate rollback` and `pezate keep` of a hand-off exit with status 1. To read and run it, write it out as files with `pezate hand-off` (below). A hand-off expires at the procedure's expiry time, and `pezate reject <plan_id> --reason <text>` discards it earlier. While 16 hand-offs are kept that have not expired or been rejected, a new one is refused (`too_many_hand_off`). `pezate status` lists them (`Hand-offs (Depth-B, Prepared for you to run): <n> of 16`, then one line each with its reasons, expiry time and whether it was written out), `pezate status <plan_id>` shows one, and the executor's audit log records each one (`hand_off_stored`, `hand_off_state_changed`).

A hand-off was planned with the AI model you configured and may be wrong; read every line before you run it.

To write a hand-off out, give an existing folder that belongs to you (or to root) and that only its owner can write:

```
pezate hand-off <plan_id> --out <dir>
cd <dir>/<plan_id>
sha256sum -c SHA256SUMS
sudo bash ./run.sh
```

`pezate hand-off` creates the new folder `<dir>/<plan_id>` and writes `run.sh`, one `step-<n>.sh` per step, `reference.txt` (what the AI wrote about the procedure, for reference only; it is not run) and `SHA256SUMS`. It refuses, and writes nothing, when `<dir>/<plan_id>` exists already (`hand_off_dest_exists`) or when `<dir>` is reached through a symbolic link, can be written by its group or others, or belongs to neither you nor root (`hand_off_dest_unsafe`); under `sudo` the folder must be root's. `sha256sum -c` shows only that the files match `SHA256SUMS` in the same folder; a program that runs as you could change both. Before you run `run.sh` as root, read it and compare its SHA-256 with the one pezate showed when it wrote the folder. It does not show that the procedure does what you want. Read `run.sh` and every `step-<n>.sh` before you run them. Run it with plain `sudo`, which, with the default sudoers, does not bring your environment along; do not use `sudo -E` or otherwise keep variables such as `APT_CONFIG` or `BASH_ENV`, which could change what the steps do. `run.sh` runs the steps in order, checks each step's file against its SHA-256 just before running it, and stops at the first one that differs or fails. A package step runs `apt-get install` without `-y` and with `-o APT::Get::Assume-Yes=false`, so neither pezate nor apt's configuration answers for you: apt-get shows what it will change, and when you do not answer yes, it changes nothing. A check step only says what pezate would have checked there; check it yourself.

The head of `run.sh` says when the procedure was prepared and the time after which pezate treats it as out of date; after that, ask pezate to plan again instead of running it, and the executor no longer hands it out (`expired`). pezate is not told whether or when you run it, and it does not check or roll back what the procedure changes. In this version package upgrades and installs, service restarts, reloads and stops, checks and file steps are written out, on hosts that use deb packages; a procedure with any other step, such as a unit enable or disable step, is refused with `hand_off_template_missing`. Procedures with script or hold steps never become hand-offs: the executor refuses them when they arrive (`level_b_unsupported`, `hold_not_supported`). See `pezate(1)` for every refusal code.

#### A file step

For a file step, `pezate hand-off` also writes `data/<n>/content` (the new content of the file, byte for byte) and `undo-<n>.sh`, and the head of `run.sh` lists the files under the reason. Before it writes anything, it checks each path again against the refused places and `allow.file_paths` of `/etc/pezate/pezate.toml` (`hand_off_path_refused`), and checks that this configuration is the one the executor had loaded when it kept the hand-off (`hand_off_config_stale`; `hand_off_config_unreadable` when it cannot be read). A hand-off kept by an older version is refused this way; ask pezate to plan again. When the procedure arrives, the executor refuses content with control characters (a carriage return included, so CRLF content too) or characters that do not show (`hand_off_content_refused`), a file that has extended attributes other than its SELinux label (`has_xattr`), because writing it by hand would drop them, and a file or folder with an SELinux label (`has_selinux_label`), because the step script stops at one.

Check the new content before you run anything:

```
less data/<n>/content
sha256sum -c SHA256SUMS
```

`run.sh` checks `step-<n>.sh` and `data/<n>/content` against their SHA-256 and then runs the step. The step stops at the first check that fails, before it changes anything: it enters the file's folder without following symbolic links, and checks that the folder belongs to root, that only root can write it and that it has no ACL or SELinux label; for a file it replaces, that the file still has the SHA-256 the procedure names, is not executable and has no ACL or SELinux label. It checks that `data/<n>/content` is a regular file of the planned size, copies at most that many bytes into a new temporary file in that folder that only root can read, checks the copy, prints a fixed note, and shows the difference from the current file (control characters made visible), then asks `Write this file? Type yes:`. The note is also the second line of that step's `step-<n>.sh`:

```
This content was written by the planner from the AI model's answer. If a program reads this file as code or as settings that can run code, that content can run. Read it before you write it as root.
```

Only `yes` writes. A replaced file keeps its owner, group and mode, and the previous file is kept beside it as `.pezate-<plan_id>-<n>.before`; a new file is owned by root with mode 0644. pezate does not judge what the content means; read the difference and decide.

To undo a file step, from the folder of `run.sh`:

```
sudo bash ./undo-<n>.sh
```

It puts the kept previous file back (or removes the new file), only while the file is still the one the step wrote; otherwise it changes nothing. `run.sh` never runs it. Once you decide not to undo, remove the kept `.before` file; `run.sh` lists them at the end.

## 6. Approve

```sh
pezate approve <plan_id>
```

pezate shows the procedure again, asks you to confirm (`y/N`, default no), and signs it with your default approval key (see [The default approval key](#the-default-approval-key)). To sign with another key, name it with `--key` (a private key with a passphrase; keys held in `ssh-agent` are not used):

```sh
pezate approve <plan_id> --key ~/.ssh/id_ed25519
```

Use the key whose public half you placed in `/etc/pezate/signers.d/`. The executor checks the signature and the current state of the server, takes a snapshot and starts right away. Waiting for your maintenance window instead (`--in-window`) is planned.

If the procedure touches a risky area - pezate itself, package repositories and signing keys, remote access over SSH, the firewall, name resolution, stopping the network, auditing or confinement, enabling a service, kernel parameters, blocking a kernel module, a package that dependency resolution adds, or an upgrade of a package whose installed version is found only in a configured source that is not official (`custom_package`) or whose installed files were changed - a second approval is needed:

```sh
pezate approve --dangerous <plan_id>
```

Run it after `pezate approve`: the screen lists these steps under `Needs second-stage approval (pezate approve --dangerous, after pezate approve):`. Run before the first approval, it is refused with `not_awaiting_second`, followed by the line `Run pezate approve <plan_id> first; --dangerous is the second approval, after it.` As with `pezate approve`, add `--key <path>` to sign with a key other than your default approval key. This shows each marked step in full, one at a time, and asks you to confirm each one (`y/N`); after the last one, pezate signs the second approval once. A single "no" rejects the whole procedure, because the steps depend on each other. By default the same person may give both approvals, so a server with a single administrator can still be patched. To require a second key for the second approval, set `second_signer = "other"` in `[approval]`; the executor then refuses a second approval signed with the same key as the first, compared by its fingerprint (`second_signer_must_differ`). The executor sees keys, not people: that the two keys belong to two people depends on how the keys in `signers.d` are registered and kept, one key for each person.

A procedure that upgrades packages is also marked when the executor counts a pattern pin: a record in `/etc/apt/preferences` or `/etc/apt/preferences.d/` whose `Package:` field is a pattern such as `*` (see `apt_preferences(5)`). The screen shows "apt preferences pin packages by a pattern (pins may not be followed)", and the mark's code is `pinned_by_pattern`. The executor matches each such pin against this host's repositories in `/var/lib/apt/lists`, one release file and component at a time. A pin is not counted when it matches no repository, or when every repository it matches is official and its priority is from 500 to 999. It is counted when any repository it matches is not official (`not_official`), when it matches only official repositories but its priority is below 500 or 1000 or more (`priority_out_of_range`), when its record or selector is not one pezate understands (`unknown_pin`; only `Pin: release` with the keys `o`, `l`, `a`, `n` and `c` and plain values, and `Pin: origin` with one plain host name, are understood), when the release files in the lists are not fully known (`lists_unknown`), or when its file cannot be trusted, read or understood. A repository whose release file is not signed is never official. When pins are counted, the executor writes a `pattern_pins_counted` line to the journal with each counted file and its reason. The official repositories are set by `[repositories] official` in `/etc/pezate/pezate.toml`: apt list file name prefixes, as in `/var/lib/apt/lists`. Left out, the sources the OS installed are official (`/etc/apt/sources.list` and `debian.sources` or `ubuntu.sources` in `/etc/apt/sources.list.d/`). Setting the key replaces that default; it does not add to it. See [packaging/pezate.toml.example](../packaging/pezate.toml.example).

A pin by a host name (`Pin: origin`) is not counted only when all of these hold: its `Package:` is exactly `*`, its `Pin:` is `origin` with one plain host name, its priority is negative, and no package of the transaction gets its target version from a list of that host. Such a pin only keeps the packages of that host from being installed, so following it or not gives the same transaction. This is the pin `install_pezate.sh` writes for pezate's own repository in `/etc/apt/preferences.d/pezate`, so it does not need `--dangerous` on its own; the name and the place of the file play no part. Any other origin pin is counted: one whose `Package:` is not the one word `*` (`origin_pin_not_any_package`), one whose priority is 0 or more (`origin_pin_not_negative`), one on a host that offers a target version of the transaction, or whose `Packages` lists could not all be read as verified lists, or when a target is in no verified list (`origin_pin_in_transaction`). The host is compared byte for byte: when a list file name or a file in `/etc/apt/sources.list` or `/etc/apt/sources.list.d/` writes the same host in another case, with a port, a user part or a final dot, or a host there cannot be read, the pin is counted (`origin_pin_host_unclear`), and so it is when one of those sources files cannot be trusted or read, when whether `/etc/apt/sources.list.d/` is there cannot be told, or when a line there that is not a comment writes a URI whose server cannot be read: any scheme other than `http`, `https`, `tor+http`, `tor+https` and `ftp` (the server is the host written) and `file`, `copy` and `cdrom` (a local archive, no server). A `mirror` or `mirror+file` source names a list of servers and not the server, so it counts the pin (`sources_unknown`). A local archive (a `file:` source) is never the host of such a pin: by `apt_preferences(5)` its site is the empty one, selected with `Pin: origin ""`, so its lists and the target versions it offers do not count a pin by a host name; a pin written with the empty site is not one pezate understands (`unknown_pin`).

An upgrade is marked `custom_package` when the installed version is found only in a configured source that is not official, or when its origin could not be measured: there is no verified official list for its architecture, or the version is in no list while a `Packages` file of a source that is not official could not be read as a verified list in `/var/lib/apt/lists` (compressed, not listed in its release file, not root's, not readable, or with no release file that can be read), so that source may be where the version came from. An installed version found in no list at all, only in the dpkg status, is not marked. On a host that is behind on updates this is the usual case, because a version leaves the `-updates` and `-security` lists when a newer one replaces it, and nothing on the host tells such an old official build from a local rebuild. The screen says "installed version found in: none (only the dpkg status)" under each such package and counts them once above the packages ("installed versions found only in the dpkg status: N of M upgrades"), with the line "to keep a package as it is: apt-mark hold <name> (then this plan is refused)". A local build is replaced by the upgrade like any other version, so hold a package you built yourself. Automatic approval never passes such a version (`auto_installed_not_in_lists`); a plain `pezate approve` can approve it.

On a stock Ubuntu 24.04 machine that is not attached to Ubuntu Pro, the stock ESM pins match no repository in the lists, so they are not counted and do not need `--dangerous` on their own. On a machine attached to Ubuntu Pro, add the ESM list prefixes to `repositories.official` in `pezate.toml`; otherwise the stock ESM pins are counted once those lists exist. Setting the key replaces the default; it does not add to it. So list the Ubuntu archive prefixes as well as the ESM ones, and take both from the file names in `/var/lib/apt/lists` (for example with `ls /var/lib/apt/lists | grep InRelease`, and `ls /var/lib/apt/lists | grep esm` for the ESM ones): a prefix is the name of an `InRelease` file without `InRelease` at the end. Without the archive prefixes, the Ubuntu archive is not official, and upgrades of packages installed from it are marked as replacing a build found only in a repository that is not official. Then run `sudo pezate-config-apply`, and let it restart the executor or restart it yourself when no procedure is running (see [3. Configure](#3-configure)).

## 7. Check the result

pezate writes results to the system journal. When you turned on the webhook in `[notify]`, it also sends them there; a notification may not reach the webhook, for example when the host cannot be reached or the hourly limit (`[notify] max_per_hour`) holds it back (see `pezate(1)`). You can also run:

```sh
pezate status
```

If a step or a health check fails, pezate rolls back automatically (see below).

The line `Rollback:` gives the result of pezate's check of the boot configuration:

- `Rollback: not checked`: the executor has not reported a check. In this version this is also what a host that passed the check shows; a line saying that the host can be rolled back is not shown yet.
- `Rollback: not eligible on this host (<code>: <detail>). ...`: the check refused this host, so pezate does not apply plans on it. The code is `rollback_boot_config_unknown` (the layout is not the one pezate accepts, or could not be read) or `rollback_ineffective_subvol_pinned` (a fixed subvolume is named, or `/` is not the top-level subvolume). With the detail `next_update_pins`, `/` is not the top-level subvolume (usually because the host was rolled back), and the line ends with "After a rollback this version of pezate does not apply plans on this host: a person must bring the system back to its normal layout (/ on the top-level subvolume), or reinstall it, before pezate can apply plans again; see the documentation for a rolled-back host." instead; see [A rolled-back host](#a-rolled-back-host).

The line `Warning: running_kernel_older: ...` means that a newer kernel is installed than the one running. Kernel fixes take effect only after a reboot into it, which pezate does not start: reboot when convenient. When there is nothing to plan, pezate's output still says how many vulnerabilities the running kernel leaves open and whether a reboot into the installed kernel fixes them.

The line `Warning: audit_path_failed: ...` means that `pezated-audit.path` has failed (for example after `pezated-audit.service` hit its start limit). It then no longer starts the auditor when a plan is written, and plans are audited only by `pezated-audit.timer`, so a new plan is audited within about 2 minutes of being written instead of right away; until then it cannot be shown for approval or approved. pezate does not reset it for you. Read the journal first (`journalctl -u pezated-audit.service`), then run:

```sh
sudo systemctl reset-failed pezated-audit.service pezated-audit.path
```

If `pezated-audit.path` is not active after that, start it:

```sh
sudo systemctl start pezated-audit.path
```

The line `Audit log space: low (log_space_low): <free> MiB free, floor <floor> MiB. Nothing new starts. ...` means that the file system holding `/var/log/pezate-exec` has less free space than pezate keeps for its audit log: the larger of 256 MiB and 2% of the file system's size. Until the free space is at least the floor plus 64 MiB, `pezate approve`, `pezate approve --dangerous`, `pezate resume` and `pezate check` are refused with `log_space_low`, and an approved procedure stays approved but does not start. `status`, `list`, `show`, `reject`, `pause`, `hand-off`, a signed `rollback` and `keep` still answer, and a procedure waiting for its second health check still gets it. With `--json`, `pezate status` gives the same in `audit_log_space` (`code`, `free_bytes` and `floor_bytes`; null otherwise). pezate deletes no audit files. The audit log is `audit.jsonl` first, then `audit.1.jsonl`, `audit.2.jsonl` and so on; the current file has the highest number. To make room, free space on that file system, for example by moving rotated audit files as follows:

1. move rotated audit files out of `/var/log/pezate-exec` to another place, starting with the oldest, `audit.jsonl`, then `audit.1.jsonl` and so on, in order and without gaps (a gap makes `pezate audit` report `rotation_gap`);
2. do not move the current file or the newest rotated file (the one just before it);
3. keep the moved files: without them, `pezate audit` reports the chain as incomplete (`front_missing`).

pezate continues by itself once the free space is at least the floor plus 64 MiB. When the free space goes below the floor, the executor's audit log records `log_space_low`, and pezate sends a `log_space_low` notification (a warning) at most once an hour; when it is back, the log records `log_space_recovered`. If the free space cannot be read, the log records `log_space_unreadable` once.

A plan refused when you show it or just before it starts is listed with the code as its reason and a sentence saying why.

Just before the first step, pezate also refuses a plan while dpkg has left work unfinished from an earlier run: packages that are half-installed, unpacked, half-configured, waiting for triggers or needing reinstallation, or updates it has not finished (`dpkg_interrupted`). `pezate status` then says:

```
pezate did not apply this plan: dpkg reports packages that are not fully installed or configured (half-installed, unpacked, half-configured, waiting for triggers, or needing reinstallation), or updates it has not finished. pezate changed nothing for this plan. Check with dpkg --audit and repair the packages it lists. If it lists nothing, dpkg may still have updates it has not finished; sudo dpkg --configure -a usually finishes them. If files remain in /var/lib/dpkg/updates after that, check them by hand. Then a new plan is needed.
```

If `dpkg --audit` lists nothing and the files in `/var/lib/dpkg/updates/` stay after `sudo dpkg --configure -a`, look at them. pezate counts every file there and does not remove any. Removing an entry that dpkg did leave can damage the package database, so remove only what you know another tool or a person put there, and back up the directory first.

When pezate cannot tell, it refuses the plan with another code: `dpkg_updates_unreadable` when dpkg's updates directory (`/var/lib/dpkg/updates/`) cannot be read (the status shows the sentence below), or the code of the failed read of dpkg's status file (`/var/lib/dpkg/status`), such as `pkgdb_missing`, `pkgdb_unreadable` or `pkgdb_writable_by_others`, or of its failed parse, such as `bad_line`; it applies nothing then either.

```
pezate did not apply this plan: it could not read /var/lib/dpkg/updates, so it cannot tell whether dpkg has updates it has not finished. pezate changed nothing for this plan. Check the owner and permissions of /var/lib/dpkg/updates; then a new plan is needed.
```

A plan that needs a person after a failed change or rollback is shown as `Needs attention: <plan_id> <class>: <sentence>`, where the class is `recovery_required`, `rollback_failed` or `state_unknown`. pezate applies nothing on the host until a person has acted; see [Recovery](../README.md#recovery).

## Automatic approval on a test machine (Protect-0)

With automatic approval, the executor approves by itself, with no person's signature, a small upgrade of packages from Ubuntu's signed security archive, on a host declared Protect-0 where a policy signed by one of its approvers is in force. Use it only on a machine you can rebuild. Signing the policy is your approval, given in advance, of every procedure it covers, and a rollback itself can fail. The decision is the executor's alone, from facts it reads itself; it does not use what the planner or the AI model says about an update (CVEs, a risk rating, or a claim that a change is harmless), and the auditor's result can only keep a procedure for a person.

Automatic approval works only on a host declared Protect-0 that uses `[snapshot] backend = "snapper"` (the default) and `[rollback] mode = "auto"` (the default). In `/etc/pezate/pezate.toml`:

```toml
[host]
protection_level = "PL0"

[approval]
mode = "auto-low-risk"
```

With `backend = "none"` the configuration is refused (`auto_approval_needs_restore_point`), and with `[rollback] mode = "manual"` too (`auto_approval_needs_auto_rollback`); the executor then does not start. With `backend = "diff-backup"` the configuration loads, but nothing is approved automatically, also on a host where a snapshot method is available: every procedure waits for a person, and `pezate status` warns `auto_restore_partial`. On a host not declared Protect-0 the configuration loads, but the policy is never in force (`policy_level_mismatch`). Run `sudo pezate-config-apply` and let it restart the executor, or restart it yourself, as described in [3. Configure](#3-configure).

### What is approved automatically

All of these must hold; the limits are fixed in pezate's code, and no policy or setting widens them:

- The policy is in force, automatic approval is not stopped, the executor is not paused, and nothing holds the host (for example a rollback waiting for a reboot).
- Fewer than 3 automatic applies started in the last 24 hours, whatever their result.
- The procedure is an ordinary Depth-A procedure with only the snapshot, package upgrades (at least one), restarts of `.service` units that the upgraded packages ship, and checks of the kinds `unit_active` (of a unit it restarts), `port` and `config_test`. No step carries a mark of the executor or the auditor, and the auditor reviewed it.
- The transaction only upgrades installed packages (nothing new, nothing removed), touches no package on hold and no boot part, and has at most 2 source packages and 32 binary packages.
- The installed version of every upgraded package is found in a verified list, or the executor saw it in an official list before. A version that is only in the dpkg status is not marked, but automatic approval does not pass it (`auto_installed_not_in_lists`), because the executor cannot tell an old official build that left the archive from a local build; a plain `pezate approve` can approve it.
- No package, by its binary or its source name, is on pezate's fixed list of packages that hold data (database, mail, directory and container packages; the list is in `pezate(1)`). A package that holds data and is not on that list is not recognised.
- Every package comes only from the distribution's signed security archive, as the executor checks it itself, with no network:
  - the system is Ubuntu 24.04 (`/etc/os-release`); on any other system nothing is approved automatically (`os_not_supported`);
  - the executor checks each `/var/lib/apt/lists/*_InRelease` with `/usr/bin/gpgv` against `/usr/share/keyrings/ubuntu-archive-keyring.gpg` only, and reads only the signed text, which must be the file's own signed text (`auto_gpgv_failed`, detail `signed_text_mismatch`); an `InRelease` needs at least one good signature by a key of that keyring, and a signature by a key that is not in it is not counted (the fingerprint recorded for it is the one the signature claims, not checked against a keyring); a `Packages` list counts only when its size and SHA-256 are the ones that signed text gives;
  - each package of the transaction (name, version, architecture) has a stanza in such a list of an `InRelease` with `Origin: Ubuntu`, `Suite: noble-security` and `Codename: noble` (`auto_not_security_origin` otherwise), and every stanza of it in any list names the same `.deb` SHA-256 (`auto_sha256_mismatch`);
  - the same name with an equal version is in no list outside that check, such as a third-party repository or pezate's own repository (`auto_other_origin_same_version`).

  When the system is not Ubuntu 24.04, or the keyring or `gpgv` is missing or not root's, `pezate status` shows `Approval: manual (auto_gate_not_ready): Automatic approval is configured, but no update qualifies yet: every procedure waits for a person.` The executor looks at them when it starts, each time it reads the policy and at every decision, and while they are not in place every decision, and the check just before step 0, refuses too (`os_not_supported`, `auto_keyring_unsafe` or `auto_gpgv_failed`), so what `pezate status` says and what is decided are the same.

  `gpgv` takes whether a key has expired or was revoked from the keyring file, so keep the `ubuntu-keyring` package up to date. The `Date` of the signed `InRelease` is recorded in the facts of the decision and in the executor's audit log, not checked. An `InRelease` of `noble-security` whose `Valid-Until` is before the system clock refuses (`auto_inrelease_expired`, detail `valid_until`). When the `InRelease` has no `Valid-Until`, an old index served again can still pass only versions newer than the installed ones, so what remains is that updates are withheld, which any mirror can do.

The executor decides once, right after the auditor's result. A procedure that does not qualify then waits for you to run `pezate approve`, with the code of the first check it failed (for example `policy_missing`, `not_pl0`, `auto_too_many_packages`, `auto_data_package`, `auto_not_security_origin` or `auto_audit_overdue`), and is not approved automatically later. Just before step 0 it checks everything again, has the package manager put the `.deb` files in apt's cache (`/var/cache/apt/archives`), and requires for every package the one file there named `<name>_<version>_<arch>.deb` (an epoch's `:` written `%3a`, as apt's cache on Ubuntu 24.04 names them), opened with no link, a regular file of root's that group and others cannot write, with the SHA-256 and size of its signed stanza. Only that one name is looked at: files of other versions or architectures are not read, and a cache that names files otherwise leaves the procedure for a person; if any check fails, the approval is taken back and the procedure waits for a person (`auto_withdrawn` in the executor's audit log, with a code such as `policy_changed`, `auto_facts_changed` or `auto_deb_unverified`). Right before the transaction is applied, after the restore point is taken, the files in the cache are compared once more: a difference fails the run before any package changes (`auto_deb_unverified`). Each file is hashed through its own descriptor and then applied by its path; only root can change the cache directory, so a change between the two needs root already. Right after the packages are applied, the executor checks that the security-archive facts are the same as at the decision, that the installed versions are the transaction's, that dpkg's status file names the source package of each package's signed stanza, and that no package of the data list came in (`auto_post_check_failed` otherwise; a package that dpkg's status marks as held counts as not installed). A failed run is rolled back. The conditions and every code are in `pezate(1)`, section AUTOMATIC APPROVAL.

### Make the policy

Make the policy with `pezate-config-apply`, as yourself through `sudo`, in a terminal:

```sh
sudo pezate-config-apply --auto-policy
```

It takes no other option, and there is no option to answer for you. It needs:

- `protection_level = "PL0"` in `[host]` and `[snapshot] backend = "snapper"` in `/etc/pezate/pezate.toml`, applied with `sudo pezate-config-apply`;
- your approval key: `~/.config/pezate/approval_ed25519`, with its public half `approval_ed25519.pub` registered in `/etc/pezate/signers.d/` (the guided setup does this, or see [2. Allow yourself to approve](#2-allow-yourself-to-approve)), and `approval.signers` left at its default;
- the executor running, because the policy names the host id it publishes in `/run/pezate-exec/host_id`.

`[approval] mode = "auto-low-risk"` and `[rollback] mode = "auto"` (the default) are not needed to make the policy, only for it to take effect. After it places the policy, it names the settings that still keep automatic approval off, and only those. With the defaults, that is the approval mode:

```text
Automatic approval is signed but not active yet: set [approval] mode = "auto-low-risk" in /etc/pezate/pezate.toml, then run sudo pezate-config-apply. See pezate-config-apply(8).
```

When `/etc/pezate/pezate.toml` also has `[rollback] mode = "manual"`, the line names both: `set [approval] mode = "auto-low-risk" and [rollback] mode = "auto" in /etc/pezate/pezate.toml`. When nothing is left to set, it prints no such line. Like the other lines of `--auto-policy`, the line is English whatever `[ai] language` is.

What it does:

1. It builds the policy itself. Its contents are fixed: automatic approval on, this host's id, `"PL0"`, `"snapper"`, a new random policy id, issued now and ending 30 days later. Nothing in it comes from the guided setup or from an AI model, and you cannot change it.
2. It shows the policy in place now, if there is one, after the line `The policy in place now (it would be replaced):`, and then the whole new policy, one line of JSON, after the line `The automatic-approval policy to sign (/etc/pezate/auto-approval/policy.json):`. Then:

   ```text
   With it, and with [approval] mode = "auto-low-risk" and [rollback] mode = "auto" in /etc/pezate/pezate.toml, pezate approves by itself, on this host until not_after, the security updates that pezate's fixed rules class as low-risk, and takes a snapper restore point first. Which updates qualify and how many a day are fixed in pezate's code; the policy cannot widen them.
   To stop it, remove /etc/pezate/auto-approval/policy.json, or remove your key from /etc/pezate/signers.d.
   Signing a policy is your approval, given in advance, of every procedure it covers; pezate does not ask you again before it applies them. A rollback itself can fail.
   ```

3. It asks `Sign this policy with your approval key (~/.config/pezate/approval_ed25519) and place it? Type y to sign [y/N]: `, or, with a policy in place, `Replace the policy in place with this one, signed with your approval key (~/.config/pezate/approval_ed25519)? Type y to replace [y/N]: `. Only `y` goes on. Any other answer, Enter alone or the end of input prints `Nothing was written.` and writes nothing (`declined`, exit status 14).
4. It looks at your key as root without opening it: `~/.config/pezate` must be your directory with mode 0700 or narrower, `approval_ed25519` your regular file with mode 0600 or narrower, and neither may be a link, nor any directory on the way from `/`. Otherwise it signs nothing (`bad_key_mode`); `chmod 700 ~/.config/pezate; chmod 600 ~/.config/pezate/approval_ed25519` fixes the modes.
5. It signs as you: it prints `ssh-keygen now signs the policy as you; it asks for your approval key's passphrase.` and runs `/usr/bin/ssh-keygen -Y sign -n pezate-policy/1 -f ~/.config/pezate/approval_ed25519` with your user and primary group, the policy on its standard input. It asks for the key passphrase on the terminal. Only `HOME` and `PATH` are passed to it, so a key in `ssh-agent` cannot sign. After 300 seconds it is stopped. Root does not open your private key.
6. Root checks the signature over the policy it built, in the namespace `pezate-policy/1`, as the executor checks it, with the keys in `/etc/pezate/signers.d/`, and that the key is yours (`policy_sign_failed` otherwise).
7. It places `policy.json` and `policy.json.sig` in `/etc/pezate/auto-approval/` (root:root, mode 0644; it creates the directory, root:root mode 0755, when it is missing). It does not write over a file there. A policy in place is replaced in one step: both new files are written in `/etc/pezate/.auto-approval.new`, which is swapped with `/etc/pezate/auto-approval`, so the executor reads either the old pair or the new one; then the old one is removed. It prints the paths written and:

   ```text
   Automatic approval policy placed: /etc/pezate/auto-approval/policy.json (<hash>, signed by <fingerprint>, until <time>).
   ```

   It also sends one line, `auto_policy_placed`, to the system log, with the policy's hash and id, its end, the signer's fingerprint, whether it replaced one, and your uid.

When it refuses, it writes nothing, prints `pezate-config-apply: refused: <code>` and a sentence on what to do, and exits with, among others:

- 3: `auto_fd_inherited` (it was started with a file descriptor open other than 0, 1 and 2; run it through `sudo`, which closes the others), or `not_root`;
- 4: `approver_refused` (the user `SUDO_UID` names is not one person's `/etc/passwd` line, or is root) or `signers_not_default`;
- 6: `policy_exists` (a policy appeared in `/etc/pezate/auto-approval` while it ran), `policy_staging_left` (`/etc/pezate/.auto-approval.new` is left from a run that stopped; remove it with `sudo rm -r /etc/pezate/.auto-approval.new`) or `signers_invalid`;
- 7: `host_id_unavailable` (start `pezated-exec`, then run it again);
- 10: `setup_busy` (another process, such as a guided setup or another `--auto-policy`, holds the setup lock `/run/pezate-setup.lock`) or `lock_unsafe` (the lock file is not a regular file of root with no permission bits for group or others);
- 14: `declined`; 15: `no_terminal`;
- 16: `auto_not_pl0` or `auto_not_snapper`;
- 17: `auto_no_approval_key` (no approval key of yours is registered in `signers.d`, or it was run from root's own shell, without `sudo`);
- 18: `bad_key_mode`;
- 19: `policy_sign_failed` (`ssh-keygen` failed or was stopped, or the signature is not over the policy shown with your registered key).

Every code and exit status is in `pezate-config-apply(8)`.

### Whether it is in force

The directory must hold these two files and nothing else, owned by root and not writable by group or others. Within about a minute `pezate status` shows the line `Approval: automatic for low-risk security updates (policy until <time>; <n> of 3 in 24 hours)`, or `Approval: manual (automatic approval not in force: <code>)` with the reason, such as `policy_missing`, `policy_signer_unknown`, `policy_invalid` or `policy_expired`. With `--json` it is the `auto_approval` object. The executor's audit log records `auto_policy_loaded` or `auto_policy_refused`, and, for each procedure that is not approved automatically, `auto_not_eligible` with its code.

To renew the policy, run `sudo pezate-config-apply --auto-policy` again before the old one ends: it shows the policy in place and the new one, and replaces it after your `y`. Run it again, too, after automatic approval stopped (see below). To turn automatic approval off, remove both files (`sudo rm /etc/pezate/auto-approval/policy.json /etc/pezate/auto-approval/policy.json.sig`), remove the signing key from `signers.d/` (this takes effect for every procedure at once, because the keys are read again before each decision and just before step 0; `pezate status` shows it within a minute), or set `mode = "manual"` again.

When automatic approval approves a procedure, `pezate status` marks it `approved automatically` and `pezate status <plan_id>` prints `Approved by: approved automatically (signed policy, no person signed)`. If such a procedure fails, pezate rolls it back, stops automatic approval, and sends an `auto_approval_off` notification. Automatic approval also stops when the planner's audit chain is restarted, or when the executor finds at its start an automatic procedure that began to apply and has no end; while automatic approval is asked for, these send one `auto_approval_off` notification too. While it is stopped, `pezate status` shows `Approval: manual (automatic approval not in force: auto_stopped (<reason>))`, for example `Approval: manual (automatic approval not in force: auto_stopped (audit_chain_restarted))`, where the reason is one of `audit_chain_restarted`, `auto_unfinished_at_start`, `auto_post_check_failed`, `auto_deb_unverified`, `auto_facts_changed` and `auto_plan_failed` (another failure of an automatic procedure after it started), or `Approval: manual (automatic approval not in force: auto_state_unreadable)` when the record of automatic approval in the executor's audit log cannot be read; with `--json`, `auto_approval.in_force` is `false`, `auto_approval.code` is `auto_stopped` or `auto_state_unreadable`, and with `auto_stopped`, `auto_approval.stop_reason` gives the reason. `pezate resume` does not lift that stop: only a newly signed policy with another `policy_id`, issued after the stop, does. The conditions, the limits and every code are in `pezate(1)`, section AUTOMATIC APPROVAL.

## Try a rollback on a test machine

On a throwaway virtual machine with btrfs and snapper, a rollback is the best way to see how pezate behaves when something goes wrong:

```sh
pezate rollback <plan_id>
```

Add `--key <path>` to sign with a key other than your default approval key (see [The default approval key](#the-default-approval-key)).

What to expect:

- pezate restores the snapshot taken just before the procedure. It does not downgrade packages.
- With snapper, the restored state takes effect **on the next reboot**. pezate does not reboot on its own. Until you reboot, the server keeps running the changed state, and pezate holds further changes and tells you so.
- pezate makes the snapshot from before the change the default to boot from, so any reboot from then on, including an unplanned one, is set up to boot into that state. It does not take effect if your boot configuration names a fixed subvolume for `/` (for example `rootflags=subvol=` on the kernel command line, which GRUB adds when `/` is not the top-level subvolume); pezate checks for this and refuses such hosts. After the reboot, check that the server is back in the state before the change. `pezate status` says whether pezate could confirm it. To look yourself, compare `findmnt /` (the subvolume `/` is mounted from) with `sudo btrfs subvolume get-default /`. While a rollback waits for a reboot, changes made outside pezate are not part of it: if something else installs a new kernel in that time (for example unattended-upgrades), the next boot can start that kernel with the restored root file system, which may not have its modules. Until you have rebooted, hold automatic kernel updates, or reboot soon. In that time the executor looks at `/boot` every 10 minutes (file types, sizes and times only, no content): if it changed since the switch, `pezate status` warns `boot_changed_while_awaiting_reboot` and a notification is sent once. If it cannot look (for example `/boot` has too many entries or keeps changing while read), `pezate status` warns `boot_watch_unavailable` instead; check `/boot` yourself before you reboot. Nothing is cancelled. Do not reboot yet: check `/boot` and the default subvolume (`sudo btrfs subvolume get-default /`), and decide by hand as root whether to keep or undo the switch before you reboot. pezate does not cancel a pending rollback in this version: `pezate rollback --cancel <plan_id>` is refused with `rollback_cancel_not_supported` and sends nothing. To keep the current system, root can make the previous default subvolume the default again with snapper before the next reboot.
- A rollback restores the whole root file system, so anything changed in between, by hand or by other tools, is undone too.
- `/boot` is not rolled back. pezate does not apply plans that change the kernel, the boot loader, shim, microcode, firmware or the initramfs (`boot_outside_snapshot`): a plan that arrives is kept as one prepared for you to run (see [Procedures pezate does not apply](#procedures-pezate-does-not-apply)), and one found just before it starts is refused. The same holds for an update that installs a package that is not installed yet, including one that the update pulls in, because pezate cannot read a package's file list before the package is installed: it is kept as a hand-off when it arrives (`new_package_unverified`), and one found only after it arrived is refused at `pezate show` or just before it starts (`new_package_on_boot_eligible_host`). Apply those updates by hand, or write the procedure out with `pezate hand-off` and run it yourself, at a time you choose. On the approval screen, pezate says: "On this host /boot is not rolled back. If this plan changes files under /boot (for example by rebuilding the initramfs), a rollback does not undo that change." If `/boot` changes during an apply anyway (for example by another tool), `pezate status` warns `boot_inventory_changed` while that plan is running, verifying or rolling back; an automatic rollback of that plan then stops before it switches and asks a person (`boot_changed_since_snapshot`). When pezate could not look at part of `/boot` (a directory there that it may not read), `pezate status` warns `boot_watch_partial`: a change under that part would not be seen, so check it and the default subvolume yourself before you reboot.
- After the reboot, pezate reports the rollback as done only when it can tell that the snapshot was started and the running kernel's modules are in the restored root file system. If the modules are missing, the procedure needs attention with `rollback_kernel_mismatch`. pezate compares its record of the rollback with the last rollback result in the current file of its audit log or, when that file holds none, in the file before it, which must end with the hash the current file starts from. If that log rotates more than once between the rollback and the reboot, pezate cannot confirm the rollback after the boot (`rollback_unverified`), and a person checks it as described above.
- After one rollback, `/` runs from a snapshot instead of the top-level subvolume, and pezate takes no more plans on that host: see [A rolled-back host](#a-rolled-back-host). To try again, use a fresh test machine.

When a plan fails and pezate sets a rollback to a snapshot on its own, `pezate list` shows its state as `awaiting_reboot (rollback set after a failure; reboot to finish)`, and `pezate status`, `pezate show` and the end of `pezate approve` say:

```
The plan failed (<code>: <reason>) and pezate set this server to go back to the snapshot taken before the plan at the next reboot. Until then, the server still runs the failed change. To finish the rollback, reboot: sudo systemctl reboot. Then run pezate status. After the reboot, pezate pauses on this server: this version does not apply plans on a server that has been rolled back. pezate status says how to bring the server back to its normal layout.
```

The reason is given for the codes that have one; for `pk_download_failed` it is `PackageKit could not download the packages (for example, PackageKit treats this server as offline when it has no default network route)`. For other codes only the code is shown.

If you use other tools that change the server (configuration management, for example), run `pezate pause` before they start and `pezate resume` after they finish. (`pezate pause --wait` is planned.) A pause stops new plans only: a plan that is verifying still runs its second health check when it is due, and is rolled back automatically if that check fails. To decide rollbacks yourself, set `[rollback] mode = "manual"` in `pezate.toml` before a run; a failed check then waits in `needs_attention` for `pezate keep` or `pezate rollback`. `pezate status` shows `Paused since <time> by <user>` at the top (`the executor` when the executor paused itself; `Paused since (unknown) by (unknown)` for a pause saved by an older version that did not keep where it came from), and the executor's audit log records every pause and resume with the uid that asked. Pausing a running executor sends a `paused` notification (codes `paused_by_person`, or `paused_by_executor` and the reason); another one is sent when the reason for the pause changes, for example after automatic rollbacks in a row. Rejecting an approved plan with `pezate reject` sends an `approved_plan_rejected` notification, and `pezate status` shows `Approved plan <id> was rejected by <user> at <time>`. When something other than the procedure restarts a running service between the first step and the end of the steps and their first health check, the executor's audit log records it (`units_restarted_outside`), whether the apply succeeds or fails and is rolled back; nothing fails or rolls back for it.

While a plan is waiting for its reboot after a rollback, or a plan needs attention, pezate starts no other plan on that host, even approved ones, and `pezate resume` does not lift this. A plan that waits for its reboot is checked after the reboot. A plan that needs attention is dealt with by a signed `pezate rollback` for it. When it stopped for a reason that needs a person (`rollback_manual_required`, `rollback_waiting_package_manager_timeout`, `check_definitions_changed`, `rollback_not_recorded`, `apply_failed_no_restore_point`, `health_failed_no_restore_point`, or, with the diff backup, a restore that the helper refused before it changed anything: `diff_restore_busy`, `accounts_invalid`, `host_id_missing`, `status_unreadable`, `not_implemented`, `diff_added_removed`, `diff_kernel_boot`, `diff_data_package`, `diff_core_package`, `diff_previous_deb_missing`, `diff_store_full`, `diff_conffile_unsupported`, `diff_state_moved`, `diff_ledger_rejected`, `diff_copy_mismatch`, `conffile_path_changed` or `by_hand_refused`), you can instead check the host yourself and sign that it stays as it is:

```sh
pezate keep <plan_id> --reason fixed_by_hand
```

As with `pezate rollback`, add `--key <path>` to sign with a key other than your default approval key. Use `--reason fixed_by_hand` when you repaired the host by hand, and `--reason accepted_as_is` when you checked it and accept it as it is; no other text is taken. pezate shows the plan, the reason it stopped for and your reason, asks `Keep this procedure as it is?`, and signs a record that is valid for 600 seconds. Nothing on the host changes. The plan becomes `done` with the reason `kept_as_is`, `pezate status` says `Kept as is by a person: ...`, a `kept_as_is` warning notification is sent, and the plan no longer holds the host. A kept plan counts as applied, so an older plan can no longer be rolled back by hand. When `approval.second_signer` is `other`, a second person signs the same keep with another key and the same `--reason`; while the first signature waits, a keep with the other reason is refused with `keep_awaits_second`. Any other reason the plan stopped for is refused with `keep_state_not_allowed`: for example `rollback_unverified`, a diff backup restore after which the host may have been changed (`diff_restore_incomplete`, or the executor's own codes for the helper's unit such as `diff_timeout`), a diff backup restore refused with a code that the snapper helper also uses (`clock_invalid`, `config_invalid`, `not_root` or `result_dir_invalid`), and any plan marked `restore_safety_lost`, whatever its reason. For a diff backup restore that was refused, see [With diff backup](../README.md#with-diff-backup) under Recovery in the README. When neither a rollback nor a keep is possible, the host stays held: no new plan starts. Check such a plan with `pezate status <plan_id>` before anything else (`pezate show` shows only plans that wait for approval).

## A rolled-back host

After a rollback with snapper (the default) on the layout pezate accepts, the server boots from the snapshot that pezate restored. `/` is then mounted from that snapshot, not from the top-level subvolume of the btrfs file system. pezate has not yet checked that a later rollback takes effect in that layout, so on that host it applies no new plan (the code is `rollback_ineffective_subvol_pinned`, with the detail `next_update_pins`). A plan that arrives is kept as one prepared for you to run (see [Procedures pezate does not apply](#procedures-pezate-does-not-apply)). A plan approved before is refused with that code and detail before its first step, before anything changes.

`pezate status` shows this at the top as a warning; when the executor is paused, its line then reads `Executor: paused (host_rolled_back_not_applying; see below)`:

```
Warning: host_rolled_back_not_applying: / on this host is not the top-level subvolume (usually because the host was rolled back and now runs from a snapshot); pezate has not yet checked that a rollback takes effect in that layout. After a rollback this version of pezate does not apply plans on this host: a person must bring the system back to its normal layout (/ on the top-level subvolume), or reinstall it, before pezate can apply plans again; see the documentation for a rolled-back host.
```

The `Rollback:` line says:

```
Rollback: not eligible on this host (rollback_ineffective_subvol_pinned: next_update_pins). After a rollback this version of pezate does not apply plans on this host: a person must bring the system back to its normal layout (/ on the top-level subvolume), or reinstall it, before pezate can apply plans again; see the documentation for a rolled-back host.
```

Under each plan refused this way, `pezate status` gives two fixed lines:

```
pezate will not apply this plan: / on this host is not the top-level subvolume (usually because the host was rolled back and now runs from a snapshot); pezate has not yet checked that a rollback takes effect in that layout (rollback_ineffective_subvol_pinned: next_update_pins).
After a rollback this version of pezate does not apply plans on this host: a person must bring the system back to its normal layout (/ on the top-level subvolume), or reinstall it, before pezate can apply plans again; see the documentation for a rolled-back host.
```

When the planner hands a new procedure to the executor on such a host, the executor keeps it as a hand-off, and the planner's journal (`journalctl -u pezated-plan.service`) says `plan <plan_id> stored as Depth-B (Prepared for you to run) (hand_off: restore_point_unavailable): ...`.

The warning comes from the executor's last check of the boot configuration (at its start, when a plan arrives, when you show a plan, and just before the first step); `pezate status` does not measure anything itself.

Before pezate applies plans on such a host again, a person must bring the system back to its normal layout, with `/` on the top-level subvolume, or reinstall it. This guide does not yet describe how to bring the layout back: changing the subvolumes or the default subvolume by hand is not a step pezate has checked, and a mistake there can leave the host unable to boot. The step described here is to reinstall: install the machine again with the layout pezate accepts, for example by following [Preparing Ubuntu Server for pezate](prepare-btrfs-ubuntu.md), and install pezate on it. Until you rebuild it, `pezate status` and `pezate audit` still work on that host, but pezate applies nothing there.

The rollback does not remove the system it rolled back from. Its files stay in the top-level subvolume of the btrfs file system, which is no longer mounted as `/`; `snapper list` does not show it, and its space is not freed. The earlier snapshots are not removed either. After the rollback, `snapper -c root list` shows only the current state (0): on the layout in [Preparing Ubuntu Server for pezate](prepare-btrfs-ubuntu.md), `/.snapshots` is nested in the top-level subvolume, with no line of its own in `/etc/fstab`, so it shows up as an empty directory. The earlier snapshots are still on the file system (`btrfs subvolume list /` shows them under `.snapshots`) and keep using space. Do not delete files or snapshots there by hand: GRUB on this layout still reads its configuration and `/boot` from the top-level subvolume, so removing them can leave the host unable to boot. Reinstalling the machine, as described above, removes them.

## Swap files

btrfs cannot take a snapshot of a subvolume that holds an active swap file. pezate needs a snapshot of `/` before every change, so it checks the swap files listed in `/proc/swaps` and does not apply plans when it finds one of these: a plan that arrives is kept as one prepared for you to run (see [Procedures pezate does not apply](#procedures-pezate-does-not-apply)), and a plan you show or that is about to start is refused before anything changes (the code is `rollback_boot_config_unknown`, followed by the detail):

- `swapfile_in_root`: an active swap file is on the same subvolume as `/`. Ubuntu 24.04 Server installed on btrfs with the installer's defaults has one, `/swap.img`.
- `swaps_unreadable`: pezate could not read `/proc/swaps`, or it was not in the expected form.
- `swap_unchecked`: pezate could not tell where a listed swap file is (for example, the file has been deleted, the path goes through a symbolic link, or it is not a regular file), an active swap is neither a file nor a partition, or pezate could not check the mount or the `/etc/fstab` line that holds the swap file (for example a line with `PARTUUID=`).

A swap file on its own subvolume (for example `/swap`) or on another file system does not block the snapshot. It must still be there after a rollback, so pezate checks the place of every active swap file with the same conditions as the executor's state and audit log (see [The executor's state and audit log](#the-executors-state-and-audit-log)): a mount of its own other than `/`, a different subvolume of the same btrfs file system or a btrfs, ext4 or XFS file system on another local block device, exactly one matching line in `/etc/fstab` (for btrfs with `subvol=` or `subvolid=`), and no `noauto` or `x-systemd.automount` (`nofail` is accepted). A subvolume that is only nested under `/` shows up as an empty directory after a rollback, and the swap file is then missing. Swap partitions are not checked. When a swap file fails, the code is again `rollback_boot_config_unknown`, with one of these details:

- `swapfile_not_separately_mounted`: no mount point other than `/` is above the swap file, or a mount made later on its path hides the mount that holds it.
- `swapfile_not_in_fstab`: `/etc/fstab` has no line for the mount that holds the swap file.
- `swapfile_fstab_mismatch`: the line names another device, type or subvolume than the one mounted, a btrfs line has neither `subvol=` nor `subvolid=`, or there is more than one line for the mount point.
- `swapfile_fstab_noauto`: the line has `noauto`.
- `swapfile_fstab_automount`: the line has `x-systemd.automount`, with or without `noauto`.
- `swapfile_fs_type_not_allowed`: the swap file is not on btrfs, ext4 or XFS on a local block device.

pezate then says: "pezate will not apply this plan: an active swap file is not on a subvolume or device that /etc/fstab mounts apart from /, so after a rollback the next boot may not find it", with the code and the detail, and on the next line: "A person mounts the swap subvolume (for example /swap) through /etc/fstab; see "Swap files" in the getting-started guide."

Moving the swap file there is a change you make yourself: pezate does not turn swap off or move files. While you move it, the server has no swap, so do it when memory use is low. The steps are in [Preparing Ubuntu Server for pezate](prepare-btrfs-ubuntu.md#2-move-the-swap-file-to-its-own-subvolume).

## GRUB settings

pezate reads `/etc/default/grub`, the files `/etc/default/grub.d/*.cfg` and the scripts in `/etc/grub.d` as text and never runs them. These two details of `rollback_boot_config_unknown` come from these files on any system; the details for Debian follow the list:

- `force_partuuid`: `GRUB_FORCE_PARTUUID` appears in `/etc/default/grub` or in a file under `/etc/default/grub.d/`, comment lines included. With this setting, Ubuntu's GRUB scripts boot by `PARTUUID` and first try without an initrd. pezate has not checked that way of booting with a rollback, so it refuses the host. Ubuntu cloud images that set it do so in `/etc/default/grub.d/40-force-partuuid.cfg`. To fix it, remove every line that names `GRUB_FORCE_PARTUUID`, comments included, from the file that has it, run `sudo update-grub`, and reboot, so that the running kernel's command line no longer boots by `PARTUUID` either.
- `grub_d_unknown`: `/etc/grub.d` holds a file that is not one of GRUB's stock scripts (for example a script of your own or a backup copy), which the next `update-grub` may run. Some Ubuntu cloud images also ship `/etc/grub.d/01_track_initrdless_boot_fallback`, which no package owns; pezate accepts it only when its size and SHA-256 match the script those images ship, and gives this detail otherwise.

On Debian (`ID=debian` in `/etc/os-release`), the values pezate compares these settings with are not yet measured on a Debian image. With snapper (the default), the check refuses every Debian host with `rollback_boot_config_unknown`, and unless another detail applies first, the detail names a value that is not measured: `grub_d_not_measured` (the names of the stock scripts in `/etc/grub.d`), `grub_d_custom_not_measured` (the stock `/etc/grub.d/40_custom`), `grubenv_not_measured` (the keys of GRUB's environment block) or `loader_info_not_measured` (the `LoaderInfo` value GRUB writes). A plan that arrives on such a host is kept as one prepared for you to run (see [Procedures pezate does not apply](#procedures-pezate-does-not-apply)), a plan you show or that is about to start is refused, and nothing is approved automatically there. `pezate rollback` reads the boot configuration again as root just before it switches and refuses a Debian host in the same way; there the detail can also be `esp_distro_cfg_missing` (`EFI/debian` on the EFI system partition has no `grub.cfg`; the directory of another distribution does not count) or `esp_fallback_grub_not_measured` (an `EFI/BOOT` directory with a GRUB image and no `grub.cfg`).

## Updating pezate itself

A step that changes pezate's own packages is marked, so it needs the second approval. In the second approval, check the version being installed and the fingerprint of the key the package is signed with.

Do not update pezate while a rollback is waiting for a reboot. A version from before the rollback started does not record what the newer one checks after the boot, so after the reboot pezate cannot confirm the rollback and the procedure needs a person to check it.

When you update from a version whose approvals did not cover the restore method, approvals given before the update are dropped: at its first start the executor puts each approved procedure that has not run back to pending, and the audit log records `state_upgraded`. Approve them again with `pezate approve`. If you go back to an older pezate afterwards, its executor finds a state of a newer version and only waits (`state_from_newer_version`): it changes nothing, `pezate status` shows that warning, and every other request is refused. It may instead refuse the saved state as `bad_state` and not start (the journal shows `restore_failed (bad_state)`). Install the newer version again and restart `pezated-exec` to continue. This version raised the executor's state version again: once you have updated, an older pezate cannot read the executor's state, so do not downgrade. See the upgrade notes in [packaging/README](../packaging/README).

`[host] protection_level` is new in this version: upgrade first, then add it to `/etc/pezate/pezate.toml` and run `sudo pezate-config-apply`. An older pezate refuses a configuration with a key it does not know, so before you go back to an older package, remove the `[host]` table again; otherwise the older executor and planner do not start.

If you upgrade your operating system to a new release, check that the pezate package repository in your package manager's configuration points to the new release.

## Next

- [What the AI reads, and how each input is treated](ai-inputs.md)
- [README](../README.md): overview, configuration example and command list
- Manual pages: [pezate(1)](../man/pezate.1) and [pezate-config-apply(8)](../man/pezate-config-apply.8)
