# Try pezate in a local virtual machine

`pezate-trial-vm.sh` builds a throwaway virtual machine on your own computer, laid out the way pezate needs it ([Preparing Ubuntu Server for pezate](../../docs/prepare-btrfs-ubuntu.md)), so you can install pezate there and run its guided setup without touching a real server.

The virtual machine is built from the Ubuntu 24.04 LTS cloud image, downloaded directly from Canonical's cloud image site (<https://cloud-images.ubuntu.com/>) on your machine. The virtual machine is not an official Ubuntu image and is not made, checked or endorsed by Canonical. pezate does not distribute this image or anything built from it: the disk the script builds stays on your computer. Do not publish or redistribute it.

**The Ubuntu image is downloaded from Canonical and is subject to Canonical's IP rights policy: <https://ubuntu.com/legal/intellectual-property-policy>.**

> This script is a preview, like pezate itself, and is provided as described in [LICENSE](../../LICENSE), without warranty.

## What it does

`pezate-trial-vm.sh build` runs these steps. Every step that changes something asks `[y/N]` first (Enter alone is no); `-y` answers yes to these questions. A mismatch or a failed check stops the script.

1. **Checks your machine** (read only): the tools below, access to `/dev/kvm`, and the UEFI firmware files. It installs nothing; if a tool is missing it says which and stops.
2. **Fetches `SHA256SUMS` and `SHA256SUMS.gpg`** from `https://cloud-images.ubuntu.com/releases/noble/release/`.
3. **Checks the signature** of `SHA256SUMS` with `gpgv`, using only the key whose fingerprint is written in the script (see [The signing key](#the-signing-key)). Any other key, a bad signature or no good signature from that key stops it.
4. **Downloads the cloud image** (about 600 MB) into `DIR/download/`, unless it is already there.
5. **Checks the image's sha256** against the signed `SHA256SUMS`. A mismatch stops it; the script does not delete or replace the file. Then `qemu-img info` must report the image as a plain qcow2 file with no backing file and no external data file, before it is used as the base of the helper VM's disk.
6. **Starts a helper VM** from the cloud image, with a second, empty disk. The helper VM uses your normal network to install `btrfs-progs` and a few tools with apt.
7. **Lays the system out on btrfs** inside the helper VM (`guest/build-btrfs-root.sh`): `/` on the top-level btrfs subvolume with `/boot` on it, the EFI system partition at `/boot/efi`, `/var/log` and `/var/lib/pezate-exec` on their own subvolumes with their own `/etc/fstab` lines, and no `GRUB_FORCE_PARTUUID`. Nothing on your computer is partitioned or mounted.
8. **Writes the trial VM's disk** `DIR/vm/pezate-trial-vm.qcow2` and stops the helper VM.
9. **Boots the trial VM** once and creates the user `tester` (SSH key `DIR/vm/id_ed25519`, sudo without a password, no password login), then checks the layout.
10. **Installs pezate in the trial VM** (`guest/install-pezate.sh`), from the latest release, checked as [INSTALL.md](../../INSTALL.md#verify-it-read-it-then-run-it) describes. Skip it with `--no-install` or by answering `n`, and follow [Install](../../README.md#install) inside the VM instead.

Then log in and run the guided setup:

```sh
contrib/try-vm/pezate-trial-vm.sh ssh
pezate
```

Other commands: `start`, `stop`, `status`, and `remove` (which always asks, and keeps everything unless you answer `y`; `-y` does not answer it). Run `pezate-trial-vm.sh --help` for all options.

- `--dry-run` prints what would be done and changes, starts and downloads nothing.
- Each run writes a log with a timestamp on every line, the answers to the questions and the exit status to `DIR/logs/`.
- The temporary build folder (helper VM disks, keys, seed image) is deleted when the script ends, whether it succeeded or not. The trial VM's disk and the download are kept. If you interrupt `build` (for example with Ctrl-C), it also stops the helper VM, stops the trial VM if it was in its first boot or installing pezate (steps 9 and 10), and deletes a half-written trial VM disk (`DIR/vm/pezate-trial-vm.qcow2.part`).
- Running `build` again when a trial VM exists stops without changing anything; `remove` it first. Only one command runs at a time per `DIR`.
- `--reuse-download` uses the image, `SHA256SUMS` and `SHA256SUMS.gpg` already in `DIR/download/` and fetches nothing from the image site; the signature and sha256 are checked again. Without it, `SHA256SUMS` and its signature are fetched on every `build`, and the image only when it is not there.

`DIR` is `$XDG_DATA_HOME/pezate-trial-vm` (usually `~/.local/share/pezate-trial-vm`); change it with `--dir`. The trial VM needs about 17 GB there while it is built. The path of `DIR` must not contain whitespace or commas (they would break QEMU's option strings). If `DIR` already exists, it must be owned by you and not writable by its group or others; a new `DIR` is created readable and writable by you only.

## What it needs

No root on your machine: every command refuses to run as root. The VMs run as your user with QEMU's user-mode networking; SSH is forwarded from `127.0.0.1` only (port 2222, and 2223 for the helper VM; change with `--ssh-port`). Your user must be able to use `/dev/kvm` (on many systems, membership in the `kvm` group); `--no-kvm` works without it but is very slow.

| Tool | Debian / Ubuntu package | Fedora package |
|---|---|---|
| `qemu-system-x86_64` | `qemu-system-x86` | `qemu-system-x86` (not verified) |
| `qemu-img` | `qemu-utils` | `qemu-img` |
| UEFI firmware | `ovmf` | `edk2-ovmf` |
| `cloud-localds`, or `genisoimage`, or `xorrisofs` | `cloud-image-utils`, `genisoimage` or `xorriso` | `cloud-utils` (not verified), `genisoimage` or `xorriso` |
| `gpg`, `gpgv`, `gpgconf` | `gpg`, `gpgv`, `gpgconf` | `gnupg2` |
| `sha256sum`, `flock` | `coreutils`, `util-linux` | `coreutils`, `util-linux` |
| `curl` | `curl` | `curl` |
| `ssh`, `scp`, `ssh-keygen` | `openssh-client` | `openssh-clients` |

The firmware is looked for in `/usr/share/OVMF/` (Debian, Ubuntu) and `/usr/share/edk2/ovmf/` (Fedora); give other paths with `--ovmf-code` and `--ovmf-vars`.

## The signing key

`SHA256SUMS` is signed by Canonical's cloud image signing key. The script checks the signature against one key fingerprint written in the script (`CLOUD_IMAGE_KEY_FPR`), not against whatever key file it is given.

The pinned fingerprint is:

```text
D2EB 4462 6FDD C30B 513D  5BB7 1A5D 6C4C 7DB8 7C81
```

It was checked against two independent sources before it was written in the script. To cross-check it yourself, compare it with the key in the `ubuntu-keyring` package on an Ubuntu 24.04 system you already trust:

```sh
gpg --show-keys --with-fingerprint /usr/share/keyrings/ubuntu-cloudimage-keyring.gpg
```

and with a second source you trust that publishes Canonical's cloud image signing key. If Canonical replaces the key, the script stops with "SHA256SUMS is not signed by the key ..." until the fingerprint in the script is updated; do not take a new fingerprint from the key file you are about to check.

The key itself is read from `/usr/share/keyrings/ubuntu-cloudimage-keyring.gpg` when that file exists (on Ubuntu 24.04, from the package `ubuntu-keyring`), or from the file you give with `--key-file` (for example a key exported from another Ubuntu system, or downloaded from a key server by its fingerprint). Where the file comes from does not matter for trust: only a key with the written fingerprint is used.

There is no option to use another fingerprint. To test the script with a wrong key, give another key with `--key-file`: the script then stops, because the file does not hold the key with the written fingerprint.

## Notes and limits

- Tried only on x86_64 hosts with KVM. The VM is amd64 and boots with UEFI (Secure Boot off).
- The trial VM has no swap. Logs written inside the VM are in `/var/log` there.
- The user `tester` can run anything with sudo without a password. This is a throwaway machine: do not put anything you want to keep in it, and do not expose its SSH port beyond `127.0.0.1`.
- `stop`, `status` and `remove` treat the VM as running only when the pid in `DIR/vm/qemu.pid` is a QEMU process of your user started with this `DIR`'s disk; a stale pid file is ignored and no other process is ever signalled.
- The script does not update the VM's packages. pezate's own install runs `apt-get update` inside the VM.
