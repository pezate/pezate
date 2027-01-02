# Preparing Ubuntu Server for pezate

> [!WARNING]
> **Preview release: for test, development and personal machines (protection levels Protect-0 and Protect-1) only. Do not use pezate, or the procedures it writes, on business or production systems (Protect-2 and above).** These steps change the disk layout of the host: a mistake can lose data or leave it unable to boot. Back up the host first, and try them on a test machine first, not on a server you depend on. They were tried once on a throwaway virtual machine with Ubuntu 24.04 Server. They are provided as described in [LICENSE](../LICENSE), without warranty.

This page shows how to lay out Ubuntu 24.04 Server on btrfs so that pezate can roll back a change. It is for **new installs**. An existing server whose `/` is ext4 cannot be converted by following this page. On such a server, with the default restore method (snapper), pezate still investigates and writes procedures for you to review, but it does not apply changes. On a host declared Protect-0 (a disposable machine you can rebuild from scratch), the experimental diff backup (`[snapshot] backend = "diff-backup"`) can be chosen instead: it does not need btrfs, and a rollback puts back only the upgraded packages and their configuration files (see [Before you start](getting-started.md#before-you-start)).

To try pezate in a local virtual machine instead, [contrib/try-vm/](../contrib/try-vm/README.md) has a script that builds this layout from Canonical's cloud image on your own computer.

The checks pezate makes, and the codes it reports when they fail, are listed in [Getting started](getting-started.md). This page does not repeat them; it links to them.

## The layout

| Path | Where it lives | `/etc/fstab` line |
|---|---|---|
| `/` (including `/boot`) | the top-level subvolume of the btrfs file system (ID 5) | the installer's line, unchanged |
| `/boot/efi` | the EFI system partition (FAT32) | the installer's line, unchanged |
| `/swap` (holds `/swap/swapfile`) | subvolume `swap` | `subvol=/swap` |
| `/var/log` (includes `/var/log/pezate-exec`) | subvolume `@var-log` | `subvol=@var-log` |
| `/var/lib/pezate-exec` | subvolume `@pezate-exec` | `subvol=@pezate-exec` |

Why each piece is there:

- **`/` on the top-level subvolume, with `/boot` on the same btrfs.** This is the one boot layout pezate rolls back on in this version (see [Before you start](getting-started.md#before-you-start)).
- **The swap file on its own subvolume.** btrfs cannot take a snapshot of a subvolume that holds an active swap file. The installer's `/swap.img` sits in `/`, so pezate cannot take its snapshot until the swap file is moved (see [Swap files](getting-started.md#swap-files)).
- **The executor's state and audit log on their own subvolumes.** A rollback must not rewind the executor's own record (see [The executor's state and audit log](getting-started.md#the-executors-state-and-audit-log)). Moving all of `/var/log` also keeps the system journal across a rollback. pezate needs only `/var/log/pezate-exec` and `/var/lib/pezate-exec` to be placed this way.
- **A line in `/etc/fstab` for each subvolume.** A subvolume that is only created under `/`, with no line of its own, shows up as an empty directory after a rollback. In the trial, `/var/log`, `/var/lib/pezate-exec` and `/swap` all came back empty that way, the journal was written only to `/run`, and swap did not start. The contents were still on the disk but no longer visible.

## 1. Install Ubuntu Server on btrfs

The installer's guided layouts use ext4, LVM or ZFS. To get btrfs, choose a custom (manual) storage layout and create:

- an EFI system partition, formatted FAT32 and mounted at `/boot/efi` (the trial used 1 GiB);
- one partition with the rest of the disk, formatted btrfs and mounted at `/`.

Do not create a separate `/boot` partition, and do not create subvolumes in the installer. Boot with UEFI.

The installer then puts `/` on the top-level subvolume, with no `subvol=` in `/etc/fstab` and no `rootflags=subvol=` on the kernel command line, and creates a swap file `/swap.img` with a line `/swap.img none swap sw 0 0`.

> Not tested: the trial passed this layout to the installer as an autoinstall `storage` configuration, not through the interactive screens. Choosing it by hand is expected to give the same result.

After the first boot, check the layout:

```sh
findmnt /
sudo btrfs subvolume get-default /
```

`findmnt /` should show `subvolid=5,subvol=/` in its options, and `get-default` should print `ID 5 (FS_TREE)`.

Run all the commands below as root (for example in `sudo -i`). In the examples, `/dev/vda2` is the btrfs partition and `<UUID>` is its file system UUID. You can read the UUID from the `/` line of `/etc/fstab`, or with `findmnt -no UUID /`.

## 2. Move the swap file to its own subvolume

While you do this, the server has no swap, so do it when memory use is low. You also need free space for a second copy of the swap file until the old one is removed.

1. Turn off the installer's swap file:

   ```sh
   swapoff /swap.img
   ```

2. Create the subvolume and turn off copy-on-write for it while it is still empty (btrfs requires a swap file to be `NOCOW`):

   ```sh
   btrfs subvolume create /swap
   chattr +C /swap
   ```

   Because `/` is the top-level subvolume, `/swap` is created directly under the top level.

3. Create the new swap file. `mkswapfile` creates 2 GiB by default; pass `-s` to choose the size, for example the size of `/swap.img` (`ls -l /swap.img`):

   ```sh
   btrfs filesystem mkswapfile -s <size> /swap/swapfile
   ```

   The size takes a unit, for example `-s 4g` or `-s 2901m`. `btrfs filesystem mkswapfile` is in the btrfs-progs that Ubuntu 24.04 ships.

4. Keep a copy of `/etc/fstab`, then replace the swap line:

   ```sh
   cp -a /etc/fstab /etc/fstab.before-swap
   sed -i "s|^/swap.img[[:space:]].*|/swap/swapfile\tnone\tswap\tsw\t0\t0|" /etc/fstab
   systemctl daemon-reload
   ```

   Check that the line was replaced: `grep swap /etc/fstab` should show `/swap/swapfile none swap sw 0 0` and no `/swap.img` line. If `sed` found no `/swap.img` line, it changes nothing and reports no error.

5. Turn the new swap file on, check that it is in use, and only then remove the old one:

   ```sh
   swapon -a
   swapon --show
   ```

   The output must list `/swap/swapfile` and must not list `/swap.img`. Only then remove the old file:

   ```sh
   rm -f /swap.img
   ```

   Also check `ls -l /swap/swapfile`: it should show `-rw-------` and `root root`. If it does not, run `chmod 600 /swap/swapfile` and `chown root:root /swap/swapfile`.

6. Add a line that mounts the `swap` subvolume at `/swap`, and mount it:

   ```
   /dev/disk/by-uuid/<UUID> /swap btrfs subvol=/swap 0 0
   ```

   ```sh
   systemctl daemon-reload
   mount /swap
   ```

   The swap line `/swap/swapfile none swap sw 0 0` stays as it is. In the trial, systemd mounted `/swap` before turning on the swap file even though the swap line came first in the file.

Check with `swapon --show`: it should list `/swap/swapfile`.

## 3. Put `/var/log` and the executor's state on their own subvolumes

Do this before you install pezate. The steps below create `/var/lib/pezate-exec` empty; they do not move an existing one.

> Not tested: moving `/var/lib/pezate-exec` or `/var/log/pezate-exec` on a host where pezate has run, and hosts with other services that keep files open in `/var/log` (for example auditd or a web server). On the trial host, only systemd-journald and rsyslog had files open there. Other services may need to reopen their log files after step 5.

1. Create the two subvolumes and the mount point, and turn off copy-on-write for the journal directory before anything is copied into it (`rsync` does not copy that attribute):

   ```sh
   btrfs subvolume create /@pezate-exec
   btrfs subvolume create /@var-log
   chmod 700 /@pezate-exec
   mkdir -m 700 -p /var/lib/pezate-exec
   mkdir /@var-log/journal && chattr +C /@var-log/journal
   ```

2. Keep a copy of `/etc/fstab`, add these two lines, and reload systemd:

   ```sh
   cp -a /etc/fstab /etc/fstab.before-statevol
   ```

   `cp -a` keeps the owner (root) and the permissions on the copy. pezate checks that `/etc/fstab` is a regular file (not a symbolic link), owned by root and not writable by group or others.

   ```
   /dev/disk/by-uuid/<UUID> /var/log btrfs subvol=@var-log 0 0
   /dev/disk/by-uuid/<UUID> /var/lib/pezate-exec btrfs subvol=@pezate-exec 0 0
   ```

   ```sh
   systemctl daemon-reload
   ```

3. Let journald stop writing to `/var/log` for a moment:

   ```sh
   journalctl --relinquish-var
   ```

4. Copy the current logs, keeping owners, permissions, ACLs and extended attributes (do not drop `-A` or `-X`):

   ```sh
   rsync -aAXH /var/log/ /@var-log/
   ```

5. Swap the directories, mount the new subvolumes and make rsyslog reopen its files, as one command line so that no log lines are written to the old copy in between:

   ```sh
   mv /var/log /var/log.old && mkdir -m 755 /var/log && mount /var/log && systemctl kill -s HUP rsyslog.service && mount /var/lib/pezate-exec
   ```

6. Let journald write to `/var/log` again:

   ```sh
   journalctl --flush
   ```

7. Check that the logs are in the new place (for example `ls /var/log` and `journalctl -n 20`). Then compare the two copies:

   ```sh
   diff -rq /var/log.old /var/log
   ```

   Lines that rsyslog wrote between steps 4 and 5 are only in the old copy. Look at the end of each text log it reports, for example `auth.log` and `syslog`, and copy anything you want to keep. Then remove the old copy:

   ```sh
   rm -rf /var/log.old
   ```

Neither journald nor rsyslog needs to be stopped for this.

Because `/` is the top-level subvolume, the same contents are also visible at `/@var-log` and `/@pezate-exec`. That is expected.

## 4. Set up snapper

Install the `snapper` package if it is not installed, then create the configuration for `/` and take a test snapshot:

```sh
snapper -c root create-config /
snapper -c root create --description test
```

If the swap file is still in `/`, `create-config` succeeds but `create` fails with only `Creating snapshot failed.`. `btrfs subvolume snapshot -r / /.snap-test` shows the reason: `source subvolume contains an active swapfile (Text file busy)`.

After you install pezate, the executor's user needs to be allowed to use this configuration. On a host at Protect-0 or Protect-1, the guided setup does this after your `y` on its root screen (see [Run the guided setup](getting-started.md#run-the-guided-setup)). If you configure pezate by hand, or the setup's root screen says that it did not set snapper up, run:

```sh
snapper -c root set-config "ALLOW_USERS=<existing users> pezate-exec"
```

This lets the executor's user create, delete, undo changes of and roll back snapshots of `/` with this snapper configuration. Do not add other users for pezate. Keep any users that are listed in `ALLOW_USERS` now. No restart is needed.

> Not tested: snapper's apt integration and its timers were not turned on in the trial.

## 5. Reboot and check

Before you reboot, run `findmnt --verify` and fix any line it reports (see [If a step fails](#if-a-step-fails)). Then reboot and check each mount:

```sh
findmnt /
findmnt /swap
findmnt /var/log
findmnt /var/lib/pezate-exec
sudo btrfs subvolume get-default /
swapon --show
```

What the trial showed (device names and IDs differ on your host):

```
/                    /dev/vda2                 ... subvolid=5,subvol=/
/swap                /dev/vda2[/swap]          ... subvolid=256,subvol=/swap
/var/log             /dev/vda2[/@var-log]      ... subvolid=258,subvol=/@var-log
/var/lib/pezate-exec /dev/vda2[/@pezate-exec]  ... subvolid=257,subvol=/@pezate-exec
```

`get-default` should still print `ID 5 (FS_TREE)`, and `swapon --show` should list `/swap/swapfile`.

Check that no line for these mount points has `noauto` or `x-systemd.automount`; pezate refuses both. `nofail` is accepted.

After you install pezate, run `pezate status` and read the `Rollback:` line. In this version a host that passes the check also shows `Rollback: not checked`; a refused host shows `Rollback: not eligible on this host (<code>: <detail>)`. See [Check the result](getting-started.md#7-check-the-result) for the line and [Swap files](getting-started.md#swap-files) and [The executor's state and audit log](getting-started.md#the-executors-state-and-audit-log) for the details. If the executor does not start, see [If the executor does not start](getting-started.md#if-the-executor-does-not-start).

In the trial, after a snapper rollback and a reboot, `/` came back to the snapshot while `/swap`, `/var/log` and `/var/lib/pezate-exec` were mounted as before and kept their contents. To try a rollback with pezate itself, see [Try a rollback on a test machine](getting-started.md#try-a-rollback-on-a-test-machine).

> Not tested: pezate itself was not run on the host prepared in the trial. Its checks were tried separately, on a virtual machine image with the same layout.

## If a step fails

> Not tested: these steps were not tried in the trial.

- Before you reboot, run `findmnt --verify` and fix any line it reports. A line in `/etc/fstab` that cannot be mounted stops the boot in emergency mode, so keep console access to the server (for example the hypervisor's or the provider's console) until it has booted once with the new lines.
- If `mount /var/log` fails in step 5 of section 3, put the old directory back and let journald write there again:

  ```sh
  rmdir /var/log && mv /var/log.old /var/log && systemctl kill -s HUP rsyslog.service && journalctl --flush
  ```

  Then fix or remove the two new lines in `/etc/fstab` (`/etc/fstab.before-statevol` is the copy from step 2) and run `systemctl daemon-reload`.
- To undo section 2 before you remove `/swap.img`, run `swapoff /swap/swapfile`, copy `/etc/fstab.before-swap` back to `/etc/fstab`, run `systemctl daemon-reload` and `swapon -a`.

## Cloud images

Some Ubuntu cloud images set `GRUB_FORCE_PARTUUID`, which pezate refuses. See [GRUB settings](getting-started.md#grub-settings) for how to remove it. This page was tried on an image made by the Server installer, not on a cloud image.

## Notes and limits

- **Hibernation** was not tried. A btrfs swap file needs `resume_offset` from `btrfs inspect-internal map-swapfile -r`, not from `filefrag` (see the btrfs documentation on swap files).
- The btrfs documentation does not recommend a swap file on the root file system, because balance and scrub skip the part held by an active swap file. Moving it to another subvolume of the same file system does not change that. A swap partition is an alternative; pezate does not check swap partitions.
- A snapshot taken while swap is in use (not only turned on) was not tried.
- Desktop installs and other distributions were not tried.
- Kernel updates and `update-grub` after a rollback were not tried.

## References

- btrfs documentation, "Swapfile": https://btrfs.readthedocs.io/en/latest/Swapfile.html
