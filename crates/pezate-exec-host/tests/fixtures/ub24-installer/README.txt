Stock Ubuntu 24.04 installs, for the boot-pin gate tests
=========================================================

Source: the Ubuntu 24.04 installer images (server:
ubuntu-24.04.5-live-server-amd64, desktop: ubuntu-24.04.5.1-desktop-amd64),
installed in a VM (UEFI without Secure Boot, one virtio disk: vda1 a 1G
ESP, vda2 btrfs for /, no subvolume asked for; autoinstall with that
storage layout), and read in that VM right after the installer finished,
before anything else was added.

Host-specific values are replaced, consistently in every file:

  server   root btrfs UUID -> 5e7e0000-0000-4000-8000-000000000001
           ESP vfat UUID   -> AAAA-0001
  desktop  root btrfs UUID -> de5c0000-0000-4000-8000-000000000002
           ESP vfat UUID   -> AAAA-0002

No hostname or user name appears in these files.

Files (in server/ and desktop/):

  cmdline        /proc/cmdline, as captured.
  esp-grub.cfg   /boot/efi/EFI/ubuntu/grub.cfg, as captured. Line 1 ends
                 in a space ("... root "): keep it, it is what grub-install
                 writes.
  default-grub   /etc/default/grub, as captured (/etc/default/grub.d was
                 empty on both).
  fstab          /etc/fstab, as captured (tabs and comments kept).
  grub.d.txt     the names in /etc/grub.d (from ls -la). Only the names
                 were captured, not the scripts.
  esp-files.txt  the files on the ESP, relative to /boot/efi (from find).
  grubenv        /boot/grub/grubenv, rebuilt byte for byte from an od -c
                 capture: the header, the GRUB 2.12 grub-editenv warning
                 line, then "#" to 1024 bytes. The same on server and
                 desktop.
  grub.cfg       /boot/grub/grub.cfg, rebuilt. Only some lines were
                 captured (every "linux" and "search" line, the "source"
                 lines, and the 4 lines around each vt_handoff, with their
                 line numbers); those lines are here verbatim, at their
                 captured line numbers (tabs, the 8-space indent of the
                 memtest86+ "linux" lines and the trailing space of the
                 recovery entries included). The lines in between are the
                 stock grub-mkconfig output of the same release, fitted so
                 that every captured line number matches. The memtest86+
                 menu entry titles are not captured.
  mountinfo      /proc/self/mountinfo, built from the captured findmnt
                 (source, type and options of / and /boot/efi) and lsblk
                 (the snap squashfs mounts of desktop); the other lines are
                 the usual systemd mounts. Not a capture.

What the tests add that was not captured: os-release, the efivars, the
contents of the /etc/grub.d scripts (hand-written stand-ins for
40_custom and 41_custom, the rest placeholders), initramfs-tools'
configuration and /sys/fs/btrfs/<uuid>/devices.

grub.cfg and default-grub contain text from GRUB templates
(GPL-3.0-or-later); see the .license files. These files are test data
only and are not built into any shipped program.
