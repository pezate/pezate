Ubuntu 24.04 cloud image converted to btrfs, for the boot-pin gate tests
=======================================================================

Source: a test VM built from the Ubuntu 24.04 cloud image (noble
server cloudimg, amd64), whose root file system was converted to btrfs
with / on the top level, then read in that VM.

Host-specific values are replaced, consistently in every file:

  root btrfs UUID -> c10d0000-0000-4000-8000-000000000003

No hostname or user name appears in these files.

Files:

  grub.cfg.txt      /boot/grub/grub.cfg, the output of grub-mkconfig
                    (GRUB 2.12, Ubuntu 24.04), with the UUID replaced.
                    It contains text of GRUB's /etc/grub.d templates;
                    that text is GPL-3.0-or-later (see
                    grub.cfg.txt.license). The body of the
                    /etc/grub.d/01_track_initrdless_boot_fallback block
                    (a script of the cloud image build, owned by no
                    package, license unknown) is not the captured text:
                    it was written by hand in the same form (it copies
                    initrdfail into initrdless_boot_fallback_triggered
                    and saves it with save_env).
  grub.d-list.txt   the names in /etc/grub.d, taken from an ls -la
                    capture (only the names; "." and ".." left out). The
                    scripts themselves were not captured.
  default-grub      /etc/default/grub, as captured. The image's
                    /etc/default/grub.d/40-force-partuuid.cfg had been
                    removed when the VM was built. It is the text of
                    GRUB's default file; that text is GPL-3.0-or-later
                    (see default-grub.license).
  grubenv           not a capture: a 1024-byte environment block built
                    for the tests, the header, the line
                    "initrdless_boot_fallback_triggered=1" (the key that
                    01_track_initrdless_boot_fallback writes with
                    save_env), then "#" to 1024 bytes. The captured block
                    had no such key yet.

These files are test data only. They are not built into any program
and are not part of the packages.
