# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""What a process sees and may do inside pezate-rollback@.service.

Run by lib/rollback_unit_facts_guest.sh inside a test VM, never on a
developer machine: once as root without a sandbox (the control) and once
as the ExecStart of one instance of the shipped unit, whose instance-only
drop-in replaces ExecStart and nothing else. It changes nothing: every
call that would change something is made on a path that does not exist,
so an allowed call fails with ENOENT and a filtered one with the unit's
SystemCallErrorNumber (EPERM).

Prints one line per fact, "facts: <key>=<value>". Written from the man
pages only: proc(5), capabilities(7), systemd.exec(5), mount(2),
umount2(2), swapon(2), unshare(2), socket(2), access(2).
"""

import errno
import os
import socket
import stat
import sys

# capabilities(7), by bit number.
CAP_NAMES = [
    "chown", "dac_override", "dac_read_search", "fowner", "fsetid", "kill",
    "setgid", "setuid", "setpcap", "linux_immutable", "net_bind_service",
    "net_broadcast", "net_admin", "net_raw", "ipc_lock", "ipc_owner",
    "sys_module", "sys_rawio", "sys_chroot", "sys_ptrace", "sys_pacct",
    "sys_admin", "sys_boot", "sys_nice", "sys_resource", "sys_time",
    "sys_tty_config", "mknod", "lease", "audit_write", "audit_control",
    "setfcap", "mac_override", "mac_admin", "syslog", "wake_alarm",
    "block_suspend", "audit_read", "perfmon", "bpf", "checkpoint_restore",
]
ABSENT = "/nonexistent-pezate-scenario"
CLONE_NEWNS = 0x00020000


def emit(key, value):
    text = "".join(c if c.isalnum() or c in "._:,+-" else "_" for c in str(value))
    print("facts: %s=%s" % (key, text[:200]))


def errname(n):
    return errno.errorcode.get(n, "errno%d" % n)


def cap_names(mask):
    names = []
    for bit in range(64):
        if mask >> bit & 1:
            names.append(CAP_NAMES[bit] if bit < len(CAP_NAMES) else "bit%d" % bit)
    return ",".join(names) if names else "none"


def try_open(path, flags):
    try:
        os.close(os.open(path, flags))
        return "ok"
    except OSError as e:
        return errname(e.errno)


def main():
    status = {}
    for line in open("/proc/self/status", errors="replace"):
        k, _, v = line.partition(":")
        status[k] = v.strip()
    for key, field in (("capbnd", "CapBnd"), ("capeff", "CapEff"),
                       ("capprm", "CapPrm"), ("capinh", "CapInh"),
                       ("capamb", "CapAmb")):
        try:
            mask = int(status.get(field, ""), 16)
        except ValueError:
            emit(key, "unread")
            continue
        emit(key, "%016x" % mask)
        emit(key + "-names", cap_names(mask))
        if key == "capbnd":
            for name in ("chown", "dac_override", "dac_read_search", "fowner",
                         "sys_admin", "sys_ptrace", "mknod"):
                has = mask >> CAP_NAMES.index(name) & 1
                emit("capbnd-has-" + name, "yes" if has else "no")
    emit("no-new-privs", status.get("NoNewPrivs", "unread"))
    emit("seccomp", status.get("Seccomp", "unread"))
    emit("uid", os.getuid())

    # /proc: ProtectProc=invisible and ProcSubset=pid.
    me = os.getpid()
    try:
        pids = [int(n) for n in os.listdir("/proc") if n.isdigit()]
        emit("proc-pids", len(pids))
        emit("proc-other-pids", len([p for p in pids if p != me]))
        emit("proc-pid1", "visible" if 1 in pids else "hidden")
        emit("proc-non-pid-entries",
             len([n for n in os.listdir("/proc") if not n.isdigit()]))
    except OSError as e:
        emit("proc-list", errname(e.errno))
    for name in ("meminfo", "cmdline", "sys", "kallsyms", "mounts"):
        emit("proc-" + name,
             "present" if os.path.lexists("/proc/" + name) else "absent")
    emit("proc-self-mountinfo", try_open("/proc/self/mountinfo", os.O_RDONLY))
    emit("proc-1-status", try_open("/proc/1/status", os.O_RDONLY))

    # /dev: PrivateDevices=yes.
    blocks = 0
    chars = []
    try:
        names = os.listdir("/dev")
        for n in names:
            try:
                st = os.lstat("/dev/" + n)
            except OSError:
                continue
            if stat.S_ISBLK(st.st_mode):
                blocks += 1
            elif stat.S_ISCHR(st.st_mode):
                chars.append(n)
        emit("dev-entries", len(names))
        emit("dev-block-nodes", blocks)
        emit("dev-char-nodes", ",".join(sorted(chars)) if len(chars) <= 12
             else "%d-nodes" % len(chars))
    except OSError as e:
        emit("dev-list", errname(e.errno))
    for name in ("null", "kmsg", "mem", "vda", "sda", "nvme0n1", "mapper/control"):
        emit("dev-" + name.replace("/", "-"),
             "present" if os.path.lexists("/dev/" + name) else "absent")

    # ProtectSystem=strict and ReadWritePaths=, ProtectHome=yes.
    for label, path in (("root", "/"), ("etc", "/etc"), ("usr", "/usr"),
                        ("boot", "/boot"), ("var-lib", "/var/lib"),
                        ("snapshots", "/.snapshots"),
                        ("result-dir", "/var/lib/pezate-exec/rollback"),
                        ("tombstone-dir", "/var/lib/pezate-runner/rolled_back"),
                        ("exec-state-dir", "/var/lib/pezate-exec")):
        try:
            ro = os.statvfs(path).f_flag & os.ST_RDONLY
            emit("rdonly-" + label, "yes" if ro else "no")
        except OSError as e:
            emit("rdonly-" + label, errname(e.errno))
    for label, path in (("root", "/root"), ("home", "/home")):
        try:
            emit("home-entries-" + label, len(os.listdir(path)))
        except OSError as e:
            emit("home-entries-" + label, errname(e.errno))
    emit("read-exec-state", try_open("/var/lib/pezate-exec/state.json", os.O_RDONLY))

    # PrivateNetwork=yes, RestrictAddressFamilies=AF_UNIX.
    try:
        emit("net-interfaces", ",".join(sorted(os.listdir("/sys/class/net"))))
    except OSError as e:
        emit("net-interfaces", errname(e.errno))
    for label, fam in (("unix", socket.AF_UNIX), ("inet", socket.AF_INET),
                       ("inet6", socket.AF_INET6), ("netlink", socket.AF_NETLINK),
                       ("packet", socket.AF_PACKET)):
        try:
            socket.socket(fam, socket.SOCK_DGRAM).close()
            emit("socket-" + label, "ok")
        except OSError as e:
            emit("socket-" + label, errname(e.errno))
    emit("system-bus-socket",
         "present" if os.path.exists("/run/dbus/system_bus_socket") else "absent")

    # Last, as ctypes may be refused in this sandbox
    # (MemoryDenyWriteExecute=yes).
    try:
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
    except Exception as e:  # noqa: BLE001
        emit("ctypes-error", type(e).__name__)
        emit("done", "without-syscalls")
        return 0

    def call(label, fn, *args):
        ctypes.set_errno(0)
        r = fn(*args)
        emit("sys-" + label, "ok" if r == 0 else errname(ctypes.get_errno()))

    absent = ABSENT.encode()
    # SystemCallFilter=~@mount: mount(2), umount2(2). With CAP_SYS_ADMIN
    # and no filter both fail with ENOENT on a path that does not exist.
    call("mount", libc.mount, b"none", absent, b"tmpfs", ctypes.c_ulong(0), None)
    call("umount2", libc.umount2, absent, ctypes.c_int(0))
    # Not in @system-service (it is in @swap): swapon(2).
    call("swapon", libc.swapon, absent, ctypes.c_int(0))
    # In @system-service: access(2) on the same path, the control.
    call("access", libc.access, absent, ctypes.c_int(0))
    # RestrictNamespaces=yes: unshare(2) with a new mount namespace. Last:
    # without the restriction it succeeds and this process, which ends
    # here, has a mount namespace of its own.
    call("unshare-newns", libc.unshare, ctypes.c_int(CLONE_NEWNS))
    emit("done", "all")
    return 0


if __name__ == "__main__":
    sys.exit(main())
