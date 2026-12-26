# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Ask PackageKit for one transaction, as whatever user runs this.

Run by lib/pk_simulate_probe.py in a disposable test VM only, as the
probe's unprivileged user (setpriv, no PAM session):

    pk_simulate_client.py resolve <package name>
    pk_simulate_client.py install <transaction flags> <package id>

It connects to the system bus, calls CreateTransaction on
/org/freedesktop/PackageKit, SetHints (interactive=false, locale=C) on
the transaction, then Resolve (filter 0) or InstallPackages (the given
flags, one package id), and follows the transaction's Package,
ErrorCode and Finished signals until Finished or 180 s. It prints one
JSON object on stdout: the transaction path, any D-Bus error of a call
(its name), the Package signals (info, id), the ErrorCode signals (code
and the first 300 characters of the details) and the Finished exit.

Written from PackageKit's published D-Bus interface description
(org.freedesktop.PackageKit and org.freedesktop.PackageKit.Transaction)
and the GLib Gio GDBusConnection documentation only.
"""

import json
import sys

from gi.repository import Gio, GLib

PK = "org.freedesktop.PackageKit"
TX = PK + ".Transaction"
TIMEOUT_MS = 180000


def err_name(e):
    try:
        n = Gio.DBusError.get_remote_error(e)
    except Exception:  # noqa: BLE001 - a record, any failure is kept
        n = None
    return n or ("glib:%s:%d" % (e.domain, e.code))


def main():
    what = sys.argv[1]
    res = {"what": what, "packages": [], "errors": [], "finished": None,
           "call_errors": []}
    bus = Gio.bus_get_sync(Gio.BusType.SYSTEM, None)
    try:
        r = bus.call_sync(PK, "/org/freedesktop/PackageKit", PK, "CreateTransaction",
                          None, GLib.VariantType.new("(o)"),
                          Gio.DBusCallFlags.NONE, 60000, None)
    except GLib.Error as e:
        res["call_errors"].append(["CreateTransaction", err_name(e)])
        print(json.dumps(res, sort_keys=True))
        return 0
    tx = r.unpack()[0]
    res["tx"] = tx
    loop = GLib.MainLoop()

    def on_signal(_conn, _sender, path, _iface, member, params):
        if path != tx:
            return
        v = params.unpack()
        if member == "Package":
            res["packages"].append([int(v[0]), str(v[1])])
        elif member == "ErrorCode":
            res["errors"].append([int(v[0]), str(v[1])[:300]])
        elif member == "Finished":
            res["finished"] = int(v[0])
            loop.quit()

    bus.signal_subscribe(None, TX, None, tx, None, Gio.DBusSignalFlags.NONE, on_signal)

    def call(member, params):
        try:
            bus.call_sync(PK, tx, TX, member, params, None,
                          Gio.DBusCallFlags.NONE, 60000, None)
            return True
        except GLib.Error as e:
            res["call_errors"].append([member, err_name(e)])
            return False

    call("SetHints", GLib.Variant("(as)", (["interactive=false", "locale=C"],)))
    if what == "resolve":
        ok = call("Resolve", GLib.Variant("(tas)", (0, [sys.argv[2]])))
    elif what == "install":
        ok = call("InstallPackages", GLib.Variant("(tas)", (int(sys.argv[2]), [sys.argv[3]])))
    else:
        ok = False
        res["call_errors"].append([what, "unknown-request"])
    if ok:
        def give_up():
            res["timed_out"] = True
            loop.quit()
            return False

        GLib.timeout_add(TIMEOUT_MS, give_up)
        loop.run()
    print(json.dumps(res, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
