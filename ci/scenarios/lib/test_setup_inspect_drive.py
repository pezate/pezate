# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Host-side tests of the k44 driver's readers (lib/setup_inspect_drive.py)
on synthetic pezate-setup-facts/1 documents and a fake host tree. Nothing
here starts the inspector. Run: python3 -I -m unittest discover -s ci/scenarios/lib"""

import argparse
import json
import os
import tempfile
import unittest

import setup_inspect_drive as d


def doc(**over):
    base = {
        "schema": "pezate-setup-facts/1",
        "os": {"id": "ubuntu", "version_id": "24.04", "version_codename": "noble"},
        "package_manager": {"apt": True, "dnf": False},
        "packages": [["adduser", "3.137ubuntu1"], ["dpkg", "1.22.6ubuntu6"]],
        "units": ["cron.service", "pzt-k44-unit.service"],
        "listening": [["tcp", 22], ["tcp", 47044], ["udp", 47045]],
        "snapper_configs": ["root"],
        "root_fs": {"type": "btrfs", "subvolume": "top_level"},
        "fstab": {"root_entry": True, "root_type": "btrfs"},
        "swap": "none",
        "tools": {"btrfs": True, "needrestart": True, "packagekitd": False, "polkitd": True,
                  "snapper": True, "ssh_keygen": True},
        "dropped": {"os": 0, "packages": 0, "units": 0, "listening": 0, "snapper_configs": 0},
        "refused": {"units": 5},
        "over_limit": {"packages": 0, "units": 0, "listening": 0, "snapper_configs": 0},
        "unread_entries": {"units": 0, "snapper_configs": 0},
        "unread": [],
    }
    base.update(over)
    return base


def raw(d_):
    # The inspector's form: one line, no blank, a final newline.
    return (json.dumps(d_, separators=(",", ":")) + "\n").encode("ascii")


def opts(**kw):
    a = argparse.Namespace(root=None, os_release=None, dpkg_list=None, root_fs_type=None,
                           port=[], unit=[], hostname=None, addresses=None)
    for k, v in kw.items():
        setattr(a, k, v)
    return a


class Facts(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        r = self.tmp.name
        for p in ("etc/systemd/system/multi-user.target.wants",
                  "usr/lib/systemd/system/timers.target.wants",
                  "etc/systemd/system/pzt-k44.target.wants",
                  "etc/snapper/configs"):
            os.makedirs(os.path.join(r, p))
        for p in ("etc/systemd/system/multi-user.target.wants/cron.service",
                  "etc/systemd/system/pzt-k44.target.wants/pzt-k44-unit.service",
                  "etc/snapper/configs/root"):
            open(os.path.join(r, p), "w").close()
        with open(os.path.join(r, "os-release"), "w") as f:
            f.write('NAME="Ubuntu"\nID=ubuntu\nVERSION_ID="24.04"\nVERSION_CODENAME=noble\n')
        with open(os.path.join(r, "dpkg.txt"), "w") as f:
            f.write("adduser 3.137ubuntu1\ndpkg 1.22.6ubuntu6\nzlib1g 1:1.3\n")
        with open(os.path.join(r, "net.txt"), "w") as f:
            f.write("  sl  local_address rem_address   st\n"
                    "   0: 0100007F:B7C4 00000000:0000 0A\n"
                    "   1: 0F02000A:0016 0202000A:D431 01\n"
                    "   0: 00000000000000000000000001000000:0016 00000000000000000000000000000000:0000 0A\n")
        self.root = r

    def full(self, **kw):
        a = opts(root=self.root, os_release=os.path.join(self.root, "os-release"),
                 dpkg_list=os.path.join(self.root, "dpkg.txt"), root_fs_type="btrfs",
                 port=["tcp:47044", "udp:47045"], unit=["pzt-k44-unit.service"],
                 hostname="pzt-vm-k44", addresses=os.path.join(self.root, "net.txt"))
        for k, v in kw.items():
            setattr(a, k, v)
        return a

    def test_good_document(self):
        m = d.facts_marks("normal", raw(doc()), self.full())
        for want in ("normal:json=one-document", "normal:one-line", "normal:size-ok",
                     "normal:shape-ok", "normal:schema=pezate-setup-facts/1",
                     "normal:os:id=ubuntu", "normal:os:matches-os-release", "normal:apt=true",
                     "normal:dnf=false", "normal:packages=some", "normal:packages:subset-of-dpkg",
                     "normal:units=some", "normal:unit-listed:pzt-k44-unit.service",
                     "normal:units:all-in-wants-dirs", "normal:snapper:matches-dir",
                     "normal:listen:tcp:47044", "normal:listen:udp:47045",
                     "normal:root-fs=btrfs/top_level", "normal:root-fs:type-matches",
                     "normal:fstab=true/btrfs", "normal:swap=none", "normal:tool:polkitd=true",
                     "normal:count:refused.units=5", "normal:unread=none",
                     "normal:no-address", "normal:no-hostname"):
            self.assertIn(want, m)
        self.assertFalse([x for x in m if "has-escape" in x or "shape-bad" in x])

    def test_address_in_output_is_found(self):
        m = d.facts_marks("n", raw(doc(units=["127.0.0.1"])), self.full())
        self.assertIn("n:address-found=1", m)
        m = d.facts_marks("n", raw(doc(packages=[["adduser", "110.0.2.24"]])), self.full())
        self.assertIn("n:no-address", m)
        m = d.facts_marks("n", raw(doc(snapper_configs=["0100007F"])), self.full())
        self.assertIn("n:address-found=1", m)

    def test_host_addresses(self):
        f = d.host_addresses(os.path.join(self.root, "net.txt"))
        self.assertIn("127.0.0.1", f)
        self.assertIn("10.0.2.15", f)
        self.assertIn("10.0.2.2", f)
        self.assertIn("::1", f)
        self.assertNotIn("0.0.0.0", f)

    def test_hostname(self):
        m = d.facts_marks("n", raw(doc(snapper_configs=["pzt-vm-k44"])), self.full())
        self.assertIn("n:hostname-not-checked", m)
        m = d.facts_marks("n", raw(doc()), self.full(hostname="ubuntu"))
        self.assertIn("n:hostname-not-checked", m)

    def test_unit_not_in_wants(self):
        m = d.facts_marks("n", raw(doc(units=["cron.service", "ghost.service"])), self.full())
        self.assertIn("n:units:not-in-wants-dirs=1", m)
        self.assertIn("n:unit-missing:pzt-k44-unit.service", m)

    def test_package_not_installed(self):
        m = d.facts_marks("n", raw(doc(packages=[["adduser", "9"]])), self.full())
        self.assertIn("n:packages:not-in-dpkg=1", m)

    def test_listen_missing(self):
        m = d.facts_marks("n", raw(doc(listening=[["tcp", 22]])), self.full())
        self.assertIn("n:listen-missing:tcp:47044", m)
        self.assertIn("n:listen-missing:udp:47045", m)

    def test_unread_words(self):
        m = d.facts_marks("f", raw(doc(unread=["dpkg_status:io", "fstab"], packages=[],
                                       fstab={"root_entry": False, "root_type": None})), opts())
        self.assertIn("f:unread=dpkg_status:io", m)
        self.assertIn("f:unread=fstab", m)
        self.assertIn("f:packages=none", m)
        self.assertIn("f:fstab=false/null", m)
        self.assertIn("f:shape-ok", m)

    def test_bad_shapes(self):
        self.assertEqual(d.facts_marks("e", b"", opts()), ["e:json=empty"])
        self.assertIn("e:json=bad", d.facts_marks("e", b"{\n", opts()))
        self.assertIn("e:json=bad", d.facts_marks("e", b'{"a":1,"a":2}\n', opts()))
        self.assertIn("e:not-one-line", d.facts_marks("e", raw(doc()) + raw(doc()), opts()))
        x = doc()
        del x["swap"]
        self.assertIn("e:shape-bad=keys", d.facts_marks("e", raw(x), opts()))
        m = d.facts_marks("e", raw(doc(listening=[["tcp", "127.0.0.1", 22]])), opts())
        self.assertIn("e:shape-bad=listening", m)
        m = d.facts_marks("e", raw(doc(units=["b.service", "a.service"])), opts())
        self.assertIn("e:shape-bad=units-order", m)
        m = d.facts_marks("e", raw(doc(unread=["somewhere"])), opts())
        self.assertIn("e:shape-bad=unread", m)
        m = d.facts_marks("e", raw(doc(units=["a b.service"])), opts())
        self.assertIn("e:shape-bad=units", m)
        m = d.facts_marks("e", raw(doc(units=["a\\\\b.service"])), opts())
        self.assertIn("e:has-escape", m)


class Caps(unittest.TestCase):
    def test_expected(self):
        base = doc(units=["a.service", "b.service"], dropped=dict(doc()["dropped"]),
                   refused={"units": 5})
        names = sorted(["a.service", "b.service"] + ["pzt-k44-cap-%04d.service" % i for i in range(1100)])
        new = doc(units=names[:1000], refused={"units": 6},
                  dropped=dict(doc()["dropped"], units=1),
                  over_limit=dict(doc()["over_limit"], units=len(names) - 1000),
                  unread_entries={"units": 1, "snapper_configs": 0})
        m = d.caps_marks(base, new, 1100, "pezate-k44-refused.service", "pzt-k44-bad.notatype")
        for want in ("caps:units-kept=1000", "caps:over-limit-units=102",
                     "caps:over-limit-units=expected", "caps:refused-delta=1",
                     "caps:dropped-delta=1", "caps:unread-entries-delta=1",
                     "caps:refused-name-not-listed", "caps:bad-name-not-listed",
                     "caps:units-sorted-unique"):
            self.assertIn(want, m)

    def test_wrong_count(self):
        base = doc()
        new = doc(over_limit=dict(doc()["over_limit"], units=0))
        m = d.caps_marks(base, new, 1100, "x.service", "y.z")
        self.assertIn("caps:over-limit-units-want=1100", m)

    def test_unusable(self):
        self.assertEqual(d.caps_marks(None, doc(), 1, "a", "b"), ["caps:facts-unusable"])

    def test_load_doc(self):
        with tempfile.NamedTemporaryFile("wb", delete=False) as f:
            f.write(raw(doc()))
        self.addCleanup(os.unlink, f.name)
        self.assertEqual(d.load_doc(f.name)["units"], doc()["units"])


if __name__ == "__main__":
    unittest.main()
