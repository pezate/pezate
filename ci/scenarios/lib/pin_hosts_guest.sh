# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# conf, conf_opt, synth_deb, mark_clean, $OUT and $BASE). Inside a
# disposable test VM only; no outside network is used.
#
# pin-hosts (a08, a09; after prepare with TEST_REPO=synthetic-update,
# before plan): apt repositories served over plain HTTP by
# python3 -m http.server bound to 127.0.0.1 inside the VM, under host
# names that /etc/hosts gives to 127.0.0.1, and `Pin: origin` records
# for them in /etc/apt/preferences.d. Written from apt_preferences(5),
# sources.list(5) and apt-cache(8); what apt does with a port, a user
# part or upper case letters in a URI is recorded, not assumed.
#
# Both modes first move the synthetic repository from file: to HTTP: the
# server on port 80 serves /srv/pezate-hosts, where pezate-test is a
# link to /srv/pezate-test, and the synthetic source's URI becomes
# http://pzt-updates.test/pezate-test/synthetic. So the plan's target
# version comes from a list whose file name starts with a host name (a
# list of a file: source has none, and a Pin: origin record is then
# counted for it). The source pezate was installed from (file:, a flat
# repository) and the old file: lists of the synthetic source stay:
# a list with no host name is not taken for the pin's host.
#
# PIN_HOSTS=installer (a08): the files install_pezate.sh writes, with
# the same text, for the host repo.pezate.test: the source
# /etc/apt/sources.list.d/pezate.sources (dists layout, suite noble,
# component main, amd64, Signed-By /etc/apt/keyrings/pezate.gpg) and the
# pin /etc/apt/preferences.d/pezate ("Package: pezate", origin, 500;
# "Package: *", origin, -1). The repository offers scenario-synth-a 9.0,
# above the target, so the -1 record has something to keep out.
# Markers in after_pin_hosts:
#   ph:server=ready                  the server answers
#   ph:update-rc=<n>                 apt-get update
#   ph:list:<name>                   each list file name of the hosts
#                                    (ls /var/lib/apt/lists)
#   ph:synth-a:candidate=<v>         apt-cache policy scenario-synth-a
#   ph:synth-a:9.0:priority=<n>      the priority apt gives 9.0
#   ph:policy-origin:<host>          each " origin <host>" line of
#                                    apt-cache policy (no package)
#   ph:target-from-http              the candidate's line names
#                                    http://pzt-updates.test
#
# PIN_HOSTS=forms (a09): one repository for each way of writing a host
# in a URI, each offering scenario-synth-<form> 1.0 (never installed),
# each with its own pin file "Package: *", "Pin: origin <host>",
# priority -1, where <host> is the plain lower-case name:
#   port   http://pzt-port.test:8081/port      (a second server on 8081)
#                                              pin pzt-port.test
#   user   http://pztuser@pzt-user.test/user   pin pzt-user.test
#   upper  http://PZT-UPPER.TEST/upper         pin pzt-upper.test
#          (/etc/hosts names both PZT-UPPER.TEST and pzt-upper.test)
# Markers in after_pin_hosts, besides ph:server, ph:update-rc and
# ph:list:<name> (list file names of every pzt-* and PZT-* host):
#   ph:<form>:list=<name>            the InRelease list file of the form
#   ph:<form>:list=none              no such file
#   ph:<form>:priority=<n>           the priority apt gives 1.0 (-1: the
#                                    pin selects the repository)
#   ph:<form>:policy-uri=<text>      the line of apt-cache policy that
#                                    names the repository
#   ph:<form>:policy-origin=<host>   the " origin" line under the
#                                    repository in apt-cache policy with
#                                    no package
# The full outputs are in pin-hosts-*.txt (pin-hosts-lists-types.txt:
# the type and name of each file of apt's lists directory, find -printf
# "%y %f", f a regular file, l a symbolic link). The executor's verdicts on
# the pins are the pins-journal: markers of PIN_MARKS=yes in the phases
# after this one.

PH_SRV=/srv/pezate-hosts
PH_PHASE=after_pin_hosts
PH_KEYRING=/etc/apt/keyrings/pezate-scenario-synthetic.gpg
PH_SYNTH_SRC=/etc/apt/sources.list.d/pezate-test-synthetic.sources

ph_mark() { observe phase "$PH_PHASE" path-present "$1"; }

# ph_serve <unit> <port>: python3 -m http.server on 127.0.0.1:<port>,
# serving $PH_SRV, until the VM is destroyed; wait until it answers.
ph_serve() {
    systemd-run --quiet --unit="$1" python3 -I -m http.server --bind 127.0.0.1 \
        --directory "$PH_SRV" "$2" > /dev/null 2>&1 || infra "cannot start the HTTP server $1"
    i=0
    until python3 -I -c 'import sys, urllib.request; urllib.request.urlopen(sys.argv[1], timeout=2)' \
        "http://127.0.0.1:$2/" > /dev/null 2>&1; do
        i=$((i + 1))
        [ "$i" -lt 30 ] || infra "the HTTP server $1 does not answer"
        sleep 1
    done
}

# ph_repo <dir> <origin> <deb>...: a signed repository in the dists
# layout (suite noble, component main, amd64) at $PH_SRV/<dir>, with the
# key synth_publish made in prepare.
ph_repo() {
    d=$PH_SRV/$1
    o=$2
    shift 2
    rm -rf "$d"
    install -d -m 0755 "$d/pool" "$d/dists/noble/main/binary-amd64"
    cp "$@" "$d/pool/"
    (
        cd "$d"
        apt-ftparchive packages pool > dists/noble/main/binary-amd64/Packages
        apt-ftparchive -o APT::FTPArchive::Release::Origin="$o" \
            -o APT::FTPArchive::Release::Suite=noble \
            -o APT::FTPArchive::Release::Codename=noble \
            -o APT::FTPArchive::Release::Architectures=amd64 \
            -o APT::FTPArchive::Release::Components=main \
            release dists/noble > "$BASE/pin-hosts-release"
    ) || infra "cannot index $d"
    mv "$BASE/pin-hosts-release" "$d/dists/noble/Release" || infra "cannot place the Release of $d"
    GNUPGHOME=$BASE/synth/gnupg gpg --batch --quiet --yes --clearsign \
        -o "$d/dists/noble/InRelease" "$d/dists/noble/Release" || infra "cannot sign $d"
}

# ph_common: the server, the host names and the synthetic source over HTTP.
ph_common() {
    [ -d "$BASE/synth/gnupg" ] || infra "pin-hosts needs TEST_REPO=synthetic-update"
    [ -f "$PH_SYNTH_SRC" ] || infra "no $PH_SYNTH_SRC"
    rm -rf "$PH_SRV"
    install -d -m 0755 "$PH_SRV"
    ln -s /srv/pezate-test "$PH_SRV/pezate-test" || infra "cannot link the synthetic repository"
    printf '127.0.0.1 pzt-updates.test repo.pezate.test pzt-port.test pzt-user.test pzt-upper.test PZT-UPPER.TEST\n' >> /etc/hosts
    ph_serve pezate-scenario-pinhosts 80
    ph_mark ph:server=ready
    sed -i 's|^URIs: file:/srv/pezate-test/synthetic$|URIs: http://pzt-updates.test/pezate-test/synthetic|' "$PH_SYNTH_SRC"
    grep -qx 'URIs: http://pzt-updates.test/pezate-test/synthetic' "$PH_SYNTH_SRC" ||
        infra "cannot move the synthetic source to HTTP"
}

# ph_update: apt-get update; the exit status is recorded, not fatal
# (a form apt refuses is a result).
ph_update() {
    rc=0
    apt-get update > "$OUT/pin-hosts-update.txt" 2>&1 || rc=$?
    ph_mark "ph:update-rc=$rc"
    ls /var/lib/apt/lists > "$OUT/pin-hosts-lists-all.txt" 2>&1 || true
    find /var/lib/apt/lists -maxdepth 1 ! -type d -printf '%y %f\n' 2>/dev/null |
        LC_ALL=C sort > "$OUT/pin-hosts-lists-types.txt" || true
    grep -i -e '^pzt-' -e '^repo\.pezate\.test' "$OUT/pin-hosts-lists-all.txt" \
        > "$OUT/pin-hosts-lists.txt" || true
    while IFS= read -r n; do
        ph_mark "ph:list:$(mark_clean "$n")"
    done < "$OUT/pin-hosts-lists.txt"
    apt-cache policy > "$OUT/pin-hosts-policy-all.txt" 2>&1 || true
}

ph_installer() {
    synth_deb scenario-synth-a 9.0
    ph_repo pezate pezate-scenario-installer "$BASE/synth/scenario-synth-a_9.0_all.deb"
    install -m 0644 "$PH_KEYRING" /etc/apt/keyrings/pezate.gpg || infra "cannot place pezate.gpg"
    # The same text as install_pezate.sh writes (its write_prefs and the
    # source it stages), for host repo.pezate.test.
    printf '%s\n' "# Added by install_pezate.sh: the pezate preview repository." \
        "# Remove this file, /etc/apt/keyrings/pezate.gpg and /etc/apt/preferences.d/pezate to remove it." \
        "Types: deb" "URIs: http://repo.pezate.test/pezate" "Suites: noble" "Components: main" \
        "Architectures: amd64" "Signed-By: /etc/apt/keyrings/pezate.gpg" \
        > /etc/apt/sources.list.d/pezate.sources
    printf '%s\n' "Explanation: Added by install_pezate.sh. From the pezate repository only the" \
        "Explanation: package pezate may be installed; any other package from it is refused." \
        "Package: pezate" "Pin: origin \"repo.pezate.test\"" "Pin-Priority: 500" "" \
        "Explanation: Every other package from the pezate repository." \
        "Package: *" "Pin: origin \"repo.pezate.test\"" "Pin-Priority: -1" \
        > /etc/apt/preferences.d/pezate
    chmod 0644 /etc/apt/sources.list.d/pezate.sources /etc/apt/preferences.d/pezate
    cp /etc/apt/preferences.d/pezate "$OUT/pin-hosts-pezate.pref"
    ph_update
    apt-cache policy scenario-synth-a > "$OUT/pin-hosts-policy-synth-a.txt" 2>&1 || true
    c=$(sed -n 's/^ *Candidate: //p' "$OUT/pin-hosts-policy-synth-a.txt")
    ph_mark "ph:synth-a:candidate=$(mark_clean "${c:-none}")"
    p=$(sed -n 's/^[ *]*9\.0 \(-\{0,1\}[0-9]\{1,5\}\)$/\1/p' "$OUT/pin-hosts-policy-synth-a.txt" | head -n 1)
    ph_mark "ph:synth-a:9.0:priority=${p:-none}"
    grep -q 'http://pzt-updates\.test/pezate-test/synthetic' "$OUT/pin-hosts-policy-synth-a.txt" &&
        ph_mark ph:target-from-http
    sed -n 's/^ *origin \(.*\)$/\1/p' "$OUT/pin-hosts-policy-all.txt" | LC_ALL=C sort -u |
        while IFS= read -r h; do ph_mark "ph:policy-origin:$(mark_clean "$h")"; done
}

ph_forms() {
    ph_serve pezate-scenario-pinhosts-port 8081
    for f in port user upper; do
        synth_deb "scenario-synth-$f" 1.0
        ph_repo "$f" "pezate-scenario-$f" "$BASE/synth/scenario-synth-${f}_1.0_all.deb"
    done
    {
        printf 'Types: deb\nURIs: http://pzt-port.test:8081/port\nSuites: noble\nComponents: main\nArchitectures: amd64\nSigned-By: %s\n\n' "$PH_KEYRING"
        printf 'Types: deb\nURIs: http://pztuser@pzt-user.test/user\nSuites: noble\nComponents: main\nArchitectures: amd64\nSigned-By: %s\n\n' "$PH_KEYRING"
        printf 'Types: deb\nURIs: http://PZT-UPPER.TEST/upper\nSuites: noble\nComponents: main\nArchitectures: amd64\nSigned-By: %s\n' "$PH_KEYRING"
    } > /etc/apt/sources.list.d/pezate-scenario-forms.sources
    for f in port user upper; do
        printf 'Package: *\nPin: origin "pzt-%s.test"\nPin-Priority: -1\n' "$f" \
            > "/etc/apt/preferences.d/pzt-$f"
        chmod 0644 "/etc/apt/preferences.d/pzt-$f"
    done
    cp /etc/apt/sources.list.d/pezate-scenario-forms.sources "$OUT/pin-hosts-forms.sources"
    ph_update
    for f in port user upper; do
        apt-cache policy "scenario-synth-$f" > "$OUT/pin-hosts-policy-$f.txt" 2>&1 || true
        n=$(grep -i "_${f}_dists_noble_InRelease\$" "$OUT/pin-hosts-lists.txt" | head -n 1)
        ph_mark "ph:$f:list=$(mark_clean "${n:-none}")"
        p=$(sed -n 's/^[ *]*1\.0 \(-\{0,1\}[0-9]\{1,5\}\)$/\1/p' "$OUT/pin-hosts-policy-$f.txt" | head -n 1)
        ph_mark "ph:$f:priority=${p:-none}"
        u=$(grep -i -m 1 "/$f noble/main" "$OUT/pin-hosts-policy-$f.txt" | sed 's/^ *//')
        [ -z "$u" ] || ph_mark "ph:$f:policy-uri=$(mark_clean "$u")"
        o=$(grep -A 2 -i -m 1 "/$f noble/main" "$OUT/pin-hosts-policy-all.txt" |
            sed -n 's/^ *origin \(.*\)$/\1/p' | head -n 1)
        ph_mark "ph:$f:policy-origin=$(mark_clean "${o:-none}")"
    done
}

phase_pin_hosts() {
    observe phase "$PH_PHASE" state checked
    ph_common
    case $(conf PIN_HOSTS) in
        installer) ph_installer ;;
        forms) ph_forms ;;
        *) infra "PIN_HOSTS must be installer or forms" ;;
    esac
    observe phase "$PH_PHASE" path-present ph:done
}
