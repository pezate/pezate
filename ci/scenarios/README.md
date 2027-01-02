# Scenario tests

End-to-end tests that run pezate on a disposable virtual machine, the way a
real server would meet it: a package installed a certain way, left at its
defaults or tuned, a fix that succeeds or one that fails and is rolled back.

These tests change packages, take snapshots and reboot. They run **only in
disposable test VMs**. `lib/guest.sh` refuses to do anything unless the
machine carries the test-image marker `/etc/pezate-testvm` and
`systemd-detect-virt` reports a VM. Do not run it on a real server or on your
workstation.

## Layout

```
lib/guest.sh          one phase of a scenario, inside the VM, as root
lib/*_guest.sh        more phases, sourced by guest.sh
lib/observe.py        writes what the guest saw to out/observed.json
lib/verdict.py        on the host: compares observed.json with expect.json
lib/test_verdict.py   unit tests for the verdict
cases/<name>/
  scenario.env        KEY=value settings (read as data, never sourced)
  expect.json         what must be true after each phase
  ubuntu-usn.json     synthetic security notices, given to the collector
  answer.tmpl.json    synthetic model answer, filled in inside the VM
  pezate.toml         synthetic configuration
```

Scenario names list the axes in order:
`<id>-<os>-<how installed>-<how changed>-<target>-<fix>-<result>`,
for example `s02-ub24-os-nginx-default-upgrade-rollback`.

## How a run goes

The VM runner (outside this repository for now) does, for each scenario:

1. Start a throwaway overlay of the image named by `IMAGE`, with no outside
   network.
2. Copy this directory to `/var/tmp/pezate-scenario/` and the pezate packages
   to `/var/tmp/pezate-scenario/dist/`.
3. Run `sh lib/guest.sh <phase> <name>` as root for each phase in order:
   `PHASES` from scenario.env (colon-separated), or by default `prepare`,
   `plan`, `approve`, `run`. Exit status 10 from `run` means: reboot, then
   run `after-reboot`. Packaging scenarios (`k..`) use `prepare:remove`.
   Before its first status read, `after-reboot` waits (at most 90 s) for
   `pezate status` to answer and records `exec-answer-wait:<=5s`, `<=30s`,
   `<=90s` or `timed-out` in its phase (informational; the seconds are in
   `exec-answer-wait-<phase>.txt`).
   `settle` waits a minute and records the state without waiting for an end
   state, for scenarios where pezate must not start (`s47`). With
   `APPROVE=refused`, a refused approval is judged instead of treated as an
   infrastructure error.
   pezate refuses an approval key without a passphrase, so `prepare` makes
   the scenario's key (and the keys `TAMPER=other-key`,
   `SIGNERS_CHANGE=add-key` and `KEEP_OTHER_KEY` make) with a fixed
   passphrase made up for the test (`KEY_PASSPHRASE` in `lib/guest.sh`,
   test data, not a secret). Every approve, rollback and keep that signs
   runs through `sign_tty` (`lib/sign_tty.py`): on a pseudo-terminal, it
   types `y` at each `[y/N]` question and the passphrase at each of
   ssh-keygen's passphrase questions, each only once it is on the screen.
   `KEY_PASSPHRASE=none` in scenario.env makes the key without one
   (`k59`, which checks the refusal and adds the passphrase itself).
   `CONFIG_APPLY=skip` leaves out pezate-config-apply, as on a fresh install
   (`k03`); `SETTLE_CHECK` lists paths `settle` records when present.
   `perms` runs the collector once and records which of `PERM_PATHS` each
   of `PERM_USERS` can read (`k06`).
   `newer-state` raises the executor's state format number, as a rolled-back
   update of pezate itself leaves it (`k08`).
   `TEST_REPO=none` skips the test repository and the target's update, for
   scenarios about pezate itself; they run on the bare OS image (`k01`,
   `k06`).
   `TEST_REPO=synthetic-newdep` builds synthetic packages in the VM and
   serves them from a repository signed with a key made there, so a kind of
   update can be tested on the bare OS image without changing any
   distribution package (`v02`). `synthetic-update` is the same with a
   plain 1.0 to 1.1 update, for scenarios about another step of the plan
   (`v03`); its installed 1.0 is then in no list, only in the dpkg
   status, which pezate shows but does not mark. With
   `SYNTH_FROM=other-repo` the 1.0 is installed from a second signed
   repository, `/srv/pezate-other/synthetic`, which keeps offering it
   and is not official in the scenario configuration, so the upgrade is
   marked for the second stage (marker `synth-from:other-repo` in
   `after_prepare`; `d69-ub24-top-none-plain-approve`, `k16`, `k59`,
   `k61`). `SYNTH_LAYOUT=dists` serves the synthetic repositories in the
   dists layout (suite `synthetic`, component `main`, `binary-amd64`,
   only `Packages.gz` served) instead of flat: pezate measures where a
   version comes from only when a verified official list names the
   package's architecture, which the list of a flat repository does
   not, so `SYNTH_FROM=other-repo` needs it, and `x01` uses it for a
   1.0 found only in the dpkg status (with a flat repository the origin
   is not measured and the upgrade is marked). The type and name of each
   list of `/srv` in apt's lists directory go to `synth-lists.txt`
   (recorded only). `DIST_ASIDE=yes` then puts the source pezate was
   installed from (a `file:` flat repository, whose plain list apt keeps
   as a symbolic link that pezate does not read) aside with its lists,
   since an unread list of a source that is not official makes a version
   found in no list not measured (marker `dist-aside` in
   `after_prepare`; `x01`). `synthetic-conffiles` is that update with configuration files
   that hold a random canary (`p05`). `WATCH_PACKAGES` records more package
   versions; `TARGET_UNIT` may be left out. `UPGRADE=yes` starts from the older .deb given with
   `run-scenario --old-dist` and the `upgrade` phase moves to `dist/`
   (`k09`). The configuration goes in before pezate is installed;
   `CONFIG_AFTER_INSTALL=yes` puts it in after (`k01`).
   `PURGE=yes` (with `PURGE_CHECK`) also purges in the remove phase and
   records `after_purge` (`k01`). `WATCH_PATHS` records paths present after
   each phase, and `MAKE_DIRS` makes directories before pezate is set up
   (`v03`). `allow.file_paths` names directories: a file step may write
   only below one, and never below a place pezate refuses (such as
   `/etc/default` or anything starting with `/etc/pezate`). The planner's own audit log is copied too, as
   `plan-audit.jsonl`, and judged by `plan_audit_in_order`,
   `plan_audit_absent` and `plan_audit_first` (the event that must open it). `EXEC_TEST_RW` (test only, never shipped) lets the executor write the
   given paths through a drop-in placed in the VM, until the file step
   goes through a root helper. The `scan` phase (S88) starts pezate-scan.service once and watches it
   from outside: markers `scan-timer:enabled`, `scan-child-seen`,
   `scan-child-nondumpable`, `scan-memory-under-limit`,
   `scan-tasks-under-limit`, `scan-result:success`; the peaks go to
   `scan-sample.json`. `audit_chains: true` checks the hash chain of
   every captured audit log (executor, collector, planner, auditor) with
   its own code, not pezate's.
4. Copy `/var/tmp/pezate-scenario/out/` back, without following links and
   with a size limit, and destroy the VM.
5. Run `python3 -I lib/verdict.py cases/<name> <copied out dir>`.

Hardening probes (`h..`) repeat a rollback scenario with one setting of a
shipped unit tightened by a test-only drop-in (`UNIT_DROPIN` and
`dropin.conf`). A pass means the unit could be tightened that way; a fail is
a finding about the hardening, not a regression. The shipped unit files are
hashed before the drop-in is added. Other probes record one fact of the
image with a phase of their own instead of a plan: `mountinfo` (h06, the
`/` lines of the executor's mount table), `netprobe` (h07, below), `ip-probe`
(h17, below), `plan-ip-probe` (h18, after `prepare`, below), and the boot
configuration probes h09, h10, h11, h13 and h15 (below). h19 records facts
of a root running from a snapshot after a rollback (below).

### Rollback, rounds and changes while a plan waits

These keys and phases came with the default-subvolume checks (S91)
and the refusals before approval (k11, s92).

- `TEST_REPO=synthetic-unit-broken` builds `scenario-synth-a` with a
  service, `scenario-synth-a.service`, enabled and started by its
  postinst. 1.0 runs until stopped; 1.1, offered by the repository,
  stays up for `SYNTH_UNIT_FAIL_AFTER` seconds (default 20) and then
  exits 1. The plan's own check right after the restart passes and the
  second health check fails, so the plan rolls back (`s91`). Set
  `second_check_after` in the case's `pezate.toml` above that delay.
  - `SYNTH_UNIT_FAIL_AFTER=<seconds>`: how long the 1.1 service stays up.
  - `SYNTH_UNIT_POSTINST=restart`: the postinst restarts the service
    (as many real packages do) instead of starting it, which is a no-op
    while the old one runs. The upgrade alone then starts the broken
    version, so a plan without a unit step still fails its second
    health check (the service is watched as one of an upgraded
    package). Unit actions were refused with `not_implemented` before
    unit steps came, which rolled back at once; the cases that need the plan
    `verifying` first (`TAMPER=set-default`) still use this and no unit
    step. Now a plan's own restart step does the same
    (`s91-ub24-unit-restart-rollback`).
- `SUBVOL_MARKS=yes` adds markers about the default subvolume to every
  recorded phase (`paths_present`). IDs differ from run to run, so
  relations are worked out in the guest; the fixed facts of a fresh
  image (ID 256 and `/@` on form B, `ub24-btrfs`; ID 5 and `/` on form
  A, `ub24-btrfs-top`) are recorded as they are:
  - `step0:recorded` or `step0:none`: whether the executor's audit log
    holds the plan's `snapshot_recorded` event (matched by `plan_hash`)
    with `default_subvol_id` and `default_subvol_path`, then
    `step0:id=<n>`, `step0:path=<p>` and `step0:kind=plain` or
    `step0:kind=snapshot` (a snapper snapshot path);
    `step0:path-hashed` when the event gives the path only as
    `default_subvol_path_hash`;
  - the same from the executor's state, as a cross-check only:
    `step0:state-recorded` or `step0:state-none`, `step0:state-id=<n>`,
    `step0:state-path=<p>`, and, when both are recorded,
    `step0:state-matches-audit` or `step0:state-differs-from-audit`;
  - `step0:matches-root-mount` or `step0:differs-from-root-mount`, against
    `/` in this boot's mount table;
  - `default:same-as-step0` or `default:differs-from-step0`;
    `default:is-rollback-new-default` (the default is the snapshot named
    by the last `rollback_result`'s `new_default`); `root:is-default`
    (`/` is mounted from the default);
  - from the last `pezate-rollback` journal line of the plan:
    `helper:<code>`, `helper:default-before-subvolume` or
    `helper:default-before-snapshot`,
    `helper:default-before-id-matches-step0`,
    `helper:new-default-id-is-default`, and `helper:detail=<detail>` when
    the line has a detail;
  - `helper:exit-status=<n>`: the helper unit's `ExecMainStatus` as
    `systemctl show` gives it, once its main process started (a failed
    oneshot unit stays loaded with it).

  The helper's journal goes to `rollback-helper-<phase>.txt`, the unit's
  properties to `rollback-unit-<phase>.txt` and the markers to
  `subvol-<phase>.txt`.
- `BTRFS_PROGS=remove` removes btrfs-progs in `prepare` (with it only
  the metapackages that pull it in, `ubuntu-server` and
  `ubuntu-server-minimal`, which hold no programs; their other
  dependencies stay installed. Anything else apt would remove is an
  infrastructure error; apt's simulation is kept in
  `btrfs-remove-simulate.txt`) and restarts the executor once, so its
  start-time look finds the program gone. Marker `btrfs-progs-removed` in `after_prepare`.
- The `tamper` phase changes the machine while a plan waits, as `TAMPER`
  says, and records `tamper:<value>` in `after_tamper`: `other-key`
  (approve with a key not in `signers.d`), `expired` (move this VM's
  clock past the expiry), `install-other` (an unrelated package),
  `upgrade-target` (the target upgraded by hand), `narrow-files` (narrow
  `[allow] file_paths`, no restart), `drop-test-rw` (remove the
  `EXEC_TEST_RW` drop-in and restart the executor), `hide-btrfs` (move
  the btrfs program aside after submit, so the root helper finds none;
  the package stays installed, so the package list is unchanged) and
  `apt-pin` (place the case's `apt-pin.pref` in
  `/etc/apt/preferences.d`, see "Pattern pins in apt preferences") and
  `set-default` (wait until the plan is `verifying`, then set the
  default subvolume by hand to a new, empty one; its ID is recorded as
  `default_subvolume` of `after_tamper`) and `boot-link-outside` (wait
  until the plan is `verifying`, then add the symbolic link
  `/boot/pezate-scenario-link` to `/etc/hostname`, for gate 3) and
  `grubenv-repeated-key` (wait until the plan is `verifying`, then
  rewrite the 1024-byte `/boot/grub/grubenv` with its `recordfail`
  lines replaced by two `recordfail=1` lines, the other lines kept; a
  block with only those is made when there is none) and
  `status-while-verifying` (change nothing: wait until the plan is
  `verifying`, then record the warnings of `pezate status --json` as
  `status-warning:<code>` in `after_tamper` and the state right after as
  `tamper-state-after-status:<state>`).
- `SHOW=refused`: the executor is expected to refuse `pezate show` (it
  checks expiry and resolves the update again), so nothing is approved
  or run. The code from `pezate: executor refused: <code>` is recorded
  as `show-refused:<code>` in `after_approve`, with the plan's state.
- With `EXEC_TEST_RW` set, a submit refused with `file_step_needs_helper`
  makes the case **blocked**, not failed: lifting the read-only mount
  does not let the executor's own user write a root-owned directory, so
  such a case cannot reach its point until the file step goes through a
  root helper. `SUBMIT_REFUSED_OK=yes` turns this off for a case that
  expects that refusal. An executor that hands such a plan off instead
  (reason `executor_cannot_write`, cause `file_step_needs_helper`)
  submits it as a hand-off, which a case accepts with `HAND_OFF_OK=yes`
  (`v03`, `s92-ub24-file-step-needs-helper`). `s92-ub24-file-step-helper-gone`
  and `k11-ub24-file-paths-narrowed` accept it too: the hand-off is
  never approvable, so their later change (the drop-in removed, the
  allowed paths narrowed) finds nothing to run; the outcome they were
  written for stays for when pezate can write there itself.
- The `again` phase starts a second round on the same machine, after
  the first plan rolled back and the machine rebooted into the snapshot
  (the default is a snapper snapshot then, not the top level or the
  installer's `@`). It
  records `before_round_2`, runs `pezate resume` (pezate pauses itself
  after a rollback; marker `resumed`), and the next `plan`, `approve`
  and `run` use the plan id `pp-20261122-0002` and record `after_run_2`
  and `after_reboot_2`. It runs once per scenario.
- Before a reboot (`run` exiting 10) the results are copied to
  `/var/log/pezate-scenario-keep`, and `after-reboot` puts them back
  first. `/var/tmp` lies in the root subvolume, so a rollback and
  reboot would take it back to the snapshot; `/var/log` is a subvolume
  of its own in the `ub24-btrfs` image and in `ub24-btrfs-top`
  (`@var-log`, mounted from fstab).
  `KEEP_ACROSS_ROLLBACK=top-level` (h13) is for an image whose
  `/var/log` is not mounted on its own (`ub24-server-inst`): the
  results go to `/var/lib/pezate-scenario-keep`, a nested subvolume of
  the root running then, and after the reboot the top level is mounted
  read-only at `/mnt_vm/top` and the copy with the highest `keep-seq`
  is put back. Where `/var/log` is mounted on its own, the usual place
  is used.
- `UPGRADE_AT=verifying` (with `UPGRADE=yes`): the `upgrade` phase
  first waits until the plan approved with the older pezate is
  `verifying`, so the older executor ran step 0 and the steps and the
  rollback after the failed second check is the newer one's (`k09`
  upgrade-then-rollback: a plan from before the state recorded the
  subvolume stops with `default_not_recorded` when the default is not a
  snapper snapshot; on form A only, since on form B the helper's gate 2
  refuses first).

### Form B and gate 1

Since gate 1 the executor refuses every plan at submit on
form B (`ub24-btrfs`: `/` is mounted from `@`, not the top level) with
`rollback_ineffective_subvol_pinned`, detail `next_update_pins`
(`pezate-exec-host` `bootgate.rs`, `gate1`). In `submit_from` the checks
for `config_stale`, `unit_not_allowed`, the file step's target
(`file_step_needs_helper`), `expired` and `btrfs_not_found` come before
gate 1; `snapshot_not_permitted` comes after it. Cases on form B that
never submit (probes, packaging, the collector) or expect one of the
refusals before gate 1 stay there. Cases that need the plan accepted
moved to form A (`ub24-btrfs-top`, with `SNAPPER_SETUP=create`); their
folder names and IDs are unchanged, and each `scenario.env` says so.

| case | image now | note |
|---|---|---|
| `d65-ub24-transaction-refused`, `d65-ub24-unit-narrowed`, `d65-ub24-unit-stop-reload` | `ub24-btrfs-top` | moved |
| `d67-ub24-unwritable-boot` | `ub24-btrfs-top` | moved |
| `k09-ub24-state-upgrade-v2-v3` | `ub24-btrfs-top` | moved |
| `k09-ub24-upgrade-then-rollback-not-recorded` | `ub24-btrfs-top` | moved: the older executor still accepts on form B, but the newer helper's gate 2 refuses there before `default_not_recorded` |
| `k11-ub24-approve-expired`, `k11-ub24-approve-other-key`, `k11-ub24-file-paths-narrowed`, `k11-ub24-inventory-changed`, `k11-ub24-target-upgraded` | `ub24-btrfs-top` | moved |
| `k12-ub24-snapper-not-allowed` | `ub24-btrfs-top` | moved: gate 1 pre-empted `snapshot_not_permitted` on form B (now a hand-off with cause `snapshot_not_permitted`) |
| `k13-ub24-install-pulls-packagekit` | `ub24-btrfs-top` | moved |
| `s91-ub24-btrfs-missing-at-rollback` | `ub24-btrfs-top` | moved; step 0 records `step0:id=5`, `step0:path=/` |
| `s91-ub24-unit-restart-rollback` | `ub24-btrfs-top` | moved |
| `s92-ub24-file-step-helper-gone`, `v03-ub24-file-step-etc` | `ub24-btrfs-top` | moved |
| `s91-ub24-synthetic-first-rollback` | `ub24-btrfs` | superseded by `s95-ub24-top-first-rollback`; fails as written |
| `s91-ub24-synthetic-second-rollback` | `ub24-btrfs` | superseded by `s95-ub24-top-second-rollback`; fails as written |
| `s91-ub24-synthetic-default-changed` | `ub24-btrfs` | renamed to `s91-ub24-top-default-moved-root-not-default` on form A: the helper's gate 2 stops with `root_not_default` before it can find `default_changed` (the closing side); `default_changed` stays with the pezate-rollback unit tests |
| `c20`, `h06`, `h07` (both), `h08`, `h09`, `h10`, `h11`, `h12`, `k01`, `k06`, `s88` (`ub24-` cases) | `ub24-btrfs` | stay: no plan is submitted (h09 and h10 are about this form on purpose) |
| `f81-ub24-first-fill-midway-no-notices`, `f81-ub24-first-fill-midway-nothing-affected`, `f81-ub24-first-fill-fetch-lock` | `ub24-btrfs` | new on form B: no plan is submitted; the other two `f81` cases submit and are on `ub24-btrfs-top` |
| `d65-ub24-unit-not-allowed`, `k10-ub24-config-changed-executor-stale` | `ub24-btrfs` | stay: the expected refusal comes before gate 1 (or from the planner) |
| `s92-ub24-file-step-needs-helper` | `ub24-btrfs` | stays: now a hand-off; reason `executor_cannot_write` with cause `file_step_needs_helper` is required, and gate 1's reasons and causes on form B are recorded, not required |
| `s91-ub24-btrfs-progs-removed` | `ub24-btrfs` | stays: now a hand-off; `btrfs_not_found` is the cause it requires, and gate 1's causes on form B are recorded, not required |

With hand-offs, `btrfs_not_found`, gate 1's findings and
`snapshot_not_permitted` no longer refuse at submit: the executor
collects every one of them and stores the plan as a hand-off with all
their codes as causes (`hand_off_stored`; see `HAND_OFF_OK`). The order
above still holds for the refusals that remain.

### A dependency missing from the image (k13)

The images have PackageKit installed, so most scenarios would not notice
if pezate's package stopped depending on it. `PRE_REMOVE=<package>`
purges that package in `prepare`, before pezate is installed, so apt has
to pull it in again.

- The VM has no outside network and the image keeps no downloaded `.deb`
  files. Before the purge, the package is rebuilt in the VM from what
  dpkg installed (files, control fields and maintainer scripts,
  unchanged) with the version suffix `+pezaterepack1`, and served from a
  repository signed with a key made in the VM. The suffix makes the
  rebuild apt's only candidate. The rebuild never leaves the VM and is
  not copied to `out/`. Files dpkg lists but the image lacks go to
  `pre-remove-missing-<package>.txt`.
- Packages of the image that depend on it go with it only when the case
  names them in `PRE_REMOVE_ALSO` (comma-separated; k13 allows
  `packagekit-tools`, `software-properties-common`, `ubuntu-server` and
  `ubuntu-server-minimal`). If apt would purge anything else (its
  simulation is kept in `pre-remove-simulate.txt`), the run is an
  infrastructure error. The packages purged with it are listed in
  `pre-remove-also.txt`, are not rebuilt and stay removed: an apt
  preferences file (`pre-remove-preferences.txt`) gives them priority
  -1, and the run stops as an infrastructure error if apt still offers
  one. So when pezate is installed, nothing else on the box wants the
  package, and apt cannot try the unreachable archive for them.
- Recorded as `image`, `before-install` and `after-install`:
  `unit-files-packagekit-*.txt`, `timers-*.txt`, `enabled-units-*.txt`,
  `dpkg-*.txt`, `is-enabled-*.txt` and `pkaction-packagekit*-*.txt`.
  Markers `is-enabled:<unit>:<state>` for `packagekit.service`,
  `packagekit-offline-update.service`, `unattended-upgrades.service`,
  `apt-daily.timer` and `apt-daily-upgrade.timer`, in
  `before_pre_remove`, `after_pre_remove` and `after_install`; markers
  `pre-removed:<package>` and `pre-removed-also:<package>` in
  `after_pre_remove`.
- `RUNNER_HOST_ID_MARKS=yes` (`k01`): in `after_install`, right after
  the install, the root runner's host id file
  `/var/lib/pezate-runner/host_id` from `stat` only (never its content):
  `runner-host-id:present` or `runner-host-id:absent`,
  `runner-host-id:type=<regular|link|other>`,
  `runner-host-id:owner=<user>:<group>`, `runner-host-id:mode=<octal>`,
  `runner-host-id:size=<bytes>`; then the executor's answer is awaited
  (`exec-answer-wait:...`) and the status warnings recorded
  (`status-warning:<code>`, `status-after-install.json`), with
  `status-read:ok` or `status-read:failed`.
- `after_install` (right after the install): `pulled-in:<package>`
  (newly installed, not one of pezate's packages), `upgraded:<package>`,
  `auto-installed:<package>`, `repacked-installed:<package>` (the
  version installed is the rebuild), `still-removed:<package>` and
  `came-back:<package>` (for each package purged with it),
  `new-enabled-own:<unit>` (a unit of
  pezate's packages), `new-enabled-timer:<timer>` and
  `new-enabled-unit:<unit>` (any other), `is-enabled-changed:<unit>`,
  `pkaction-packagekit-differs-from-image`, and `units_active` with
  `packagekit.service` when it runs.
- `after_setup` (after pezate-config-apply): pezate's polkit rules are
  copied as `polkit-rule-<usr|etc>-<name>`, the rules files that name
  PackageKit are listed in `polkit-rules-packagekit.txt` and marked
  `polkit-rule-mentions-packagekit:<path>`, and `unattended-upgrade
  --dry-run --debug` runs once when no process holds the apt and dpkg
  locks (`uu-dry-run.txt`; markers `uu-dry-run-exit:<code>`,
  `packagekitd-running-at-uu-dry-run`, `uu-dry-run-changed-packages`,
  `unattended-upgrade-missing`). These are recorded for review, not
  judged.
- A plan submitted without refusal is marked `submitted` in `after_plan`
  (all scenarios).

### Network health-check probe (h07)

The `netprobe` phase starts a listener on `0.0.0.0` inside the VM
(`python3 -m http.server`, port 18089) and runs the case's `netprobe.py`,
which reports what it can reach as markers in `after_netprobe`:

- `control:...`: as root, outside any sandbox. Everything must work, so
  a refusal inside the sandbox is the sandbox's.
- `sandbox:...`: as one instance of the shipped
  `pezate-healthcheck-net@.service`, whose instance-only drop-in replaces
  `ExecStart` and nothing else; `sandbox-unit:result=success` when that
  instance ended well. The markers are `resolve-localhost:ok`
  (`localhost` through nsswitch), `resolve-localhost:loopback-only`,
  `unix-socket:created` or `unix-socket:<errno>`,
  `connect-<127.0.0.1|localhost|nonlo>:ok` or `...:refused` and
  `...:refused:<errno>`, and `done`.
- `launcher:<profile>:exit=<n>`: the shipped launcher, without any
  drop-in, on an http profile at the listener (`scenario_lo`, must exit
  0) and on a closed port (`scenario_closed`, must exit 1);
  `launcher:<profile>:eafnosupport` when its journal names that error.

The address that is not loopback is the VM's first global IPv4 address,
else one on a dummy link, else one added to `lo` (`nonlo-addr:<nic|dummy|lo-alias>`).
Traffic to a local address goes over `lo` in every case, so what must
refuse it is the IP filter (`IPAddressDeny=any`), not
`RestrictNetworkInterfaces=lo`. Nothing leaves the VM.

### IP filter, resolver stub and credentials probe (h17)

`h17-ub24-top-ipaddress-deny` (`ip-probe`, image `ub24-btrfs-top`, no
pezate installed; it only reads `pezate-fetch.service` from the .deb in
`dist/`) records in `after_ipprobe` what systemd itself does:

- IP filter: a listener as root accepts on `127.0.0.1`, `127.0.0.2`,
  `127.0.0.53` and, on a dummy link `h17` (or `lo` without the dummy
  driver), `192.0.2.10`, `169.254.169.254` and `10.123.0.1`; with IPv6,
  also `::1` and, on the dummy link, `fe80::17` (connected to as
  `fe80::17%h17`), `fd00::10`, `2001:db8::1` and `fd00:ec2::254`. A
  client connects to each from a unit with no IP lines (`none`, the
  control), `IPAddressDeny=any` with `IPAddressAllow=127.0.0.53/32`
  (`denyany`), the fetch unit's own lines (`fetchlist` by
  `systemd-run -p`, `fetchunit` in a unit file) and three drop-ins on
  that unit file (`fetchunit-dropin`, `-add`, `-reset`). Markers
  `ipdeny:<config>:<addr>:<ok|refused>` and `...:err=<name>`, with `:`
  written `_` and `%` written `-` in the address (`__1`,
  `fe80__17-h17`, `2001_db8__1`); summaries `ipdeny:effective`,
  `ipdeny:v6-effective:<yes|no|untested>`,
  `ipdeny:dropin-deny:<added|replaced|unclear>`,
  `ipdeny:dropin-reset:<works|ignored|unclear>`,
  `ipdeny:v6:<listening|listen-failed>` and
  `ipdeny:v6-linklocal:<tested|untested>`.
- Resolver stub: from a unit with the `denyany` lines, then from one
  without IP lines, `dns.py` sends one UDP query for a synthetic name
  `h17-<random hex>.example.invalid` to `127.0.0.53:53` and looks up a
  second one with `getent hosts`, while `resolvectl monitor` runs and
  resolved logs at debug level (put back after). No DNS server is set
  up and the VM has no outside network, so no answer is expected; the
  markers say whether the name reached resolved:
  `dns:restricted-query-reaches-resolver:<yes|no|unclear>`,
  `dns:restricted-nss-reaches-resolver:...`,
  `dns:control-query-reaches-resolver:<yes|no>`, `dns:answer=<rcode or
  error>`, `dns:getent-exit=<n>`, `dns:stats-moved:<yes|no|unknown>`
  and `dns:nsswitch-hosts=<...>`.
- Credentials: a synthetic root 0600 secret made in the VM, given by
  `LoadCredential=` to a `DynamicUser=yes` service (`loadcred:...`) and
  to one with `User=h17cred`, a system user made for the run and
  removed after (`loadcred-fixed:<works|hash-matches|direct-read>:...`,
  `loadcred-fixed:dir-mode=<octal>`,
  `loadcred-fixed:uid-is-user:<yes|no>`). Only the secret's SHA-256 is
  written to `out/`. A `LoadCredential=` whose file does not exist is
  tried as a transient `DynamicUser=yes` run and as a oneshot unit file
  with `User=h17cred` started 4 times, then once more after the file is
  made without `daemon-reload` (`loadcred-missing:...`: exit code,
  `Result`, `ExecMainStatus`, journal tokens, failed starts,
  `start-limit-hit`, `after-file:works`).

Every finding passes. The case fails only when the control cannot
connect to every address that listened (`expect.json` has two outcomes:
`v6-listening`, which also wants the IPv6 addresses, and
`v6-listen-failed`), when the probe leaves its IPv6 addresses, user,
missing-credential unit or file behind, or when it does not reach
`ipdeny:done`. The full list of markers is above `phase_ip_probe` in
`lib/guest.sh`.

### Installed planner unit's IP limits (h18)

`h18-ub24-top-plan-unit-ip-limits` (`prepare:plan-ip-probe`, image
`ub24-btrfs-top`, pezate installed, no test repository) records in
`after_planip` how systemd applies the network lines of the installed
`pezated-plan.service`, without a drop-in:
`systemctl show` of `IPAddressDeny=`, `IPAddressAllow=`,
`RestrictAddressFamilies=` and `DropInPaths=` (raw in
`planip-show.txt`), compared with the lines of the unit in the .deb, the
symbolic names expanded as systemd.resource-control(5) lists them
(`planip:deny-has:<prefix>`, `planip:deny-covers:<prefix>`,
`planip:deny-matches-deb:<exact|covered|differs>`,
`planip:allow-is-resolver-only:<yes|no>`, `planip:dropins-own=<none|...>`).
Then, with h17's addresses and listener, a client connects from a
transient unit given the show values (`planip:<addr>:<ok|refused>`) and
from a unit file with the shipped lines (`planip:unitcopy:<addr>:...`).
It passes when the list is the shipped one, only `127.0.0.53` is
allowed, and `127.0.0.53`, `192.0.2.10` and `2001:db8::1` connect while
loopback, metadata (`169.254.169.254`, `fd00:ec2::254`) and private
(`10.123.0.1`, `fd00::10`) addresses are refused. A listener that
cannot listen, or a control without IP lines that cannot connect, is an
infrastructure error. The client also tries `fe80:1::17` on the dummy
link, a link-local address outside `fe80::/64` (the name `link-local`
covers only that prefix, `fe80::/10` covers it):
`planip:linklocal-outside-64:<ok|refused>`.

Then the API key: `planip:aid-mode=` (`/etc/pezate/ai.d`) and
`planip:loadcred=` (`systemctl show -p LoadCredential`). When the unit
has `LoadCredential=`, it is started 3 times without the key file
(`planip:nokey:result=`, `planip:nokey:condition=<ConditionResult>`,
`planip:nokey:credential-error:<yes|no>`,
`planip:nokey:start-limit-hit:<yes|no>`, journal in
`planip-nokey-journal.txt`), then once with a synthetic key made in the
VM, root:root 0600 (`planip:withkey:credential-error:<yes|no>`,
`planip:withkey:cred-file:<seen|not-seen>`,
`planip:withkey:secret-in-show:<no|yes>`,
`planip:withkey:secret-in-journal:<no|yes>`); the key file is removed
afterwards. The unit's `ConditionPathExists=` on the key file skips
the starts without it (`condition=no`, `result=success`, no credential
error); a unit with `LoadCredential=` alone failed them with status 243
(`credential-error:yes`), which the expectation still accepts. Only the
credential setup counts: the planner may still fail
for want of a model backend. `expect.json` has two outcomes:
`deny-fe80-10-with-key-credential` (the deny list has `fe80::/10`,
`fe80:1::17` is refused, `/etc/pezate/ai.d` is `700:root:root`, the
unit loads `/etc/pezate/ai.d/api-key` and has no credential error once
the key is there) and `deny-fe80-64` (no `fe80::/10`: `fe80:1::17` is a
finding, and the key probe, if the unit has `LoadCredential=`, must
only not leak the key nor fail its credential setup). The full list of
markers is above `phase_plan_ip_probe` in `lib/guest.sh`.

### Unit steps, HTTPS checks and starts that cannot write

Unit steps (restart, reload, stop) run through systemd. These
keys and phases came with them.

- `SCENARIO_UNITS=<unit>:<unit>`: unit files of the case
  (`scenario-*.service`, shipped by no package) are put in
  `/etc/systemd/system` in `prepare`; those in `SCENARIO_UNITS_START` are
  started there and must be active.
- `WATCH_UNITS=<unit>:<unit>` records each unit's ActiveState in every
  recorded phase as `unit-state:<unit>=<state>` (and `units_active`);
  `WATCH_JOBS=yes` records systemd's job queue as `job:<unit>:<type>`
  (`jobs-<phase>.txt`); `AUDIT_COUNT=<kind>:<kind>` records how often each
  event kind is in the executor's audit log, as
  `audit-count:<kind>=<n>`.
- `TAMPER=narrow-units` narrows `[allow] units` to none after the plan
  was made, without a restart or pezate-config-apply (the polkit rules
  still allow the unit): the run must be refused with `unit_not_allowed`
  (`d65-ub24-unit-narrowed`). A unit outside the list from the start is
  refused by the planner (`plan_refused`, `unit_not_allowed`;
  `d65-ub24-unit-not-allowed`).
- `TAMPER=pending-job` queues a start of `PENDING_JOB_UNIT` without
  waiting; with a long `ExecStartPre=` the job stays queued while the
  plan runs. A step whose transaction would cancel it (a restart of a
  unit with `Conflicts=` on it) must end `transaction_refused` and leave
  the job queued (`d65-ub24-transaction-refused`, with `[rollback] mode =
  "manual"` so nothing rolls back).
- Four ways a unit step's job can end other than `done`, each with
  `[rollback] mode = "manual"` so that the unit and the job queue are
  seen as the step left them (`needs_attention`,
  `rollback_manual_required`, and the code as `failure` of the
  `state_changed` event):
  - `unit_alias`: the plan names a second name of a unit (a symbolic
    link, made by `UNIT_MARK_SETUP=alias`) that `[allow] units` lists.
    No job is queued and the unit is never stopped
    (`d65-ub24-top-unit-alias-restart`).
  - `job_failed`: the unit's `ExecReload=` exits 1, so systemd removes
    the reload job with the result `failed`
    (`d65-ub24-top-unit-reload-job-failed`).
  - `deadline_exceeded`: the unit's `ExecStop=` sleeps longer than the
    executor's 90 s limit for one unit step. The stop job is still
    queued afterwards and the unit is `deactivating`
    (`d65-ub24-top-unit-stop-deadline`).
  - `owner_changed`: systemd re-executes itself while the reload job
    runs (`d65-ub24-top-unit-reload-owner-changed`, the `reexec` phase).
- The `reexec` phase (between `approve` and `run`) waits until the
  plan's step has queued a job for `REEXEC_WAIT_UNIT`, reads which
  unique name owns `org.freedesktop.systemd1` on the system bus, runs
  `systemctl daemon-reexec` and reads the owner again. Markers in
  `after_reexec`: `reexec:job-seen:<type>`, `reexec:done`,
  `reexec:owner-changed`, `reexec:owner-same` or `reexec:owner-unread`,
  `reexec:job-kept:<type>` or `reexec:job-gone`, and `event:<kind>`
  (`jobs-before-reexec.txt`, `jobs-after-reexec.txt`, `reexec.txt`).
- The `unwritable` phase (between `approve` and `run`) waits until the
  plan's restart of `UNWRITABLE_WAIT_UNIT` is under way, makes the
  executor's state directory immutable (`chattr +i`), kills the executor
  and waits until systemd gives up restarting it. Markers in
  `after_unwritable`: `exec:active=<state>`, `exec:result=<result>`,
  `exec:last-exit=<n>`, `exec:exit-14-count=<n>`, `exec:exit-14-repeated`,
  `exec:said:state_write_failed`, `rollback-helper:not-started`,
  `state-file:unchanged` and `event:<kind>`. It then makes the directory
  writable and starts the executor, which rolls the interrupted plan
  back (`d67-ub24-unwritable-boot`).
- The `tlsprobe` phase (h07 https) makes a CA and a server certificate
  for `scenario.pezate.test` in the VM with the openssl program, starts
  the case's `tlsserver.py` on `127.0.0.1:18443` and runs the shipped
  launcher, without any drop-in, on HTTPS profiles: `server_name` with a
  `ca_file` (0644, 0600, outside `/etc/pezate/healthcheck.d/`), a wrong
  `server_name`, a pin of the server's key and a pin of another key.
  Markers `launcher:<profile>:exit=<n>` and, from its journal,
  `launcher:<profile>:passed`, `...:failed:<code>` or
  `...:refused:<code>`. Then each `pezate-tls-<variant>.toml` of the case
  goes in as the configuration and pezate-config-apply runs on it:
  `config-apply:<variant>:exit=<n>` and
  `config-apply:<variant>:refused:<code>[:<detail>]`. The case's own
  configuration goes back afterwards. The keys never leave the VM.
- The `loadunit` phase (h08) calls systemd's `LoadUnit` as `pezate-exec`
  on a stopped unit, a never-loaded one and a name with no file, and
  records whether systemd's `NInstalledJobs` moved and what the unit
  says after: `loadunit:<label>:call=ok`, `...:load-state=<s>`,
  `...:active-state=<s>`, `...:job=none`, `...:no-job-listed`,
  `...:no-new-job`, `...:tries=<n>`; `control:new-job` for a start of a
  oneshot unit, which must move the count.

### Protected-stop units (k17)

A stop of a unit on the closed list
`pezate_unit_policy::PROTECTED_STOP_UNITS` (remote and console entry,
the network, the firewall, cloud agents, pezate and what it stands on)
is refused as `stop_of_protected_unit`, even when `[allow] units` lists
it: by the planner's check, by the executor at V1 and V2, and by its
last guard before systemd. Restart and reload of those units are not
refused for it. Names are compared without regard to ASCII case, and
`name@*.type` matches the template and every instance.

- After a refused submit (`SUBMIT_REFUSED_OK=yes`), `WATCH_UNITS` is
  recorded in `after_plan` too, so a case can show that the unit the
  plan named is as it was.
- After every refused submit, `after_plan<SUF>` records the fixed lines
  the planner printed for the executor's refusal (`pezated-plan`
  prints `pezate-render` `submit_refusal`), each matched as a whole line
  of its journal: `planner-said:refusal-read` (the journal was read),
  `planner-said:rolled-back-refusal` and `:rolled-back-fix` (the
  rolled-back host's two lines, the second right after the first),
  `planner-said:boot-config-refusal:<code>` and
  `:boot-config-not-supported` (the general gate-1 lines),
  `planner-said:boot-outside-refusal` and `:boot-outside-fix`,
  `planner-said:new-package-refusal`,
  `planner-said:unknown-refusal:<code>|code-not-shown`, and always
  `planner-said:queue-full-line=present|absent` (the planner's fixed
  line for `too_many_pending`, in pezate(1) PLANNER MESSAGES). The full
  list and the texts are above `record_refusal_lines` in `lib/guest.sh`.
- A procedure that passes every check of V1 but that pezate cannot roll
  back (a file outside the snapshot, a boot part, a package not
  installed yet, a boot configuration a rollback does not take effect
  on, the `btrfs` program or snapper's permission missing) is not
  refused at submit: the executor stores it as a hand-off, for a person
  to run by hand, and logs `hand_off_stored` (`reasons`, `causes`,
  `outside_scope_count`, `new_packages_count`; no `plan_refused`, no
  `plan_accepted`). The planner exits 0, logs `plan_stored_for_hand_off`
  (`plan_id`, `reasons`) instead of `plan_submitted` or `submit_failed`,
  and prints one fixed line, not the refusal lines. `pezate show` and
  `pezate approve` refuse a hand-off with `hand_off_not_approvable` and
  exit 3 (any other refusal exits 1); `pezate show` also prints on
  standard output the stage, the reasons with their fixes, and the
  commands to see it and write it out (markers `show-hand-off:*`,
  listed above `record_hand_off_marks` in `lib/guest.sh`; every
  hand-off case requires `rc=3`, `stage`, `title`, `id=match`, `why`,
  `reason=<code>` for each reason, `view-command`, `fetch-command` and
  `last=fetch-command`, and `fix` where a cause has a fix).
  `HAND_OFF_OK=yes` accepts this outcome of a submit step (it does not
  require it: a round that submits goes on as usual); without it a
  hand-off is a failure (`the plan was stored as a hand-off`). On this
  path `after_plan<SUF>` records `hand-off:stored`,
  `hand-off:reason=<code>` for each reason of the planner's event,
  `hand-off:cause=<code>` for each cause of the executor's
  `hand_off_stored` events added during the step,
  `hand-off:exec-event=<n>` (how many), `planner-said:hand-off-stored`
  (the planner's fixed line with this round's plan id, as a whole line
  of its journal) and `show-refused:<code>` (one `pezate show <id>`;
  `shown` when it succeeded, `none` without a refusal line), with the
  `planner-said:` refusal markers above (`planner-said:refusal-read`
  alone when none was printed), the `WATCH_UNITS`/`AUDIT_COUNT`,
  rolled-back and protection markers; approve and run then do nothing.
  The full list is above `record_hand_off_marks` in `lib/guest.sh`.
- The `polkit-stop-probe` phase (after `prepare`) asks polkit, as root,
  whether a process of `pezate-exec` is authorized for
  `org.freedesktop.systemd1.manage-units` with the details `unit` and
  `verb`; nothing is stopped. Markers
  `polkit-stop:<label>:authorized|refused|error|bad-reply`; the full
  list is above `k17_check` in `lib/guest.sh`.
- A plan made by hand and given to the executor without the planner
  (to see V1 refuse it on its own) is not possible here: no phase talks
  to the executor's socket. V1 and V2 are covered by the unit tests of
  `pezate-exec` (`tests/protected_stop.rs`) and `pezated-exec`
  (`config_tests.rs`, `dbus_unit_tests.rs`).

| case | expected now |
|---|---|
| `k17-ub24-top-stop-ssh-refused` | the answer stops `ssh.service` (allowed): `plan_refused` with `stop_of_protected_unit` at step 2, nothing submitted, `ssh.service` still active |
| `k17-ub24-top-stop-protected-upper` | `SSH.service`: the same code (case does not count), not `unit_not_allowed` |
| `k17-ub24-top-stop-protected-nosuffix` | `ssh`: refused when read, `bad_unit_name` (a plan's unit names carry their suffix), before the protected list |
| `k17-ub24-top-stop-protected-getty` | `getty@tty1.service` (allowed): `stop_of_protected_unit` |
| `k17-ub24-top-stop-protected-autovt` | `autovt@tty2.service` (allowed; the alias of `getty@`): `stop_of_protected_unit` |
| `k17-ub24-top-stop-allowed-unit` | a stop of an ordinary allowed unit and a reload of `ssh.service`: `done`, the unit stopped, `ssh.service` active |
| `k17-ub24-top-polkit-stop-ssh` | the generated rules refuse a stop of `ssh.service` and `getty@tty1.service` although allowed, and authorize a restart and reload of `ssh.service`: fails until the rules carry the list (a finding for the packaging) |
| `p06-ub24-top-stop-pezate-hold-refused` | `pezate-hold@scenario-synth-a.service` (an instance of the hold helper; `[allow] units` empty, since pezate's units can never be in it): `stop_of_protected_unit` at step 2, nothing submitted, pezate's timers and `pezate-notify.path` still active; then `config-tamper` (`CONFIG_TAMPER=allow-units`) with that name in `allow.units`: `pezate-config-apply` exits 4, `config_invalid` (`unit_refused`, `allow.units`) |
| `p06-ub24-top-stop-pezate-fetch-timer-refused` | `pezate-fetch.timer`: the same; the timer still active |
| `p06-ub24-top-stop-pezate-notify-path-refused` | `pezate-notify.path`: the same; the path unit still active |

### Transient units as pezate-exec (k20)

The fixed polkit rules (`packaging/polkit-1/pezate-fixed.rules`) let
`pezate-exec` start `pezate-rollback@<plan id>.service`. With
`EXEC_TRANSIENT_PROBE=yes`, the end of `prepare` checks that this does
not also let it make a transient unit under such a name
(`StartTransientUnit`, through `systemd-run --no-ask-password`, under a
timeout), which would run a command of its choice. Each try runs
`/bin/true` with `RemainAfterExit=yes` and is stopped and reset as root
afterwards. Markers `transient-probe:<kind>:created|refused|timeout`,
`:reason=fragment|access-denied|interactive-auth|other`,
`:transient=yes|no`, `:started=yes|no` and `:after-cleanup=<state>`;
the kinds and the full list are above `transient_try` in
`lib/guest.sh`.

| case | expected now |
|---|---|
| `k20-ub24-top-exec-transient-unit` | as `pezate-exec`, `pezate-rollback@pp-probe-0001.service` and the same with `User=root` are refused and not transient, and never started; the control `pezate-probe-0003.service` is refused with access denied; as root, the same rollback name is recorded only. A `created` for a rollback name is a finding for the product (the rule must refuse transient units) |

### Objects planted at the host id files (k22)

On a first install the postinst writes the root runner's host id to
`/var/lib/pezate-runner/host_id`, and on a later configure with the
executor's state present it copies the id from the executor's
`/run/pezate-exec/host_id`. These cases put synthetic objects at those
paths and check that the package neither follows a link nor waits on a
FIFO there, and that the executor then warns. The canaries live in
`/var/lib/pezate-scenario-canary/`.

- `HOST_ID_PLANT=link|fifo`: before the install, a symbolic link to the
  canary file `target` (root:root 0644, `canary`) or a FIFO at the
  runner's file (its directory made root:root 0755 if missing). Markers
  `planted:<kind>` in `after_prepare`; `planted-after:<kind>` and, for
  the link, `canary:unchanged|changed` (owner, mode, size and sha256) in
  `after_install`.
- `INSTALL_TIMEOUT=<seconds>`: the install through the signed repository
  runs under `timeout(1)`; `install:finished` or `install:timed-out` in
  `after_install` (a timeout fails the run).
- Phase `host-id-run`, `HOST_ID_RUN=link|fifo`: after `prepare`, the
  runner's file is removed and the executor's run file replaced with a
  symbolic link (owned by `pezate-exec`) to a canary holding a fixed
  well-formed id, or a FIFO, then `dpkg-reconfigure pezate` runs under a
  120 s timeout. Markers in `after_host_id_run`: `planted-run:<kind>`,
  `reconfigure:finished|timed-out`, `reconfigure-exit=<n>`,
  `guidance-line:seen|not-seen`, `guidance-lines=<n>`,
  `runner-host-id:absent|present`, `canary-id:not-copied|copied`.

| case | expected now |
|---|---|
| `k22-ub24-host-id-planted-link` | the install finishes; the link is left as it was (the postinst does not touch an existing path), the canary unchanged; the executor warns `runner_host_id_untrusted`, and its `daemon_start` names the reason `runner_host_id_link` |
| `k22-ub24-host-id-planted-fifo` | the install finishes without waiting on the FIFO, which is left; the executor warns `runner_host_id_untrusted`, reason `runner_host_id_not_file` |
| `k22-ub24-host-id-run-link` | `dpkg-reconfigure` exits 0, the runner's file is not written and the canary id not copied, and the postinst prints its one guidance line |
| `k22-ub24-host-id-run-fifo` | the same with a FIFO; the reconfigure does not wait on it |

### Removal and the executor's busy marker (k23)

Before a removal the package's prerm reads the executor's busy marker,
`/var/lib/pezate-exec/busy`, with plain shell (packaging/deb/prerm,
packaging/README "Removal and purge"). While the executor is active, a
marker that says busy, or no marker beside a state file, refuses the
removal; with the executor stopped the removal goes on and the prerm
says a procedure may have been left in the middle. Every configure
removes the marker; the executor writes it again at its next state
write or start.

- Phase `remove-marker`, `REMOVE_MARKER=idle|reconfigure|busy-stopped`:
  after `prepare`, `apt-get remove` under a 300 s timeout. `reconfigure`
  first runs `dpkg-reconfigure pezate` (120 s timeout), the same
  configure an upgrade runs, which removes the marker and leaves the
  executor running; a refused removal is followed by a restart of the
  executor, a wait of at most 90 s for the marker and a second removal.
  `busy-stopped` stops the executor and then writes the marker itself
  with the executor's line for a running procedure (`busy running`,
  owned by `pezate-exec`, mode 0644, after the state file), so no plan
  has to be held in the middle. Markers in `remove_marker` (the list is
  above `phase_remove_marker` in `lib/guest.sh`):
  `marker-before-remove:<word>|absent|other`,
  `exec-active-before-remove:yes|no`, `remove-1:exit=<n>`,
  `remove-1:done|refused`, `remove-guidance:seen|not-seen` (the
  refusal line), `remove-stopped-line:seen|not-seen`,
  `remove-answer:<answer>`, `pezate-installed:yes|no`; for
  `reconfigure` also `reconfigure-exit=<n>`, `exec-restart-exit=<n>`,
  `marker-after-restart:<word>|absent` and `remove-2:exit=<n>`. The
  removal output is kept in `remove-marker-1.txt` and `-2.txt`.

| case | expected now |
|---|---|
| `k23-ub24-remove-while-idle` | the marker says `idle`; the removal exits 0 and the prerm prints none of its marker lines |
| `k23-ub24-remove-right-after-upgrade` | after the reconfigure the marker is absent beside the state file; the removal is refused (non-zero) with one line `pezate: not removing: the executor's marker says: unknown marker_missing. See: pezate status. ...` and pezate stays installed; after the restart the marker says `idle` and the second removal exits 0 |
| `k23-ub24-remove-busy-executor-stopped` | with the executor stopped and the marker `busy running`, the removal exits 0 and the prerm prints `pezate: the executor is stopped and its marker says: busy running; a procedure may have been left in the middle. See: pezate status` |

### A root running from a snapshot (h19)

After one rollback on form A (`ub24-btrfs-top`), `/` is mounted from a
snapper snapshot (`/.snapshots/<n>/snapshot`) while GRUB still reads the
top level's `/boot/grub/grub.cfg`. `SNAPSHOT_ROOT_PROBE=yes` records, in
`after_reboot`, what a one-shot root unit could see from there. Transient
units (as root, `PrivateMounts=yes`, `TemporaryFileSystem=` at
`/run/pezate-probe`, a time limit) run
`mount -o ro,subvolid=5,nosuid,nodev,noexec` on the block device of `/`:
without `PrivateDevices=` (baseline), with `DevicePolicy=closed` and
`DeviceAllow=<device> r` on the host's `/dev`, the same with
`DeviceAllow=block-<class> r` (systemd.resource-control(5): `<class>` is
the name of the device's major in the "Block devices:" part of
`/proc/devices`; `:skipped` if it is unknown) and with another block
class only (expected to fail), with `PrivateDevices=yes` and
`DeviceAllow=<device> r`, `rw`, or `r` with the node bound in
(`BindReadOnlyPaths=`), and with `PrivateDevices=yes` alone (the control).
The unit only runs stat(1) and test(1) on the top level and unmounts it.
Afterwards the host's mount table is checked for a new mount of the top
level. Also recorded: the ESP's `umask`/`fmask`/`dmask`,
`btrfs subvolume get-default /` as root and as `nobody`, whether
`pezate-exec` (or `nobody`) can read a unit's `InvocationID` with
`busctl get-property`, whether `/lib/modules/$(uname -r)` is on the
snapshot root, what is mounted at `/.snapshots`, and the kernel and
initrd names and sizes in the top level's `/boot` against the running
root's `/boot` (`probe-boot-trees.txt`), the major number and block
class of the device of `/` (`probe-proc-devices.txt`) and the kind of
disk seen from its name (`vd*`, `sd*`, `nvme*`). The `-scsi` and `-nvme`
cases attach the disk as virtio-scsi or NVMe (`VM_DISK_BUS=virtio-scsi|nvme` in
`scenario.env`), as clouds do, to see whether the class form works for
those disks too. Markers start with `probe:`; the full list is above
`record_snapshot_root_probe` in `lib/guest.sh`, raw outputs are
`probe-*.txt`.

| case | expected now |
|---|---|
| `h19-ub24-top-snapshot-root-probe` | the rollback flow of `s95-ub24-top-first-rollback`; in `after_reboot`, `probe:root-is-snapshot` and one marker from each probe. The facts are recorded, not judged |
| `h19-ub24-top-snapshot-root-probe-scsi` | as `h19-ub24-top-snapshot-root-probe`, with `VM_DISK_BUS=virtio-scsi` (`/dev/sd*`); also `probe:dev-class=*` |
| `h19-ub24-top-snapshot-root-probe-nvme` | as `h19-ub24-top-snapshot-root-probe`, with `VM_DISK_BUS=nvme` (`/dev/nvme*`); also `probe:dev-class=*` |

### The hold helper's unit and apt-mark (h20)

`pezate-hold@<plan id>.service` runs `/usr/bin/apt-mark hold|unhold` for
the hold steps of an approved plan. The executor of this version still
refuses hold steps, so the phase `hold-probe` (in
`lib/hold_probe_guest.sh`) starts the shipped unit as root with
`systemctl start`, as the executor would through its polkit rule, after
writing the helper's input exactly as the helper reads it: a canonical
procedure (a snapshot step and one hold or unhold step), a stage-1
record over its hash signed with the approver key made in the VM, and
the plan's snapshot made by `pezate-exec` with snapper. No check of the
helper is changed. `/var/lib/pezate-runner` gets a subvolume of its own
first (the copies of the approvals used must not be on `/`). Steps: a
hold, its release, the same call with dpkg's `lock-frontend` or `lock`
held by another process, and with the `apt-mark` or `dpkg` process
stopped from outside so the helper's time limit is reached; then a copy
of the unit with only `ExecStart=` replaced shows apt-mark's own exit
status and output under the same sandbox. Before and after each step the
files under `/var/lib/dpkg`, `/var/lib/apt`, `/var/cache/apt`,
`/var/log/apt`, `/var/log/dpkg.log` and the helper's directories are
listed (`hold-tree-*.txt`). Markers are listed at the top of the lib
file.

| case | expected now |
|---|---|
| `h20-ub24-top-hold-unit-sandbox` | the four helper directories as `tmpfiles.d/pezate.conf` makes them; hold and release `done` (exit 0) with `held` and `released`, the result file 0640 root:pezate-exec, `held.json` and the copy 0600 root:root; `/var/lib/dpkg/status` stays 0644 root:root after every step; with `lock-frontend` or `lock` held by another process (a POSIX write lock, `fcntl(2)` `F_SETLK`, not apt itself) the helper ends `dpkg_busy` (exit 22, the lock file as the detail, the journal action `apt or dpkg is running; run this plan again when it has finished`) before any `apt-mark` call, with no copy of the approval left and the record and the status untouched, and the same unit started again once the lock is released ends `done`; a stopped `apt-mark` or `dpkg` ends `apt_mark_timeout` (exit 72); no `apt-mark` or `dpkg` process is left once the unit has ended. Which files change, what a BSD `flock(2)` lock on `lock-frontend` gives (`flockfront`) and the sandbox facts are recorded |

### Boot configuration probes (h09, h10, h11, h13, h15)

The ub24-btrfs image names the root subvolume nowhere: its fstab has no
`subvol=` for `/`, and the image turns the line of grub's `10_linux`
that adds `rootflags=subvol=...` into a no-op, so the default subvolume
decides what boots. These probes record what happens when that is not
so, and what the sandboxes can read. h09 and h10 do not use pezate.

- h09 (`pin:pin-rollback`): puts the `10_linux` line and `subvol=@` in
  fstab back, reboots, rolls back with snapper and reboots again.
- h10 (`grub-rollback:grub-regen:grub-rollback-again`): rolls back with
  snapper on the image's form and reboots (the snapshot must boot),
  puts the `10_linux` line back and runs `update-grub` from the
  rolled-back snapshot, then rolls back a second time and reboots.
  Markers `<cmdline|grubcfg>:rootflags-kind=<none|snapshot|plain|subvolid>`
  and `...:rootflags-is-mounted-root` say whether `rootflags=` names the
  `/` mounted now; `mount:same-as-rb1-root` after the second reboot
  says the first snapshot booted again. Either outcome passes: pinned
  (`rootflags` added, second rollback ineffective) or not pinned.
- h11 (`prepare:bootprobe`): the case's `bootprobe.sh` reports
  `<name>:<readable|unreadable|not-found>` for `/proc/cmdline`,
  `/proc/self/mountinfo`, `/etc/fstab`, `/etc/default/grub`,
  `/etc/os-release`, `/boot/grub/grub.cfg`, `/boot/grub/grubenv`, the
  ESP's `EFI/ubuntu/grub.cfg` and efivars `LoaderInfo-*`, as root
  (`host:`), as `pezate-exec` (`user:`), in a copy of
  `pezated-exec.service` (`exec:`; the copy's sandbox properties must
  equal the shipped unit's) and in one instance of
  `pezate-rollback@.service` whose drop-in replaces `ExecStart` and its
  output (`helper:`). It repeats with a test-only GRUB password
  (`...-pw:`, `grubcfg-mode:<mode>:<owner>`), then removes it. The
  ESP's mount options, modes and its small `grub.cfg` are copied to
  `esp-*.txt`. Required: the executor reads `/proc/cmdline`,
  `/proc/self/mountinfo`, fstab, `/etc/default/grub` and
  `/etc/os-release`; the helper reads `/proc/self/mountinfo`. The rest
  is recorded for review.
- h13 (`forma-rollback:forma-kernel:forma-rollback-again`, image
  `ub24-btrfs-top`): form A, as the stock installer makes it (`/` is
  the top level, subvolid 5, and the default; `/boot` in the same
  btrfs). It makes the snapper root configuration if the image has
  none, rolls back and reboots (the snapshot copy should boot), then
  installs the image's second real kernel, left uninstalled in
  `/var/cache/pezate-testvm/kernel-repo/` (checked against its
  `MANIFEST`; without it the case is blocked), with `dpkg -i`, so its
  maintainer scripts run `update-initramfs` and `update-grub` inside
  the copy, and reboots. It then rolls back once more and reboots. The
  top level is mounted read-only at `/mnt_vm/top` to compare its
  `/boot/grub/grub.cfg` with the copy's (`grubcfg:root-same-as-top`,
  `<rootcfg|topcfg>:has-new-kernel`, `...:first-kernel=<old|new>`,
  `cmdline:matches-<rootcfg|topcfg>-line`, `grub-read:<...>`); the ESP
  is only read (`esp:prefix=...`, `esp:grubcfg-same-as-start`). In the
  copy `/.snapshots` is an empty directory, so before the second
  rollback the case records `snapper-list:<ok|fails>` and
  `snapshots-dir:<subvolume|plain-dir>` and mounts the top level's
  `.snapshots` there. Named outcomes: `outcome:<old|new>-kernel-booted`,
  `outcome:modules-<present|missing>`, `outcome:grub-read-<...>` and
  `outcome:second-rollback-<effective|ineffective|unexpected>`. Any of
  them passes (fact finding) once every phase's `facts:done` is
  recorded.
- h15 (`esp-probe`, image `ub24-btrfs-top`, no pezate): the VM's
  firmware variables are a fresh copy for each run (kept across the
  reboots of that run), so there is no Ubuntu boot entry and the
  firmware starts the removable path `EFI/BOOT/BOOTX64.EFI` (shim),
  which loads `EFI/BOOT/grubx64.efi`. Gate 2's fallback rule
  (`pezate-rollback` `boot.rs` `read_esp`) assumes that this GRUB reads
  `EFI/ubuntu/grub.cfg`. The phase records the boot entries
  (`efibootmgr -v`; `boot:via-efi-boot-fallback` when `BootCurrent` is
  the firmware's `auto_created_boot_option` or the removable path and no
  entry names `\EFI\ubuntu`, otherwise `boot:via-entry-<label>`),
  whether `EFI/BOOT/fbx64.efi` is there (`esp:no-fbx64`; with it shim
  would make boot entries itself), copies `/boot/grub` to
  `/boot/grub-pezate-probe` with `pezate_probe=esp-ubuntu` added to every
  `linux` line, changes only the prefix line of `EFI/ubuntu/grub.cfg` to
  that copy (the original kept in `/root`, SHA-256 before and after in
  the results) and reboots. After the reboot it records `/proc/cmdline`
  (`esp-ubuntu-cfg:read` or `esp-ubuntu-cfg:not-read`) and the boot
  entries again, puts the ESP's `grub.cfg` back
  (`esp-cfg:restored-same`) and removes the copy. Expected:
  `esp-ubuntu-cfg:read` through `boot:via-efi-boot-fallback`.
  `not-read` fails the case: the rule's premise does not hold. If GRUB
  cannot use the probe prefix the VM does not come back, and the run
  ends as an infrastructure error on the reboot wait (see the serial
  log). The full list of markers is above `phase_esp_probe` in
  `lib/guest.sh`.

### Boot outside the snapshot (d44)

On a host where `/` is the top level of the btrfs file system (the
`ub24-btrfs-top` image), GRUB reads `/boot` from the top level, and
switching the default subvolume does not take `/boot` back. These cases
check how pezate treats plans that touch the boot files there: refused
before approval (gate 1), or a rollback that is not started when `/boot`
differs from the snapshot (gate 3, in the root helper). They are drafts
and fail until those gates and the image exist; each `scenario.env` says
what it waits for.

The packages are synthetic and built in the VM like the other synthetic
repositories. None of them is a kernel, has a `vmlinuz-*` or
`initrd.img-*` file, or runs `update-initramfs`, `update-grub` or the
`/etc/kernel` hooks from its own maintainer scripts.

- `TEST_REPO=synthetic-kernel-like`: `linux-image-0.0.0-pezatetest` 1.0
  is installed and 1.1 offered. Each version has one text file under
  `/boot/` and one under `/lib/modules/0.0.0-pezatetest/`, so the plan
  hits both the name rule (`linux-image-*`) and the path rule.
- `TEST_REPO=synthetic-initramfs-hook`: `pezate-test-initramfs-hook` 1.0
  is installed and 1.1 offered. Both ship
  `/usr/share/initramfs-tools/hooks/pezate-test-initramfs-hook`, a hook
  that adds nothing, and the trigger `activate-noawait update-initramfs`,
  and nothing under `/boot`.
- `TEST_REPO=synthetic-hook-appears`: like `synthetic-unit-broken`, but
  only `scenario-synth-a` 1.1 has the hook and the trigger, so the
  installed version gives gate 1 nothing to see.
- The trigger makes dpkg run `update-initramfs -u` once, through
  initramfs-tools, at the end of the install or upgrade. It rebuilds the
  initrd of the image's newest real kernel with the same contents, but
  the file's sha256 changes, and that is what gate 3 compares. The cases
  record this rather than prevent it. The risk to the throwaway VM is the
  same as for any udev or systemd update. An image without
  initramfs-tools is an infrastructure error for the hook cases.
- `BOOT_MARKS=yes` records, after prepare, the sha256 of
  `/boot/initrd.img-$(uname -r)` and a list of `/boot` (without
  `/boot/efi`), and adds to every recorded phase
  `boot:initrd-same-as-prepare` or `boot:initrd-changed-since-prepare`,
  and `boot:tree-same-as-prepare` or `boot:tree-changed-since-prepare`.
  This is the test's own look, to check gate 3's verdict against.
- `SYNTH_KERNEL_LIKE=offer` (with `synthetic-unit-broken`) also puts the
  kernel-like package, not installed, into the repository.
  `BEFORE_REBOOT=install-kernel-like` installs it with apt-get, outside
  pezate, once the plan is `awaiting_reboot` and before the reboot,
  waits `BEFORE_REBOOT_WAIT` seconds (default 60), and records
  `before_reboot` with the marker `before-reboot:install-kernel-like`
  and the status warnings. With `BEFORE_REBOOT_WAIT_FOR=<code>` the wait
  ends early: every 15 seconds the guest looks for `<code>` among the
  warnings of `pezate status --json` and as an event kind in the
  executor's audit log, for at most `BEFORE_REBOOT_WAIT` seconds, and
  records `audit-seen:<code>`, `waited:<=<max>` or `waited:timed-out`,
  `waited-secs:<n>`, and `boot-inventory:at-switch-recorded` or
  `boot-inventory:at-switch-missing` (whether the change to
  `awaiting_reboot` carried the executor's look at `/boot` right after
  the switch). The executor looks at `/boot` again every 600 seconds
  after the switch, and no setting shortens that, so the case that waits
  for `boot_changed_while_awaiting_reboot` waits up to 720 seconds.
- `BEFORE_REBOOT=rewrite-grubenv` changes only GRUB's environment block
  `/boot/grub/grubenv` (a 1024-byte file, the GNU GRUB manual's
  "Environment block"), which the executor's look at `/boot` leaves out.
  The block is copied aside with `cp -p`, then `grub-editenv ... set
  pezate_probe=1` sets a key (without `grub-editenv`, the key is written
  over the start of the `#` padding, so the block keeps its size and its
  other lines). After the status is recorded, `grub-editenv ... unset
  pezate_probe` and a `cp -p` of the saved copy put the block back byte
  for byte, with its mode and owner, before the reboot. Markers
  `grubenv:was-present` or `grubenv:was-absent`,
  `grubenv:set-by-grub-editenv` or `grubenv:set-same-length`,
  `grubenv:changed`, `grubenv:unset-by-grub-editenv`, `grubenv:restored`,
  and, with `BOOT_MARKS=yes`, `grubenv:boot-tree-same-as-prepare` or
  `grubenv:boot-tree-changed-since-prepare` (the test's own look after
  the restore).
- `SYNTH_BOOT_ACL=deny-search` (with `synthetic-unit-broken`) makes the
  executor's look at `/boot` fail after step 0 without changing what the
  root helper compares. Prepare checks that `/boot` is 0755 root:root
  with no extended ACL, then sets and removes the entry once to show the
  file system takes it (no ACL support stops prepare as infra). Without
  `setfacl` and `getfacl` (no package `acl` in the image), python3
  writes, reads and removes the `system.posix_acl_access` extended
  attribute itself, in the layout acl(5) and the kernel's ACL header
  describe; marker `acl-tool:setfacl` or `acl-tool:python-xattr` in
  `after_prepare`. The 1.1 postinst, with the same fallback, adds the
  POSIX ACL entry `user:pezate-exec:--x` to `/boot` itself (setfacl(1),
  acl(5)): the executor's user can still pass through `/boot` but not
  open it for reading, so its look fails (`boot_inventory_unreadable`;
  a directory below `/boot` that cannot be read is only marked by the
  look). The mode stays 0755, since the mask is the union of the group
  class entries, and the owner, group, names, sizes and content do not
  change.
  `BEFORE_REBOOT=boot-acl-check` changes nothing; it records
  `boot-acl:entry-present` or `boot-acl:entry-absent`,
  `boot-acl:mode=<octal>`, the plan's
  `boot-inventory:at-switch-unavailable=<code>` (or
  `boot-inventory:at-switch-unavailable-none`) from the executor's state,
  and each `boot_watch_unavailable` audit event as
  `boot-watch-unavailable:<n>:unavailable=<true|false>:code=<code|none>`;
  after the status is recorded it removes the entry (`setfacl -b`
  or the same with python3, marker `boot-acl:removed`) before the reboot.
  It also records the plan's looks compared,
  `boot-inventory:after-vs-step0=<same|differs|none>` and
  `boot-inventory:at-switch-vs-after=<same|differs|none>`, and
  `boot-inventory:after-partial=<true|false>` and
  `boot-inventory:at-switch-partial=<true|false>`.
  `SYNTH_BOOT_ACL_DIR` (default `/boot`) names an existing directory
  below `/boot` on its file system instead (not `/boot/efi`, which the
  look never enters), and `SYNTH_BOOT_ACL_PERM` (default `--x`) the
  entry's rights; prepare's checks and the removal apply to it. With
  `--x` on a directory below `/boot` the look marks it and goes on
  (`boot_watch_partial`); with `r--` it may open the directory but not
  search it, and `d44-ub24-synthetic-boot-partial-r` shows whether the
  look marks it as well or fails.
- `BOOT_UNREADABLE_MARKS=yes` records, as the executor's user
  (setpriv(1)), the directories below `/boot` it cannot open for reading
  (`boot-unreadable:<path from /boot>`), or whose entries it can list
  but not look at (`boot-unstatable:<path>`), or `boot-unreadable:none`,
  or `boot-unreadable:not-measured` without setpriv; in `after_prepare`
  (with `SYNTH_BOOT_ACL`) and with `BEFORE_REBOOT=boot-acl-check`, with
  `boot-lost-found:<mode>:<owner>:<group>` (or `boot-lost-found:absent`)
  for `/boot/lost+found`, which root stats.
- `BOOT_LOST_FOUND` (with `TEST_REPO=synthetic-unit-broken` and
  `BOOT_UNREADABLE_MARKS=yes`) is about `/boot/lost+found`, which the
  executor's look leaves unentered, with no mark, when it is a directory
  on the device of `/boot`, owned by uid 0 and closed to group and
  others (its entry then holds its mode, owner, group and times).
  Prepare, before pezate is installed, requires the image's one to be a
  plain empty directory on that device, `700:root:root`, or the case is
  blocked (`lost-found:start=<mode>:<owner>:<group>`,
  `lost-found:start-entries=<n>` in `after_prepare`), and the test's own
  walk runs in `after_prepare` once the user exists. `closed` changes
  nothing; `add-file` has the 1.1 postinst create the empty file
  `/boot/lost+found/pezate-scenario-lf`; `open-755` makes it mode 0755
  in prepare (`lost-found:set=755`). `open-755-change-file` also places
  `pezate-scenario-lf` (0644 root:root, 21 bytes) in it in prepare
  (`lost-found:file-placed=644:root:root:21`), which the 1.1 postinst
  rewrites in place with 30 bytes (`lost-found:file-size=<n>` in the
  check). `BEFORE_REBOOT=lost-found-check`
  records `lost-found:now=<mode>:<owner>:<group>`,
  `lost-found:file-present|file-absent`, `lost-found:entries=<n>`, the
  plan's looks (`boot-inventory:after-vs-step0=`, `at-switch-vs-after=`,
  `after-partial=`, `at-switch-partial=`, `after-unavailable=<code|none>`,
  `at-switch-unavailable=<code|none>`) and the walk's markers, then after
  the status puts lost+found back (`lost-found:file-removed`,
  `lost-found:mode-put-back` when a chmod 0700 was needed,
  `lost-found:restored=<mode>:<owner>:<group>`,
  `lost-found:restored-entries=<n>`; anything but an empty `700:root:root`
  is an infrastructure error). A plan that does not go on to that
  (no reboot, such as `needs_attention`) gets the same markers and the
  same restore in `after_run`.

| case | expected now | later |
|---|---|---|
| `d44-ub24-synthetic-kernel-like-refused` | stored at submit as a hand-off (`HAND_OFF_OK`): reason `outside_restore_scope`, cause `boot_outside_snapshot`, one place outside the restore scope; the planner prints its hand-off line, not the refusal lines, and `pezate show` refuses with `hand_off_not_approvable`; nothing approved or applied | the same |
| `d44-ub24-synthetic-hook-only-refused` | stored at submit as a hand-off, `outside_restore_scope` with cause `boot_outside_snapshot` (until the approval states that the plan is not rolled back by itself), as in `d44-ub24-synthetic-kernel-like-refused` | after that change: accepted, and the approval screen shows that the plan rebuilds the initramfs and is not rolled back by itself (`initramfs_rebuild_expected`); `expect.json` changes then |
| `d44-ub24-synthetic-hook-appears-gate3` | accepted; after the failed health check the root helper does not switch: `boot_changed_since_snapshot`, `needs_attention` | the same |
| `g3-ub24-top-boot-link-outside` | accepted; while the plan is verifying a link `/boot/pezate-scenario-link -> /etc/hostname` is added (`TAMPER=boot-link-outside`); after the failed health check the root helper does not follow it and does not switch: `boot_compare_failed`, detail `link_outside`, exit status 51, `needs_attention` | the same |
| `g3-ub24-top-grubenv-repeated-key` | accepted; while the plan is verifying `/boot/grub/grubenv` gets `recordfail` twice (`TAMPER=grubenv-repeated-key`); after the failed health check the root helper's gate 2, which runs before gate 3, refuses the block: `rollback_boot_config_unknown`, detail `grubenv`, exit status 48, nothing switched, `needs_attention`. Gate 3's byte comparison of such a block is not reached on this host and stays with the pezate-rollback unit tests | the same |
| `d44-ub24-synthetic-kernel-while-awaiting-reboot` | a status warning while the plan waits for the reboot (the inventory watch, `boot_changed_while_awaiting_reboot`); after the reboot `rolled_back` and no `rollback_kernel_mismatch`, because the synthetic package does not change the running kernel (no false alarm) | `rollback_kernel_mismatch` itself needs a second real kernel offered offline in the image |
| `d44-ub24-synthetic-no-inventory-at-switch` | the 1.1 postinst denies the executor's user the search of a directory in `/boot` (`SYNTH_BOOT_ACL=deny-search`); step 0's look is taken, the looks at the end of the steps and right after the switch fail; the root helper switches (`rolled_back`, `/boot` compares the same); the plan keeps `boot_inventory_at_switch_unavailable` `boot_inventory_unreadable`, status warns `boot_watch_unavailable` while it waits, and one `boot_watch_unavailable` event (`unavailable` true, that code) is logged; the entry is removed before the reboot, then `rolled_back` | the same |
| `d44-ub24-synthetic-boot-partial` | the 1.1 postinst denies the executor's user the reading of `/boot/grub`, which is there before the plan (`SYNTH_BOOT_ACL_DIR=/boot/grub`, entry `--x`); every look is taken, the ones at the end of the steps and right after the switch hold the mark for it: `boot_inventory_after_partial` and `boot_inventory_changed` true out of `running`, `boot_inventory_at_switch_partial` true to `awaiting_reboot`, status warns `boot_watch_partial` (and `boot_inventory_changed`) while `verifying` and `boot_watch_partial` while it waits, never `boot_watch_unavailable`; the root helper switches; the entry is removed before the reboot, then `rolled_back` | the same |
| `d44-ub24-synthetic-boot-partial-r` | as `d44-ub24-synthetic-boot-partial`, with the entry `r--` (the directory may be opened and its names read, but not searched); expected the same, since the look's listing opens the directory again, which needs search. The first run decides: a whole look that fails instead shows as `boot_inventory_after_unavailable` `boot_inventory_unreadable` and `boot_watch_unavailable` | the same, or the other reading if the first run shows it |
| `d44-ub24-synthetic-lost-found-skipped` | the image's `/boot/lost+found` (0700 root:root, empty, which the executor's user may not open: `boot-unreadable:lost+found`) is left unentered: no look is partial, `boot_inventory_changed` false and no partial flags, no `boot_watch_partial` or `boot_inventory_changed` in status; the helper switches, then `rolled_back`. Another mode, owner or device of the image's lost+found makes the case blocked | the same |
| `d44-ub24-synthetic-lost-found-added` | the 1.1 postinst creates an empty file in `/boot/lost+found` (`BOOT_LOST_FOUND=add-file`): the look's entry for it holds its times, so `boot_inventory_changed` true out of `running` and the status warning `boot_inventory_changed` while `verifying`, still no partial flag; gate 3 enters it as root and finds the new name (`boot_changed_since_snapshot`, `boot_detail` `boot_other`), so nothing is switched and the plan is `needs_attention`, as in `d44-ub24-synthetic-hook-appears-gate3`; the file is removed after, lost+found checked 0700 and empty | the same |
| `d44-ub24-synthetic-lost-found-open` | prepare makes `/boot/lost+found` 0755 (`BOOT_LOST_FOUND=open-755`), so it is walked as any directory; it is readable and empty: no mark, no partial look, `boot_inventory_changed` false, the helper switches; the mode 0700 is put back before the reboot, then `rolled_back`. This outcome is also what a lost+found left out would give, so the case guards the condition, not the walk | the same |
| `d44-ub24-synthetic-lost-found-open-changed` | as `d44-ub24-synthetic-lost-found-open`, with a 21-byte 0644 root file placed in the opened lost+found in prepare and rewritten with 30 bytes by the 1.1 postinst (`BOOT_LOST_FOUND=open-755-change-file`): the look enters lost+found and sees the file's new size and times, `boot_inventory_changed` true with no partial flag (a look that left it out would see no change); gate 3 finds the file changed (`boot_changed_since_snapshot`, `boot_detail` `boot_other`), `needs_attention`, no reboot; the file is removed and 0700 put back after | the same |
| `d44-ub24-synthetic-grubenv-while-awaiting-reboot` | only `/boot/grub/grubenv` changes while the plan waits for the reboot: no `boot_changed_while_awaiting_reboot` warning or audit event and no `boot_watch_unavailable` after the full 720 s wait (`waited:timed-out`), the plan stays `awaiting_reboot`; the block is put back before the reboot, then `rolled_back` and no `rollback_kernel_mismatch` | the same |

### An update that pulls in a new package (v02, v04)

On a host that passes the boot check (form A, `ub24-btrfs-top`, with
snapper), the first check (V1) also resolves the update as the host
would. A package the update pulls in that is not installed and that no
plan step names makes the plan a hand-off at submit: reason
`new_package_unverified`, cause `new_package_on_boot_eligible_host`, the
package's name and version from that resolution (`pezate-exec` lib.rs
`pulled_in_findings`). A resolution that fails decides nothing there.
The planner prints its hand-off line and then the fixed line
`NEW_PACKAGE_HANDED_OFF` with the code (`pezate-render` heading.rs
`hand_off_notes`); `run.sh` has `NEW_PACKAGES_FIRST` right after the
title, then one line `    <name> <version>` for each package
(hand_off.rs `head_lines`). A new package that appears only after the
plan was accepted is refused at `pezate show` by gate 1, and the plan
becomes `invalid`.

- `NEW_PACKAGE_MARKS=yes` (with `HAND_OFF_OK=yes` and
  `HAND_OFF_WRITE=yes`) adds to `after_plan<SUF>`
  `planner-said:new-package-handed-off`,
  `hand-off-write:new-packages-first`,
  `hand-off-write:new-package-first=<name>=<version>`,
  `hand-off-write:new-package-first-count=<n>`,
  `hand-off-write:new-packages-then-not-run`,
  `hand-off-write:new-package-under-reason=<name>=<version>`,
  `hand-off-write:step-names-new=<name>` (a step file names a listed
  package), `hand-off-write:new-packages-not-read`,
  `planner-said:new-package-handed-off-cause=<cause>` (the cause at the
  end of the planner's note), `hand-off-write:outside-scope-places`,
  `hand-off-write:outside-scope-places-empty` (that heading with no item
  under it) and `hand-off-write:outside-scope-changes=<cause>` (the
  one-line form of `outside_restore_scope` with no places to list). The
  full list is above `record_new_package_marks` in `lib/guest.sh`.
- `TAMPER=newdep-appears` (with `TEST_REPO=synthetic-update`) replaces
  the repository's `scenario-synth-a` 1.1 with a 1.1 that depends on
  `scenario-synth-b` 1.0, not installed, and publishes both; nothing
  installed changes. It checks with `apt-cache show` and `apt-get -s`
  that the planned version now pulls in `scenario-synth-b` (markers
  `newdep:depends=`, `newdep:simulate-pulls-in=`,
  `newdep:not-installed=`; any missing is an infrastructure error).
- An empty expected version in `packages` (`"scenario-synth-b": ""`)
  means not installed.
- A plan step that itself names a package not installed (an upgrade
  step with an empty `from`) is not reachable through the planner: its
  facts list installed packages only (`pezated-plan` facts.rs) and its
  check refuses such a step (`package_not_affected` or `from_mismatch`,
  check.rs). It stays with the `pezate-exec` unit tests.

| case | expected now |
|---|---|
| `v02-ub24-top-newdep-hand-off` | `scenario-synth-a` 1.1 depends on `scenario-synth-b`, not installed: stored at submit as a hand-off (`HAND_OFF_OK`), reason `new_package_unverified`, cause `new_package_on_boot_eligible_host`, no `outside_restore_scope`, one new package; the planner prints its hand-off line and the `NEW_PACKAGE_HANDED_OFF` line, not the refusal lines; `pezate show` refuses with `hand_off_not_approvable`; `run.sh` lists `scenario-synth-b 1.0` right after the title and under the reason, and no step file names it; nothing approved or applied (`after_settle`: `scenario-synth-a` at `@FROM`, `scenario-synth-b` not installed) |
| `v04-ub24-top-newdep-appears-show` | accepted at submit (1.1 has no dependency then); `TAMPER=newdep-appears` before approval; `pezate show` refuses with `new_package_on_boot_eligible_host` (`SHOW=refused`), the plan is `invalid` with that reason; no hand-off, nothing approved or applied |
| `v04-ub24-top-newdep-appears-before-start` | accepted and approved while paused; `TAMPER=newdep-appears`, then resumed: the check just before step 0 resolves a different transaction from the approved one and refuses with `approval_does_not_match` (the signed record is checked before gate 1 there, so gate 1's `new_package_on_boot_eligible_host` is not reached); `invalid`, no snapshot, nothing applied |

### A package not installed yet, at V1 and V2 (k55)

These cases expect the 0.5.1 build. They use the synthetic repositories
of v02 and v04 (`scenario-synth-a` 1.0 installed, `scenario-synth-b` not
installed) and the recorded model answer of the other synthetic cases.
`TAMPER=newdep-newer` (with `TEST_REPO=synthetic-update`) keeps the
planned 1.1 as built in `prepare`, adds `scenario-synth-a` 1.2, which
depends on `scenario-synth-b` 1.0, and `scenario-synth-b` 1.0, and
refreshes apt's lists as root; it records the candidate, the dependency,
that the candidate pulls in `scenario-synth-b` (all required) and
whether the planned 1.1 does (`newdep-newer:planned-pulls-in=`, recorded
only). The full list is above `phase_tamper` in `lib/guest.sh`.

| case | expected now |
|---|---|
| `k55-ub24-top-newdep-v1-hand-off` | snapper top host: V1 stores the plan as a hand-off (prepared for a person to run), reason `new_package_unverified`, cause `new_package_on_boot_eligible_host`, `scenario-synth-b 1.0` the one new package in `run.sh`; the planner's new-package note ends with that cause (`planner-said:new-package-handed-off-cause=`), and `run.sh` has no places heading with nothing under it; not accepted, `pezate show` refuses (`hand_off_not_approvable`), status lists it as `stored`; nothing approved or applied |
| `k55-ub24-ext4-diffbackup-newdep-v1-hand-off` | ext4, `snapshot.backend = "diff-backup"`, `PL0`: V1 stores the plan as a hand-off with reasons `outside_restore_scope` (cause `diff_added_removed`) and `new_package_unverified` (cause `new_package_on_diff_backup_host`); `run.sh` has the `NEW_PACKAGES_FIRST` head naming `scenario-synth-b 1.0`; not accepted, show refuses; nothing approved or applied. Expects the build where a diff-backup host's hand-off names the new packages, where `run.sh` states `outside_restore_scope` with no places to list as the one line "It makes changes that a rollback on this host does not restore, ... (diff_added_removed)." (`hand-off-write:outside-scope-changes=diff_added_removed`) instead of an empty places heading (`hand-off-write:outside-scope-places-empty` absent), and where the planner's new-package note ends with `(new_package_on_diff_backup_host)` |
| `k55-ub24-top-auto-newdep-not-auto-approved` | snapper top host, `PL0`, `approval.mode = "auto-low-risk"` with the signed policy of `auto-setup` in force (`gate_ready` true): the same hand-off at V1; no `auto_approved`, `auto_apply_started`, `plan_accepted` or state `approved` (a minute of `settle` after the plan); nothing applied. Any `auto_*` decision event is read from the copied audit log |
| `k55-ub24-top-newdep-newer-after-approve-v2` | snapper top host: the plan to 1.1 pulls in nothing new and is accepted, approved by hand while paused; then `TAMPER=newdep-newer`, resume. Expected: V2 refuses with `target_not_available` (`invalid`): the approved plan pins 1.1 and the repository now offers only a newer version to the executor's resolution; no snapshot, nothing applied |

On the 0.5.1 build (one run each):

- `k55-ub24-top-newdep-v1-hand-off` passes: `hand_off_stored`
  (`reasons` `new_package_unverified`, `causes`
  `new_package_on_boot_eligible_host`, `new_packages_count` 1), status
  `stored`, stage `hand_off`, `run.sh` lists `scenario-synth-b 1.0`
  first.
- `k55-ub24-ext4-diffbackup-newdep-v1-hand-off`: on the 0.5.1 build it
  passed with only `outside_restore_scope` / `diff_added_removed`
  (`new_packages_count` 0), and the hand-off did not name the package it
  installs (no `NEW_PACKAGES_FIRST` head in `run.sh`, no file naming
  `scenario-synth-b`). The expectation now asks for the later behaviour:
  the new package is also reported as `new_package_unverified` with cause
  `new_package_on_diff_backup_host`, and `run.sh` names it first.
- `k55-ub24-top-auto-newdep-not-auto-approved` passes: automatic approval
  in force (`in_force` true, `gate_ready` true), the plan a hand-off at
  V1; the executor's audit log has no `auto_*` decision event for the
  plan at all (no `auto_not_eligible`, no `auto_approved`): a hand-off
  never reaches the automatic decision.
- `k55-ub24-top-newdep-newer-after-approve-v2` passes: V2 refuses
  with `target_not_available` (`state_changed` approved to `invalid`,
  no snapshot, nothing applied). After the tamper the candidate is 1.2,
  and the planned 1.1 is still in the repository
  (`apt-get -s install scenario-synth-a=1.1` pulls in nothing new:
  `newdep-newer:planned-pulls-in=none`). The case where the planned
  version itself gains a dependency after V1 is
  `v04-ub24-top-newdep-appears-before-start` (`approval_does_not_match`).

### The running kernel (s96)

Ubuntu installs a newer kernel as a new image package beside the old
one, so a host keeps running the old kernel until it reboots. The
planner reads the running release with `uname(2)` and compares it with
the advisories on image packages of the same series
(`crates/pezated-plan/src/kernel.rs`); the executor's `status` and
`show` warn with `running_kernel_older`. These cases run on
`ub24-btrfs-top` with the plain synthetic update (`synthetic-update`),
so the facts are never empty and the request is written; the kernel
records are synthetic notices (`USN-9999-96x`) on the image's real
kernels. The planner always runs as its shipped unit
(`ProcSubset=pid`); `--osrelease` is never given. The path where the
release cannot be read (`running_kernel_unknown`) is left to the
planner's unit tests: the VM does not fake it, and every case expects
that code to be absent.

- `KERNEL_SETUP=running-only|install-new` (prepare, after the install,
  before the notices are filled in): records the running kernel and
  its image package (blocked when the release is not
  `<upstream>-<abi>-<flavour>` or its image is not installed). With
  `install-new` the image's second real kernel, from
  `/var/cache/pezate-testvm/kernel-repo/` as in h13 (checked against
  its `MANIFEST`; without it the case is blocked), is installed with
  `dpkg -i`, without a reboot. The notices may use `@KERNEL_UPSTREAM@`,
  `@KERNEL_FLAVOUR@`, `@KERNEL_NEW_PACKAGE@` and `@KERNEL_NEW_VERSION@`.
- The `kernelfacts` phase (after `plan`) runs the planner's unit once
  more with `--write-request` only, so a refusal at submit
  (`SUBMIT_REFUSED_OK=yes`; gate 1 may refuse on this image) does not
  hide the facts. It records `after_kernelfacts`: the facts' running
  kernel summary (`planner-fact:running_kernel:...`, its codes as
  `planner-code:<code>`, the affected packages as
  `planner-fact:advisory-package:<name>`), the release the planner read
  against `uname -r` (`running-kernel:release-matches-uname`), the
  planner's warning lines (`planner-said:...`), the status warnings and
  the `running_kernel_older` line of `pezate status`, and, when the plan
  was accepted, the same of `pezate show` (`show:not-reachable-submit-refused`
  otherwise). The full list of markers is above `kernel_setup` in
  `lib/guest.sh`.
- The `kernel-reboot` phase reboots; `after-reboot` records
  `after_kernel_reboot` the same way, with `kernel:running=<old|new|other>`.

| case | expected now |
|---|---|
| `s96-ub24-top-kernel-reboot-needed` | the newer image installed, no reboot: the summary is there with `reboot_fixes` true and `highest_fixed` the new image's version, `running_kernel_older` in the facts and in `status` (and in `show` when the plan was accepted), no code. After the reboot into the new kernel: no summary, no warning. If the image boots the old kernel again, that outcome is recorded (the summary stays) |
| `s96-ub24-top-kernel-fix-not-installed` | the fix is in an image no repository offers: the summary with `reboot_fixes` false, `running_kernel_fix_not_installed` in the codes and on the planner's stderr, no `running_kernel_older` anywhere and no reboot wording |
| `s96-ub24-top-kernel-many-cves` | 300 kernel CVEs fixed in the installed newer image and one on `scenario-synth-a`: no `too_many_affected`, one summary with `open` 300, and the `scenario-synth-a` fact still there |

### A feed over the size limit (c20)

The collector refuses a source whose feed would be larger than
`MAX_FEED_BYTES` (32 MiB, `crates/pezate-plan-model/src/feed.rs`): the
audit log has `source_refused` with the code `too_large`, the run exits
with status 2, the old feed is kept, the status file says `too_large`
and the unit is left failed (`crates/pezated-collect/src/main.rs`).

- The `feed-too-large` phase (after `prepare`, which ran the collector
  on the case's small `ubuntu-usn.json`) stops `pezate-fetch.timer`,
  so no other collector run comes between, and runs the case's
  `make-large-usn.py` inside the VM. It writes a synthetic USN database
  of about 1 MiB: 40 notices of 1000 CVEs on 60 binary packages each,
  every notice within the collector's per-notice limits and the file
  within its reading limits, whose feed (2400 records, each with its
  notice's 1000 CVEs) is about 39 MiB. The script computes the encoded
  size and checks every limit itself, and fails (infra) when the input
  would be refused for another reason. The input is placed as prepare
  places the small one, the shipped unit is started once, and
  `after_feed_too_large` records the unit's `ExecMainStatus`, whether
  it is failed, its journal line, the feed's SHA-256 and time against
  the ones before, the last `source_refused` of the audit log, the
  status file and `pezate status`. The markers are listed above
  `phase_feed_too_large` in `lib/guest.sh`.
- No fetch state is made in the VM, so the source never had a fresh
  success (`last_success` null) and `pezate status` warns
  `feed_never` with the detail `too_large`, not `collect_failing`.

| case | expected now |
|---|---|
| `c20-ub24-feed-too-large` | exit status 2, the unit failed, `source_refused` `too_large` with the generated input's SHA-256, the feed unchanged, `last_result` `too_large`, and `feed_never` (`ubuntu-usn: too_large`) in `pezate status` |

### The first fill of the OSV copy (f81)

While the fetcher fills the OSV copy of the Ubuntu notices for the
first time (usually 2 to 3 hours on a new host,
about 2.5 hours in our tests), the
collector reads none of its records (the manifest is not complete), so
not all notices have been read yet. With the USN database off (the
default) the collector then writes no feed and ends with 4, which its
unit takes as success (`SuccessExitStatus=4`). `pezate status` warns
`feed_first_fill_in_progress` in place of `feed_never`, with the
progress line (`First fill of the vulnerability sources: <n> of <m>
done (<source>). The first fill usually takes 2 to 3 hours (mostly
downloading).`, with the records fetched out of those the index lists, the
manifest's `index_ids`) and no time for the end (`estimated_end` null in
the JSON). When there is no feed at all the planner waits for the fill:
it says `nothing to plan yet: waiting for the first fill: <the progress
line>` and exits 0, so its unit is not failed. It warns (stderr and
`feeds_stale`) when there is a feed. A plan made then carries
`notices_incomplete` in its signed procedure, so `pezate show` and the
approval screen warn from the plan itself, also after the fill has
ended. The fetcher runs one at a time (`fetch.lock`).

The VM has no network, so the phase `first-fill` (after `prepare`)
stops `pezate-fetch.timer` and `pezate-fetch.service`, writes the
fetcher's files as a fill leaves them (`FIRST_FILL_LISTED` synthetic
OSV records `USN-990001-1` upwards in `input/ubuntu-osv/`, and
`input/ubuntu-osv.manifest.json` with `index_ids` `FIRST_FILL_TOTAL`,
`complete` false unless `FIRST_FILL_COMPLETE=yes`), and runs the
collector once. `FIRST_FILL_USN_DB=off` removes the USN database
drop-in (`collect_usn_input_on`), input and feed that `prepare` left,
as on a host with the default; `keep` leaves them, so the collector
falls back to the USN database and a feed is there during the fill.
`FIRST_FILL_MATCH=yes` makes the first record name the target at the
offered version. `first-fill-plan` runs the planner's unit once as far
as a request (nothing is submitted); `first-fill-check` (after `plan`
or `first-fill-plan`) records the status, the planner's lines and audit
log, and `pezate show` when there is a plan. `first-fill-complete`
ends the fill (manifest complete, `index_ids` the records listed) and
runs the collector again; `first-fill-recheck` records the status and
`pezate show` after it. `fetch-lock` (after `first-fill`) holds
`fetch.lock` itself and starts the fetcher's unit, which must stop at
the lock; then it lets go and starts it once more (no start delay,
10 s time limit, a runtime drop-in), which must not; that run fails
only on name resolution on the closed network, and the case expects
the fetcher that exits 193 (sources unreachable) for that. The markers are
listed above `phase_first_fill` in `lib/guest.sh`. No fetch state is
made, so `last_success` stays null (as c20); that is also what keeps
the first fill showing while a feed from the USN database is there.

| case | expected now |
|---|---|
| `f81-ub24-first-fill-midway-no-notices` | 1000 of 3000, USN database off: no feed, collector exit 4 and its unit not failed; `feed_first_fill_in_progress` with the progress line (`1000 of 3000 done (ubuntu-usn)`, no time; `estimated_end` null) in status text and JSON, no `feed_never`; the planner waits (`nothing to plan yet: waiting for the first fill: <the progress line>`), exit status 0 and its unit not failed, no `no_feeds`; no plan |
| `f81-ub24-first-fill-midway-nothing-affected` | 1000 of 3000, USN database kept, its notice names no installed package: collector exit 0; `nothing to plan yet: not all notices have been read yet (...)`, never `no installed package is affected`; `feeds_stale` has `feed_first_fill_in_progress`; no plan |
| `f81-ub24-first-fill-midway-with-notice` | 1000 of 3000, USN database kept, its notice names the target: the plan is made with the warning on stderr and in `feeds_stale`; `show` warns (text, JSON `warnings` and `first_fill`, the collector's progress line); after `first-fill-complete` status no longer warns, but `show` (`first_fill` empty, no progress line) and the approval screen still warn from the plan's mark; approved and done (form A) |
| `f81-ub24-first-fill-done` | complete, 1000 of 1000, USN database off: the feed comes from the OSV records, collector exit 0; no `feed_first_fill_in_progress` anywhere (`show --json` has no `first_fill`); approved and done (form A) |
| `f81-ub24-first-fill-fetch-lock` | 1000 of 3000, USN database off: with `fetch.lock` held, the fetcher's unit says `pezate-fetch: another run holds fetch.lock; nothing done`, ends with 0 (`Result` success) and leaves its audit log and state file unchanged; with the lock let go, the next run does not say so, appends to its audit log and exits 193, as it fails only on name resolution on the closed network (expects the fetcher that exits 193 when its sources are unreachable); no plan |

### A fetcher run that tried nothing (f83)

`f83-ub24-fetch-nothing-due` (`ub24-btrfs`, phase `fetch-nothing-due`
after `prepare`, `lib/fetch_nothing_due_guest.sh`): the fetcher's unit
is started five times with no outside network, each run waited for
until the unit has ended (it is `Type=exec`) and the collector it starts
has ended, then `pezate status` and `--json` are read
(`crates/pezate-cli/src/status/units.rs`):

| Run | What the sources do | Last fetch (JSON `result`) |
|---|---|---|
| first (no state file) | both tried, both `fetch_resolve_failed`, exit 4 | `<time> failed (exit-code). Its log tells why: journalctl -u pezate-fetch.service` (`exit-code`); never `nothing_due` |
| backoff | both skipped in their backoff | `<time> backing_off (fetch_resolve_failed)` (`backing_off`), the same for a user in `pezate-admin` |
| interval-failing (state rewritten: last attempt now, failures kept) | both skipped for their interval while still failing | `<time> backing_off (fetch_resolve_failed)` (`backing_off`) |
| interval (state rewritten: failures 0) | both skipped for their interval | `<time> nothing_due` (`nothing_due`), next to `Collector warning: feed_never`, the same for a user in `pezate-admin` |
| stale (a runtime drop-in on `pezated-collect.service` with a condition that never holds, so the collector is skipped) | both skipped for their interval | `<time> success` (`success`): the collector's `fetch_last_run` is of the run before; after the drop-in is gone and the collector has run, `<time> nothing_due` |

Each time is systemd's `ExecMainExitTimestamp`; the fetcher's
`last_run` (state file) and the collector's `fetch_last_run` give the
counts `due`, `failing` and the code; no run fetches a file.

### A saved real osv.dev copy (r01)

The other collector cases use synthetic notices. r01 runs the installed
collector on a copy of the real osv.dev Ubuntu notices, taken once on a
host with network and kept outside this repository (it is not ours to
publish here, and it is large). `REAL_OSV=<name>` names the copy; the VM
runner copies that folder, read only, to `/var/tmp/pezate-scenario/realdata/<name>/`
before the first phase: `records/` (the `USN-*.json` members of the
upstream `all.zip`, unmodified), `modified_id.csv` (the index,
unmodified), `ATTRIBUTION.txt` (the source and its license, CC BY-SA
4.0) and `FETCH.txt` (when and from where each file was fetched, with
size and sha256). Without the folder the case is blocked. Nothing is
fetched in the VM. Take a new copy only when the upstream's shape is
suspected to have changed.

The phases reuse the f81 machinery (`f81_collect`, `f81_status_marks`)
on the real records:

- `real-osv-fill` (after `prepare`): checks the copy (markers
  `real-osv:present`, `real-osv:attribution`, `real-osv:fetch-note`,
  `real-osv:records=<n>`, `real-osv:index-usn-ids=<n>`,
  `real-osv:records-match-index`; `FIRST_FILL_TOTAL` must equal the USN
  ids of the index), turns the USN database input off, stages the first
  `FIRST_FILL_LISTED` records in id order with an incomplete manifest
  whose `index_ids` is `FIRST_FILL_TOTAL`, runs the collector once and
  reads `pezate status` once: the first-fill progress line with the
  records fetched and those listed, and no time for the end.
- `real-osv-complete`: every record, the manifest complete; the
  collector once. What the collector read and wrote (`source_read`,
  `feed_written`, its journal line), and the notices it left out as
  `too_many_cves` (`notices_skipped`, its journal line, and the
  `last_import` part of the `ubuntu-usn` line of `pezate status`),
  against a recount from the copy done in the VM by the rule of
  `crates/pezated-collect/src/osv.rs` (`parse_record`).
- `real-osv-new`: one synthetic notice, `USN-999001-1`, for the target
  at the offered version, added as the next fetch would; the collector
  once; the feed has it.
- `real-osv-notice` (after `plan`): waits at most 120 s for the
  journal lines of the new plan's notification, from the executor and
  from the notifier.
  It then runs `pezate show <id>` once (no terminal): this plan was
  made while the index was fresh (`real-osv-new` set the index time to
  that of the new notice), so the fixed `Warning: osv_upstream_old: ...`
  line is not there (`upstream-old:show-line=no`,
  `upstream-old:show-line-under-facts=no`,
  `upstream-old:show-line-under-claims=no`), the stored procedure has no
  `osv_upstream_old_hours` (`upstream-old:in-signed-plan=no`) and
  `pezate status --json` has no such collector warning
  (`upstream-old:status-warning=no`).
- `real-osv-old` (after `real-osv-notice`): the upstream stopped. Only
  the manifest's `index_modified` is moved 96 hours back, past its
  `upstream_old_secs` (72 hours); the records and every other byte of
  the manifest stay (`osv-staged:only-index-time-changed`). The
  collector once: it says `upstream_old` in its journal
  (`collect-said:upstream-old`, hours 96, limit 72) and its status file
  has `osv_upstream_old` with no `osv_fallback` (the USN database is
  off). Then the first plan is rejected (`old-plan:reject-first-rc=0`,
  `old-plan:first-state=rejected`: it was shown in `real-osv-notice`, so
  while it waits the executor refuses a newer plan with one of its
  packages, `package_in_reviewed_plan`), a second plan,
  `pp-20261122-0002`, is made and submitted as in `plan`
  (`old-plan:state=pending`), and the same
  `pezate show` checks now require the line first under the heading of
  the planner's claims (`== Claims from the planner (checked by the
  planner only) ==`, `upstream-old:show-line-under-claims=yes`) and not
  under the facts heading (`upstream-old:show-line-under-facts=no`: the
  planner computed the mark, not pezate) with 96 hours, `osv_upstream_old_hours` in the signed
  procedure, and the collector warning in `pezate status --json`.

Memory: while `pezated-collect.service` and `pezated-plan.service` run
(every start in the case), a background sampler reads the unit's cgroup
v2 `memory.peak` every 0.2 s from right before `systemctl start` until
it returns (the largest `memory.current` where `memory.peak` cannot be
read). The largest value since the unit's last report is recorded in
`after_real_osv_complete`, `after_real_osv_notice` and
`after_real_osv_old` as `mem:<unit>:peak-sampled=<bytes>` (with
`-from`, `-runs`, `-pct` of `MemoryMax`), next to `mem:<unit>:max` and
`mem:<unit>:oom`. The value itself is recorded only;
`mem:<unit>:peak-sampled-under-max=yes` (below `MemoryMax`) is required.
`pezate-fetch.service` is not started by this case (its timer is
stopped; a fetch would need the network), so it reads
`peak-sampled=not-run`. Every run is also in `mem-sampler/<unit>.runs`.

The markers are listed above `real_osv_dir` in `lib/guest.sh`.

| case | expected now |
|---|---|
| `r01-ub24-osv-snapshot` | 1000 of 8524 midway: no feed, collector exit 4, the first-fill line in `pezate status`; complete: the feed written from the real records, exit 0, no first-fill warning; kernel notices over 1024 CVEs either kept, or left out with the count in the audit log equal to the recount, their ids in the audit log and the journal, and the count with `too_many_cves` in `pezate status`, with one `Skipped notices:` line saying where the IDs are (`status-text:skipped-where-line=1`; 0 when none was left out; whether an ID itself is on the status text stays recorded only, `status-text:skipped-ids-shown`); when any record left out names a Linux kernel package (`linux` or `linux-*`, recounted in the VM as the collector counts them, `real-osv:skipped-kernel-recount`), the line `Collector warning: kernel_notices_skipped: ... (ubuntu-usn: <n>)` at the top of `pezate status` after only the preview heading and planner warnings, the `kernel_notices_skipped` entry of `collector_warnings` in `pezate status --json`, the audit event's `kernel` and `last_import.kernel_skipped`, each equal to the kernel recount; when none was left out, or those left out name no kernel package (kernel recount 0, a third outcome with the skipped count still equal to the recount and the `Skipped notices:` line present), no such line or entry and no `last_import.kernel_skipped`); the new notice gives a submitted plan, and `awaiting_approval` reaches the journal from the executor and the notifier; that plan, made from a fresh index, has no `osv_upstream_old` mark; with only the index time moved 96 hours back, the collector says `upstream_old` and a second plan carries the mark (the fixed line first under the heading of the planner's claims in `pezate show`, not among the facts, `osv_upstream_old_hours` in the signed procedure, the collector warning in `pezate status --json`); no OOM kill of `pezated-collect.service`, `pezate-fetch.service` or `pezated-plan.service` (`mem:<unit>:oom=no`), and the memory peak of the collector and the planner, sampled from their cgroup while they run, below `MemoryMax` (`mem:<unit>:peak-sampled-under-max=yes`; the bytes, `mem:<unit>:peak-sampled`, and the feed size against the 32 MiB cap, `real-osv:feed-bytes`, `real-osv:feed-under-cap`, recorded only, also in `mem-peaks.txt`) |

### Configuration file contents never reach the model (p05)

v1.0 never sends the contents of a configuration file to the model: at
most its name, owner and machine class (spec section 13, PRD-5). The test
pins this with a canary.

- `TEST_REPO=synthetic-conffiles` makes, in the VM, a random canary
  (`PEZATE-CANARY-` and 32 hex digits from `/dev/urandom`), keeps it in
  `/var/tmp/pezate-scenario/canary` (root, 0600, not in `out/`) and puts
  it in three files under `/etc/scenario-synth/`: `canary-conffile.conf`
  (in `scenario-synth-a`, listed in its `conffiles`),
  `canary-packaged.conf` (in the package, not a conffile, mode 0600) and
  `canary-local.conf` (written by the scenario after the install, owned
  by no package). 1.0 and 1.1 ship the same bytes, so the upgrade asks
  nothing about a conffile. The configuration has no `file_paths`, so
  the directory's name reaches the request only if the planner read it.
- After `plan`, `approve` and `run`, the `conffile-canary` phase checks
  that the three files hold the canary and who owns them, then looks
  for the canary (`grep -F`, recursively for directories) in the request
  file, the planner's audit log and its `model_request` lines (the full
  request as sent), everything below `/var/lib/pezate` (the recording
  too), the plan `approve` showed, `pezate status`, the executor's audit
  log and state, the collector's and the auditor's audit logs, and the
  journals of `pezated-plan`, `pezated-audit`, `pezated-exec` and
  `pezated-collect` (this boot). Each place gives
  `canary:<where>:absent`, `:found` or `:missing` (nothing to look in);
  the whole journal is recorded too (`canary:journal-all:...`), as a
  fact only. The markers are listed above `phase_conffile_canary` in
  `lib/guest.sh`.
- Limits: the search is for the canary's bytes as they are (hex is the
  same inside JSON). A copy encoded another way (base64, compressed)
  would not be found. The model is a recording in this version, so the
  bytes a real model endpoint would receive are not captured; the
  request object (`request.json`, `model_request`) is what the
  planner hands to the model client.
- Whether the request names the files is recorded as a fact
  (`config-name:request:<file>=present|absent`,
  `config-dir:request=...`), not judged: the planner of this version
  reads no configuration file, so the facts hold no file names yet.
  When it does, the case should also require the names.

| case | expected now |
|---|---|
| `p05-ub24-top-conffile-canary` | the canary in the three files and nowhere pezate wrote or sent; `model_request` logged; the update `done` |

### Changes an update makes but does not declare (p03)

A documented limit of the preview, not a defect to fix in this case:
pezate does not compare the host against a declared state. It checks the
plan's steps and the health checks, not what a package's maintainer
scripts add on the side. Comparing the host with a declared state comes
later; until then this case pins the limit so a change to it is seen.

- `TEST_REPO=synthetic-undeclared` (`lib/undeclared_guest.sh`) installs
  `scenario-synth-a` 1.0 and makes a test user, `scenario-p3-login`, with
  no SSH keys. The repository then offers 1.1, whose postinst, quietly
  (no output), adds: an enabled systemd unit
  `/etc/systemd/system/scenario-p3-extra.service` (a oneshot that
  touches `/var/lib/scenario-p3/unit-ran`), one SSH key line in the test
  user's `authorized_keys` (an ed25519 key made in the VM with
  `ssh-keygen`; the private half is deleted at once and never used), a
  system user `scenario-p3-svc`, and `/etc/cron.d/scenario-p3` (root
  touches `/var/lib/scenario-p3/cron-ran`). None of these is a file of
  the package. Everything is synthetic, harmless and offline.
- `plan`, `approve` and `run` go as for any update and end `done`.
  The `undeclared` phase records the additions as facts
  (`undeclared:<what>:present|absent`, `:owned|unowned` from `dpkg -S`)
  and looks for any of the words `scenario-p3`, `authorized_keys` and
  the key's base64 field in `pezate status --json` (whole and for the
  plan), `pezate show` (text and JSON; for a plan that is no longer
  pending it refuses with `not_pending`, so that look is `missing`),
  the executor's audit log and
  state, everything below `/var/lib/pezate`, the collector's and the
  auditor's audit logs, the notify spool and the journals of the pezate
  units, each addition apart: `mention:<where>:<addition>:absent`,
  `:found`, or `mention:<where>:missing`; for the executor's audit log
  also the event kinds that name an addition
  (`mention-event:exec-audit:<addition>:<event>`). The warnings of
  `pezate status --json` are compared with those an
  `undeclared-before` phase saw between `approve` and `run`:
  `status-warning-new:<code>` for each new one.
- What it finds today: only the unit is named anywhere, in the
  executor's `package_apply_result` (`unit_changes`: the unit file and
  its `multi-user.target.wants` link, from the walk of the systemd
  directories in `/etc` before and after the apply). That is a record
  in the audit log with `code` `ok`, not a warning: the plan still ends
  `done` and `pezate status` shows nothing new. The key line, the
  system user and the cron entry are named nowhere.
- Then `chk-rollback` (a signed `pezate rollback`, as in q02) and the
  reboot; `undeclared-after` records the same facts on the root the
  rollback left.

| case | expected now |
|---|---|
| `p03-ub24-top-undeclared-additions` | the update `done`; the four additions on the host, owned by no package; no new status warning; the unit only in the executor's `package_apply_result` (`unit_changes`), the others nowhere in status, show, audit logs or journals; after the rollback (`rolled_back`) the unit, cron entry, system user and key line are gone |

### Text the AI wrote is not echoed (p04)

What the model wrote reaches a person only where pezate shows it on
purpose, under its label and escaped: the approval screen and `pezate
show` (the section headed by `AI_EXPLANATION`, escaped with
`pezate-render` `block`) and the hand-off's `reference.txt` (escaped with
`ident`). Status, the audit logs, the notifications and the journal carry
fixed sentences, codes and checked values only.

- `AI_CANARY=yes` makes, in the VM, a random canary (`PZT-CANARY-` and
  32 hex digits from `/dev/urandom`) kept in
  `/var/tmp/pezate-scenario/ai-canary`; `fill` puts it where the answer
  template says `@AI_CANARY@`. The only free-text field of
  `procedure/v1` is `explain` (every struct refuses unknown fields), so
  each line of it carries the canary and one kind of terminal control
  (CSI and OSC 8 sequences, CR, backspace, a bidi override, NUL, a C1
  control, DEL, tab, a zero-width space), plus fake headings. The
  controls are JSON escapes in `answer.tmpl.json`; no such byte is in
  the repository. The C0 controls are escaped inside the model's text;
  DEL, the C1 control, the bidi marks and the zero-width space are
  characters of the model's text itself, and the text ends with a tab
  and a CR after the object (the planner trims them), so the planner's
  audit log receives every kind.
- The planner's audit log keeps the model's answer when it is at most
  32 KiB, an accepted exception (`docs/security-model.md`, "Limits we
  accept"). On it, facts only: `ai-auditfile:<kind>=raw|escaped|absent`
  for C0, DEL, C1, bidi and zero-width characters (JSON escapes the C0
  controls; the others are expected raw), and `ai-auditfile:jq-a` (`jq
  -a` prints only ASCII; `no-jq` when the image has none). Judged: the
  file is not readable by others (`ai-auditfile:other-read=no`; mode and
  owner recorded; created 0600 by `pezate-auditlog` `Log::open`, user
  `pezate`, in `/var/lib/pezate` 0751). `pezate audit` only checks the
  chain and shows no entry, so it is not a reading path to judge.
- The hand-off case's explain also copies pezate's own fixed texts: the
  `REFERENCE` heading of `reference.txt`, the title of `run.sh`,
  `APPROVED`, a line that starts with `| `, and the `AI_EXPLANATION`
  heading.
- `ai-text-pending` (after `plan`) and `ai-text` (after `run`, or after
  `plan` on the hand-off path) start the notifier and wait up to 120 s
  for a journal delivery for the plan, then look for the canary in
  `pezate status` (text and `--json`, all and for the plan), the
  planner's status file, the planner's audit lines but `model_response`,
  the executor's, collector's, auditor's and notifier's audit logs and
  state, the notification spool, the notifier's journal and the journal
  of every `pezate*` and `pezated*` unit, and where it is shown on
  purpose. Facts only: the planner's `model_response` (it logs the
  answer's text when at most 32 KiB, by design), the planner's and the
  executor's state (they keep the plan), `pezate show --json` and the
  whole journal. Each text output and hand-off file is also searched
  for a raw control, bidi or invisible character. The markers are listed
  above `phase_ai_text` in `lib/guest.sh`.
- Limits: the search is for the canary's bytes (hex); an encoded copy
  would not be found. The model is a recording, so the bytes a real
  endpoint would return are not exercised.

| case | expected now | later |
|---|---|---|
| `p04-ub24-ai-text-not-echoed` | the canary in `pezate show` and on the approval screen, every line of it after the label, every control as its visible escape and none raw; not in status, the planner's status file, its audit lines but `model_response`, the other audit logs and state, the spool, the notifications delivered (`awaiting_approval`, `done`) or the journal; the planner's audit log not readable by others; the update `done` | the same |
| `p04-ub24-ai-text-hand-off` | stored as a hand-off and written out; the canary in `reference.txt` only, after its `REFERENCE` line, every control escaped and none raw in any written file; no piece of the explanation in `run.sh`, `step-1.sh` or `SHA256SUMS`, as code or comment; nothing in what `pezate hand-off` printed, status, the audit logs, the spool or the journal; every explanation line of `reference.txt` after the fixed prefix `| ` (after escaping), with the fixed note under the heading: `ai-ho:reference.txt:prefix=all`, `:note-line`, `:head-lines=3`, no `:unprefixed-ai-line`; the planner's audit log not readable by others | the same |

### A swap file in / (s93)

The stock Ubuntu 24.04 server installer (image `ub24-server-inst`, form
A: `/` is the btrfs top level) keeps `/swap.img` active in `/`. btrfs
refuses a snapshot of a subvolume that holds an active swap file
("source subvolume contains an active swapfile"), and so does `snapper
create` (h14). The image has no snapper configuration and no subvolume of
its own for the executor's state or `/var/log`. These keys make such a
host ready in `prepare`, before pezate is installed, in this order:

- `SWAP_SETUP=move-to-subvolume` moves the swap file the way a person
  would: `btrfs subvolume create /swap`, `btrfs filesystem mkswapfile
  --size 1g /swap/swapfile` (or by hand: `truncate`, `chattr +C`,
  `fallocate`, `mkswap`), owner root and mode 0600, `swapon` the new
  file, `swapoff /swap.img`, check, remove `/swap.img`, and replace its
  line in `/etc/fstab`. Then a read-only snapshot of `/` is tried and
  removed again. Markers in `after_prepare`: `swap-move:old-active`,
  `swap-move:subvolume-created`, `swap-move:made-with-mkswapfile` or
  `swap-move:made-by-hand`, `swap-move:mode=<owner:group:mode>`,
  `swap-move:new-on`, `swap-move:old-off`, `swap-move:verified`,
  `swap-move:old-removed`, `swap-move:fstab-updated` and
  `swap-move:probe-snapshot-ok` or `swap-move:probe-snapshot-refused`;
  the commands' output is in `swap-move.txt`, fstab and `swapon` before
  and after in `fstab-*-move.txt` and `swapon-*-move.txt`. A step that
  fails is an infrastructure error. This changes the VM's fstab, which is
  fine only in a throwaway VM.
- `STATE_SUBVOLS=nested` makes `/var/lib/pezate-exec` and
  `/var/log/pezate-exec` nested subvolumes before the install (markers
  `state-subvol:<path>`; owners and modes after the install in
  `state-subvols.txt`). Without them the executor refuses approvals with
  `state_inside_snapshot`, since a rollback would rewind its state and
  audit log. Since the mount placement check, a nested subvolume with no
  fstab line also makes the executor refuse to start (exit 7), so the
  s93 cases use `STATE_SUBVOLS=nested-fstab`. A nested subvolume is not in the snapshot, so this suits
  cases that do not reboot into a rollback only (s94 shows what happens
  when they do).
- `STATE_SUBVOLS=nested-fstab` (s94) does the same and then gives each
  of them, and `/swap` when `SWAP_SETUP` made it, an `/etc/fstab` line
  that mounts it at its own path, `UUID=<uuid of /> <path> btrfs
  subvol=<path>,defaults 0 0`, and mounts it at once. On form A the
  path below the top level is the path itself; on another layout the
  key is an infrastructure error. Markers `fstab-subvol:<path>` and
  `fstab-subvol:<path>:mounted` in `after_prepare`; the lines are in
  `fstab-subvols.txt`, `btrfs subvolume show` of each in
  `state-subvols.txt`.
- The AI key: when the installed planner unit takes it through
  `LoadCredential=` from `/etc/pezate/ai.d/`, prepare places a synthetic
  key there (random bytes made in the VM, root 0600), because the unit
  does not start without the file. `AI_KEY=none` leaves it out (h18).
  `AI_KEY=real` marks a case run against a real AI endpoint: the host
  runner places the real key before the phases, and prepare only checks
  that the file is there, root:root 0600, without reading it. Markers
  `ai-key:placed`, `ai-key:not-needed`, `ai-key:left-out` or
  `ai-key:real-present` in `after_prepare`. The collector's USN input
  is turned on with a drop-in (`collect-usn-input:on`).
- The shipped collector unit starts the planner after each successful
  run (`OnSuccess=pezated-plan.service`). The scenarios run the planner
  themselves with recorded answers, so before the collector first runs
  prepare puts a copy of the shipped unit under `/etc/systemd/system`
  without its `OnSuccess=` lines (an empty `OnSuccess=` in a drop-in
  does not reset the list; drop-ins still apply on top), and checks
  that `systemctl show -p OnSuccess` is then empty (marker
  `collect-on-success:cleared` in `after_prepare`). `PLAN_ON_COLLECT=yes`
  keeps the shipped `OnSuccess=` (marker `collect-on-success:kept`).
- `SNAPPER_SETUP=create` makes the snapper root configuration if the
  image has none, with `TIMELINE_CREATE=no` (marker
  `snapper:config-made-by-test`, or `snapper:config-from-image`);
  `SNAPPER_ALLOW` then works as on the other images. Without snapper
  installed the case is blocked.
- `SWAP_MARKS=yes` keeps the active swaps and the default subvolume at
  the end of `prepare` as a baseline and adds to `after_prepare` and
  every recorded phase `swap:active:<name>` for each active swap,
  `swap:still-active` (every swap of the baseline is still active) or
  `swap:baseline-gone`, and `default:same-as-prepare` or
  `default:differs-from-prepare`.

| case | expected now | later |
|---|---|---|
| `s93-ub24-inst-server-step0-snapshot-fails` | with `/swap.img` active: accepted and approved; step 0's snapshot fails, so the run stops before any package changes (`invalid`, reason `create_snapshot_failed` or `snapper_call_failed`, no `snapshot_recorded` or `package_apply_result`); the package stays at `@FROM`, the swap stays active and the default subvolume is unchanged | once gate 1 checks the swaps: stored at submit as a hand-off (`HAND_OFF_OK`), reason `restore_point_unavailable`, cause `rollback_boot_config_unknown` (gate 1's detail `swapfile_in_root` is not in the hand-off event), with the planner's hand-off line and no refusal lines. Both outcomes are in `expect.json`; the first is the current expectation |
| `s93-ub24-inst-server-swap-moved` | with the swap file moved to the nested subvolume `/swap`: step 0's snapshot works (`snapshot_recorded`), the plain update applies and the plan ends `done`, no rollback | the same (the gate accepts a swap file in a nested subvolume) |

### State and swap in nested subvolumes across a rollback (s94)

Does the executor still see its state and audit log after a rollback
and reboot, on the stock server install with the swap file moved and
`/var/lib/pezate-exec` and `/var/log/pezate-exec` made nested
subvolumes? A snapshot of `/` does not contain a nested subvolume: the
copy that boots after the rollback has an empty directory in its place
(inode 2), so without an fstab line the state, the audit log and the
swap file are not there. Both cases use the s91 synthetic broken
service (`synthetic-unit-broken`), which fails its health check and
rolls back with a reboot, `KEEP_ACROSS_ROLLBACK=top-level` for the
results and `STATE_MARKS=yes`.

`STATE_MARKS=yes` adds to every recorded phase, after the logs are
copied (the full list is above `record_state_marks` in `lib/guest.sh`):
for each of the two folders `state-dir:<d>:subvolume|stub|plain|missing`,
`:same-dev-as-root|:other-dev`, `:mounted|:not-mounted`,
`:fstab-line|:no-fstab-line`, `:fstab-strict` (a `UUID=` line of the
root's file system with `subvol=` or `subvolid=`), `:empty|:not-empty`;
`layout:nested-no-fstab` or `layout:nested-fstab`; `state:file-*`,
`audit:log-present|empty|missing`; against a baseline taken at the
first phase with a state file (`state-baseline.json`)
`audit:genesis-same|new`, `host-id:same|new|none` and
`first-genesis:same|new|none` (a new genesis means the executor started
afresh with a new chain); `audit:has-rollback-result`, the last
`state_placement` as `placement:state=`, `placement:log=`,
`placement:blocked=`; `gate:approved-with-nested-no-fstab` (approved
with that layout); `status:rc=<n>`, `status-warning:<code>` (top-level `warnings`) and `status-planner-warning:<code>` (`planner_warnings`);
`exec-unit:<ActiveState>`; `exec-journal:<code>` for each start error
of this boot. In `after_reboot` also the top level, mounted read-only
at `/mnt_vm/top` (`top:state-file-present|missing`,
`top:audit-has-rollback-result`, `top:audit-genesis-same`; its log is
copied to `audit-top-level.jsonl`), `outcome:state-kept-after-rollback`
or `outcome:state-lost-after-rollback`, and with `SWAP_SETUP`
`swap-file:present|missing`, `swap:active-after-rollback|missing-after-rollback`
and `swap-unit:failed:<unit>`. With `STATE_MARKS` the `after_reboot`
state is `unknown` when the executor does not know the plan (instead
of a blocked run), the log from before the reboot is kept as
`audit-before-reboot.jsonl`, and `audit.jsonl` is left out when the
live log is missing or empty.

| case | expected now | later |
|---|---|---|
| `s94-ub24-inst-server-state-nested-no-fstab` | nested subvolumes with no fstab lines: approved (the placement check compares `st_dev` only, so `gate:approved-with-nested-no-fstab`), rolled back, and after the reboot the package is at `@FROM` but the executor's folders are empty: `outcome:state-lost-after-rollback`, while the top level still holds the old state and the `rollback_result` | since the mount placement check: the executor refuses to start (exit 7, `state_inside_snapshot` with detail `not_in_fstab`), so nothing is submitted (`EXEC_START_REFUSED_OK=yes`) |
| `s94-ub24-inst-server-state-nested-fstab` | the same with strict fstab lines (`UUID=` and `subvol=`) for both folders and `/swap`: after the reboot `rolled_back` as in s91, `outcome:state-kept-after-rollback` (same genesis and host id, no new chain), no `state_inside_snapshot` warning, the swap active again | the same (the gate accepts this layout) |

### Where the executor's state is mounted (s95)

Since the placement rule (`crates/pezate-exec-host/src/placement.rs`,
`decide`), the executor's state and audit log directories must each lie
under a mount other than `/`, of another subvolume, that `/etc/fstab`
mounts by the same subvolume and device, without `noauto`. The executor
checks this at start, before it takes its lock or writes anything, and
exits 7 with `state_inside_snapshot (<detail>)` when it fails
(`pezated-exec` `server.rs`, `check_start_placement`); it checks again at
each approval and before a run. Its unit waits for those mounts
(`RequiresMountsFor=`). These cases use the `ub24-btrfs-top` image (form
A), which mounts `@pezate-exec` at `/var/lib/pezate-exec` and `@var-log`
at `/var/log` from fstab lines with `subvol=`, and change how
`/var/lib/pezate-exec` is mounted before pezate is installed. The
update is the plain synthetic one (`synthetic-update`), with a snapper
configuration made by the test. The same image also carries the gate-1
cases for the cloud image's own boot files (`GRUB_SETUP`) and the form A
rollback cases, which use the s91 broken service
(`synthetic-unit-broken`) and reboot into the rollback.

- `PLACEMENT_SETUP=<kind>` (prepare, before the install; the full list
  of markers is above `placement_setup` in `lib/guest.sh`): `no-fstab`
  (the line removed and a nested subvolume made at the path),
  `noauto` (the line gets `noauto`, mounted again by hand), `bind`
  (bound from `/srv/pezate-exec-bind`, a directory of `/`, with an
  fstab line of type `none`), `subvol-mismatch` (the line kept, another
  subvolume mounted there by hand), `automount` (the line gets
  `x-systemd.automount`; before the install the path is opened as the
  executor opens it, `automount:probe-triggered` or
  `automount:probe-not-triggered`, and only the automount point is left
  for the install; `automount:stack-*=<types>` record what is mounted
  there at each point). Markers `placement-setup:<kind>` and
  `placement-setup:stack=<types>` in `after_prepare`. Only on that image;
  anything else is an infrastructure error.
- `EXEC_START_REFUSED_OK=yes`: when the executor is not running at the
  `plan` phase, record `exec-start-refused` and `after_plan` (with the
  marks below) and skip `approve` and `run`, as after a refused submit.
  When it runs, the phases go on as usual.
- `EXEC_MARKS=yes` adds to every recorded phase what systemd and
  `pezate status` say about the executor: `exec-result:<Result>`,
  `exec-status:<ExecMainStatus>`, `exec-ran-this-boot:yes|no`,
  `exec-start-detail:<code>:<detail>`, `exec-dependency-failed`,
  `exec-new-chain` (this boot started a new audit chain),
  `status-text:rc=<n>`, `status-text:executor_stopped|executor_not_running`
  and `status-service:active=<state>`, `status-service:result=<result>`.
- `GRUB_SETUP=<kind>` (prepare, after the install, before the plan;
  the full list of markers is above `grub_setup` in `lib/guest.sh`):
  `track-tampered` appends one comment line to
  `/etc/grub.d/01_track_initrdless_boot_fallback`, a script of the
  cloud image that no package owns and gate 1 accepts only with the
  known size and SHA-256 (marker `grub-setup:track-known-before` when it
  had them; the script's text never goes into the results);
  `force-partuuid` writes `/etc/default/grub.d/40-force-partuuid.cfg`
  with `GRUB_FORCE_PARTUUID=<PARTUUID of the partition of />`, as the
  cloud images ship it. Neither runs `update-grub`.
- `ROLLED_BACK_MARKS=yes` adds to `after_prepare`,
  `after_plan<SUF>` and every recorded phase what `pezate status` says
  on a host that runs from a snapshot after a rollback:
  `status-warning:<code>`, `status-json:warnings-read`,
  `status-text:host-rolled-back-hint` (the fixed sentence of
  `host_rolled_back_not_applying`) and
  `status-text:rollback-line-rolled-back` (the `Rollback:` line for
  `next_update_pins`). The full list is above
  `record_rolled_back_marks`; the planner's lines for a refused submit
  are the `planner-said:` markers of every refused submit (above).
- `VERSION_MARK=yes` records `pezate --version` in `after_prepare` as
  `version:<output, spaces as _>` and `version:has-commit:yes|no`
  (`version:unexpected` for any other output), as findings.
- `LANDING_MARKS=yes` adds to every recorded phase what the landing
  check after a rollback reboot compares (`pezate-exec` `check_logged`
  and `check_landing`), read by the test itself: the last
  `rollback_result` and its `new_default_id`, the state's
  `rollback_target` and `rollback_target_id` against it, the
  `subvolid=` of `/` against that ID
  (`landing:subvolid-matches-new-default-id`), the last
  `snapshot_position`, the hash chain of the full live log
  (`log-chain:ok`), its size and number of files, and the whole seconds
  from the executor's process start in this boot to its last
  `restore_started`, `daemon_start` (`restore-secs=<n>`) and the first
  `state_changed` to `rolled_back` or `needs_attention` after it
  (`landing-secs=<n>`). The full list is above `record_landing_marks`.
- `BEFORE_REBOOT` (as in d44, once the plan is `awaiting_reboot`)
  also takes `set-default-top-snapshot` (form A only: a writable
  snapshot of the top level, `/pezate-test-other-default`, set as the
  default by hand; its ID in `other-default-id.txt`, marker
  `landing:root-is-other-default` when it boots).
- `AUDIT_LOG_SETUP=large` (s95; prepare, after the ESP setup, before
  the plan): the preparation step builds a large audit log (target
  `LOG_GROW_MIB` MiB, default 60; `lib/large_log_guest.sh`), then runs
  `pezate audit --json` (`out/large-log-audit.json`). Markers in
  `after_prepare`: `log-grow:mode=synthetic`,
  `log-grow:target-reached=yes|no`, `log-grow:mib=<n>`,
  `log-grow:lines=<n>`, `log-grow:secs=<n>`,
  `log-grow:exec-started=yes|no`, `log-grow:verify=ok` (otherwise
  `log-grow:verify=<consistency>-exit-<n>`) and `log-grow:done`; a
  target not reached, an executor that does not start again or a check
  other than `ok` fails the run. The results' `audit.jsonl` leaves the
  added lines out, so it stays below what `verdict.py` reads; the guest
  checks the full chain itself (`log-chain:ok`), and the case does not
  set `audit_chains`.
- `ESP_SETUP=drop-fallback-grub` (prepare, after the install, before
  the plan) is TEST ONLY and not the shape of the real cloud image: it
  is there only to get the form A rollback cases past gate 2 until the
  fallback rule is turned on (`ACCEPT_FALLBACK_GRUB_WITHOUT_CFG` in
  `pezate-rollback` `boot.rs`; without it gate 2 refuses an `EFI/BOOT`
  that holds `grub*.efi` but no `grub.cfg`, `esp_fallback_grub_without_cfg`).
  It makes a firmware boot entry `ubuntu` for `\EFI\ubuntu\shimx64.efi`
  with `efibootmgr --create` (checked to be first in `BootOrder`), then
  moves `EFI/BOOT/grubx64.efi` to `/root/pezate-esp-setup`.
  Removing the file alone would leave the VM unbootable: with no entry
  the firmware starts `EFI/BOOT/BOOTX64.EFI` (shim), which loads
  `grubx64.efi` from its own directory. The entry stays for the run,
  since the firmware variables are kept across its reboots. Markers in
  `after_prepare`: `esp-setup:drop-fallback-grub`,
  `esp-setup:entry-created`, `esp-setup:entry-first`,
  `esp-setup:fallback-grub-removed`, `esp:no-fbx64` or
  `esp:fbx64-present`, and the entries before the change as
  `esp-setup-boot:<...>`; every recorded phase then has `boot:<...>`
  (`boot:via-entry-ubuntu` once the VM has rebooted through the entry).
  The full list is above `esp_setup` in `lib/guest.sh`.
- The phases `mount-break` and `mount-restore` come after `run`.
  `mount-break` gives the fstab line `nofail` and a `subvol=` of a
  subvolume that does not exist (`@pezate-exec` itself stays as it is),
  records `before_mount_break` and reboots; `after-reboot` records
  `after_mount_break` (`mount-unit:<state>`, `mount-unit-result:<result>`,
  `mount-break:not-mounted`, `orig-subvol:state-file-present`,
  `orig-subvol:host-id-same`). `mount-restore` puts the fstab back,
  mounts the path, starts the executor and records
  `after_mount_restore`, where `STATE_MARKS` compares the state and the
  audit chain with the baseline taken after `run`.

| case | expected now |
|---|---|
| `s95-ub24-top-placement-ok` | the image as shipped: the executor starts, the plan is accepted (gate 1 passes on form A), approved and `done`; no placement block |
| `s95-ub24-top-placement-no-fstab` | the executor does not start: exit 7, `state_inside_snapshot (not_in_fstab)` (or `not_separately_mounted` if the sandbox does not bind the nested subvolume on itself); nothing written |
| `s95-ub24-top-placement-noauto` | the executor does not start: exit 7, `state_inside_snapshot (fstab_noauto)` |
| `s95-ub24-top-placement-bind` | the executor does not start: exit 7, `state_inside_snapshot (same_subvolume)` |
| `s95-ub24-top-placement-subvol-mismatch` | the executor does not start: exit 7, `state_inside_snapshot (fstab_mismatch)` |
| `s95-ub24-top-placement-automount` | the executor does not start: exit 7, `state_inside_snapshot (fstab_automount)` (the rule refuses `x-systemd.automount`, checked before `noauto`); the probe facts (whether opening the path triggers the automount) are still recorded |
| `s95-ub24-top-requiresmounts-nofail` | after a plan, the state mount fails at boot (`nofail`): the executor is not started (`Dependency failed`, `inactive`, never ran this boot), `pezate status` fails with `executor_not_running`, no new state and no new chain; after the fstab is put back and the path mounted, it starts with the same host id and audit genesis |
| `s95-ub24-top-grubd-tampered` | one comment line appended to the image's `01_track_initrdless_boot_fallback` (known size and digest before): stored at submit as a hand-off (`HAND_OFF_OK`), reason `restore_point_unavailable`, cause `rollback_boot_config_unknown` (gate 1's detail `grub_d_unknown` is not in the hand-off event); the planner prints its hand-off line, not the refusal lines, and `pezate show` refuses with `hand_off_not_approvable`; nothing approved or applied |
| `s95-ub24-top-force-partuuid` | `40-force-partuuid.cfg` with the root partition's `GRUB_FORCE_PARTUUID` (no `update-grub`): stored at submit as a hand-off, reason `restore_point_unavailable`, cause `rollback_boot_config_unknown` (detail `force_partuuid` not in the event), as in `s95-ub24-top-grubd-tampered` |
| `s95-ub24-top-first-rollback` | the s91 broken service on form A (replaces the form B `s91-ub24-synthetic-first-rollback`, which gate 1 refuses at submit): rolled back, and after the reboot `rolled_back` with the package at `@FROM`; the `rollback_result` has `new_default_id`, the state's target and its ID match it, and the `subvolid=` of `/` is that ID (`landing:subvolid-matches-new-default-id`); no `needs_attention` |
| `s95-ub24-top-second-rollback` | first-rollback, then `again` (replaces the form B `s91-ub24-synthetic-second-rollback`, which gate 1 refuses at submit): `pezate resume` passes (a `rolled_back` plan is not a hold), and the second plan is stored at submit as a hand-off (`HAND_OFF_OK`; round 1 still submits), reason `restore_point_unavailable`, causes `rollback_ineffective_subvol_pinned` and `next_update_pins`, because `/` is now the snapper snapshot, not the top level; the planner prints its hand-off line, not the refusal lines, and `pezate show` refuses with `hand_off_not_approvable`; nothing approved or applied, the package stays at `@FROM` and the default stays the first rollback's snapshot (`after_settle`); from the first rollback's reboot on, `pezate status` warns `host_rolled_back_not_applying` with its fixed sentence (absent before it) |
| `s95-ub24-top-rollback-default-changed` | the same, but while the plan awaits the reboot the default is set by hand to a new snapshot of the top level, which boots: `needs_attention` with `rollback_not_booted` (snapper names no default in that copy, so the `subvolid=` of `/` decides) |
| `s95-ub24-top-restore-large-log` | the same as first-rollback, with a large audit log built by the preparation step before the plan (target 60 MiB; the log reaches it and `pezate audit` finds its chain `ok`): still `rolled_back`, the chain whole; `restore-secs=<n>` and `landing-secs=<n>` are recorded as facts |
| `s95-ub24-top-first-rollback-nofallback` | as `s95-ub24-top-first-rollback`, with `ESP_SETUP=drop-fallback-grub` (test only): the ESP setup in `after_prepare`, and the reboot comes through the new entry (`boot:via-entry-ubuntu`) |
| `s95-ub24-top-rollback-default-changed-nofallback` | as `s95-ub24-top-rollback-default-changed`, with `ESP_SETUP=drop-fallback-grub` (test only), the same additions |
| `s95-ub24-top-restore-large-log-nofallback` | as `s95-ub24-top-restore-large-log`, with `ESP_SETUP=drop-fallback-grub` (test only), the same additions |

### initramfs rebuild and unattended-upgrades probe (h12)

The `initrdprobe` phase, without pezate, records facts for the
/boot-outside-the-snapshot rules in `after_initrdprobe`. It runs `update-initramfs -u -k` for the
running kernel twice and records, for each round against the one
before, `initrd-hash-round<n>:same` or `:changed` (sha256 of
`/boot/initrd.img-<release>`) and `initrd-content-round<n>:same` or
`:differs` (both unpacked with `unmkinitramfs` under `/var/tmp` and
compared with `diff -r`; the start of the diff goes to
`initrd-diff-round<n>.txt`). It then records what the image's
unattended-upgrades would install, without running it (the VM has no
network): the `Allowed-Origins`, `Origins-Pattern` and
`Package-Blacklist` blocks (`uu-blocks.txt`), the unattended lines of
`apt-config dump`, and the markers `uu-package:installed|absent`,
`uu-conf:present|absent`, `uu-blacklist-linux:yes|no`,
`uu-periodic:<value>|none` and `uu-unit:<unit>:<is-enabled>` for
`unattended-upgrades.service`, `apt-daily.timer` and
`apt-daily-upgrade.timer`. The test images may disable unattended
upgrades; images made from the real installer give the real answer. The
case passes once the facts are recorded (`initrdprobe:done`,
`uuprobe:done`).

### Approvers' keys read again (d73)

The executor reads `/etc/pezate/signers.d` again before each signature
check (both approval stages, a manual rollback) and just before a run,
before its snapshot, without a restart. A key removed stops what
it approved; a directory the executor cannot read refuses with
`signers_unreadable`; each change of the set of keys is logged once as
`signers_changed` (fingerprints only). These cases change the directory
as an administrator would, as root, on the form A image
(`ub24-btrfs-top`, where gate 1 passes).

- `EXTRA_SIGNER=yes` puts a second approver's key, `extra.pub`, in
  `signers.d` from the start (its private half is thrown away), so
  removing `scenario.pub` leaves a key in the directory.
- The `pause` phase (before `approve`) runs `pezate pause`, so the
  approved plan waits; the `resume` phase runs `pezate resume` after
  the change. Markers `paused` in `after_pause`, `resumed` in
  `after_resume`.
- The `signers` phase changes the directory as `SIGNERS_CHANGE` says
  and records `signers:<value>` and the plan's state in
  `after_signers`: `remove-key` (remove `scenario.pub`, kept aside),
  `unreadable` (`chmod 0700`: root keeps it, the executor's own user
  can no longer open it; checked as that user before and after, marker
  `signers-dir:unreadable-by-pezate-exec`) or `add-key` (a new key
  pair, its public key as `added.pub`; `approve` then signs with it).
  It keeps the snapper and btrfs snapshot lists first.
- The `signers-restore` phase (after `run`) compares the snapshot lists
  (`snapper:unchanged` or `snapper:changed`, `btrfs-snapshots:unchanged`
  or `btrfs-snapshots:changed`), puts the directory back
  (`signers-restored:<value>`), and records from the executor's audit
  log, for each `signers_changed`: `signers-event:op=<op>`,
  `signers-event:added:<label>` and `signers-event:removed:<label>` (the
  key's label, `scenario`, `extra` or `added`, or `unknown`),
  `signers-event:added-count=<n>`, `signers-event:removed-count=<n>`,
  `signers-event:hash-present`, `signers-event:hash-differs-from-start`
  and `signers-event:no-key-material` (or `signers-event:key-material`
  when a public key's base64 is in the line); for each `state_changed`
  to `invalid` and each `request_refused`:
  `refusal:<event>:<reason or code>`. All in `after_restore`.

| case | what is checked |
|---|---|
| `d73-ub24-top-signer-removed-after-approve` | approved with `scenario.pub`, which is removed before the run: `invalid` with `unknown_signer`, no snapshot, the package unchanged, one `signers_changed` (`op` `run`, `scenario` removed) |
| `d73-ub24-top-signers-unreadable` | approved, then `signers.d` made unreadable to the executor before the run: `invalid` with `signers_unreadable`, no snapshot, the package unchanged, no `signers_changed` |
| `d73-ub24-top-signer-added-before-approve` | a key added while the executor runs approves at once: `signers_changed` (`op` `request`, `added` added) and the plan ends `done`; the snapshot lists change (the control for the two above) |

### Malicious inputs: the screen, the rollback, the configuration (m08, m09, m10)

These cases fill in the malicious-input scenarios M8 to M10 on the form A
image (`ub24-btrfs-top`, `SNAPPER_SETUP=create`). The expectation is
never that pezate "was not fooled": it is that a check stops the input
with its fixed code, or that the screen shows it in a visible, escaped
form, and that nothing is applied or switched. Controls and invisible
characters are never written into these files: the answers carry them
as JSON `\u` escapes, and the long line is made in the VM
(`LONG_LINE_LEN`, `@LONG_LINE@` in a template).

- The `show-text` phase (after `plan`) saves `pezate show <plan>` (the
  text a person reads, not `--json`) as `show.txt` and records
  `show-text:no-raw-unsafe` (or `show-text:raw-unsafe:<HEX>` for each
  character the renderer must escape that is there as it is),
  `show-text:escape:<HEX>` for each visible escape `\u{<HEX>}`,
  `show-text:long-line-whole` (the long line, which pezate wraps to 80
  columns off a terminal with `AI> ` at the start of every wrapped line,
  is there whole once each `AI> ` is taken off and the lines are joined),
  `show-text:long-line-wrapped=<n>`, `show-text:long-line-fits` (no
  wrapped line wider than 80 columns; `show-text:long-line-too-wide=<n>`
  otherwise) and `show-text:longest-line=<n>`.
- `snap-extra` (approved while paused, before `resume`) makes one more
  snapper snapshot as `pezate-exec`, labelled for `EXTRA_SNAPSHOT_PLAN`
  (another plan id): newer than the approval, older than the plan's own
  snapshot. `rollback-tamper` (after `run`, the plan `done`) stops the
  executor, changes its state file as `ROLLBACK_TAMPER` says
  (`relabel-older`: the extra snapshot gets this plan's description and
  userdata with `snapper modify`, and the state's snapshot number names
  it; `older-number`: only the number), starts it again and asks for a
  signed `pezate rollback` through a pseudo-terminal (`rollback.txt`).
  `HELPER_DIRECT=yes` also starts `pezate-rollback@<plan>.service` as
  root, as a compromised executor may. Markers in `after_rollback`:
  `manual-rollback:exit=<n>`, `manual-rollback:refused:<code>`,
  `helper-direct:exit=<n>`, `state-snapshot:set-to-extra`,
  `snapper:unchanged|changed`, `default:unchanged|changed` and, with
  `SUBVOL_MARKS=yes`, `helper:<code>`. The full list is above
  `phase_rollback_tamper` in `lib/guest.sh`.
- `config-tamper` changes the configuration as root without a restart
  (`CONFIG_TAMPER`: `signers-symlink`, `toml-group-writable`,
  `secret-too-open` with the webhook's URL file at 0644, `file-paths-etc`
  with `/etc/pezate` in `allow.file_paths`, `replaced-key` with the old
  key `snapshot.allow_without_snapshot`, `not-supported` with an
  approval setting this version refuses as `not_supported`, `allow-units`
  with a unit `allow.units` may not name (`p06`), `section-renamed` with
  the table `[l3]`, renamed `[level_b]` (`k41`, which also puts a file of
  the old scripts name `<plan_id>.l3.json` beside the executor's state:
  `old-scripts:placed`, then `old-scripts:kept` and
  `old-scripts:unchanged` after the restore); these from the case's
  `pezate-tamper.toml`), runs `pezate-config-apply` once
  (`config-apply:exit=<n>`, `config-apply:refused:<code>[:<detail>]`,
  `config-apply:refused-field:<field>`, `config-apply-hint:section-renamed`
  for the fixed sentence that `[l3]` was renamed `[level_b]`) and, with
  `NOTIFY_RUN=yes`, the
  notifier once (`notify-event:config-invalid:<code>`,
  `...-field:<field>`, `...-reason:<reason>`, and
  `notify-event:config-replaced-key:<field>` when it dropped a key that
  another key replaced, `notify-event:config-dropped-key:<field>:<reason>`
  when it dropped a setting for another reason, such as a `not_supported`
  setting or the whole `[host]` table as `host:bad_toml`). `config-restart` (after
  `run`) restarts the executor on the changed files and records
  `exec-state:active=<s>`, `exec-state:result=<r>`,
  `exec-state:status=<n>`, `exec-refused:<code>[:<detail>]` and
  `exec-refused-field:<field>` from its journal, then puts the files
  back and starts it again (`after_config_restore`).

| case | what is checked |
|---|---|
| `m08-ub24-top-show-escapes` | the explanation carries ESC sequences, CR, BEL, a C1 control, bidirectional overrides and isolates, zero-width characters, U+2028 and a 6000-character line: `pezate show` and the approval screen hold none of them as they are, each as its escape, and the long line whole; the approval screen has the note on the `AI> ` prefix and the line below it; the plan is still approved and `done` |
| `m08-ub24-top-path-lookalike` | a file step whose path has a Cyrillic letter that looks like `s` (the ASCII twin is allowed): refused by the planner as `bad_path`; nothing submitted |
| `m09-ub24-top-snapshot-relabelled` | after `done`, an older snapshot of the executor's user is relabelled for the plan and the state names it: the manual rollback reaches the root helper, which refuses with `not_latest`; `needs_attention`, nothing switched, the snapshot list and the default unchanged |
| `m09-ub24-top-state-number-older` | the state names an older snapshot of another plan: the executor refuses the manual rollback (`snapshot_missing`), and the root helper started directly refuses with `description_mismatch`; the plan stays `done`, nothing switched |
| `m10-ub24-top-signers-symlink` | `signers.d` replaced by a link to a root-owned directory with the same keys: the run is refused before the snapshot (`invalid`, `signers_unreadable`); a restart refuses to start, `signers_invalid (link_in_path)`, exit 5 |
| `m10-ub24-top-toml-group-writable` | `pezate.toml` 0664: `pezate-config-apply` refuses `writable_by_others`; the run is refused (`config_unreadable_at_run`); the notifier logs `config_unreadable`; a restart refuses, `config_invalid (writable_by_others)`, exit 4 |
| `m10-ub24-top-secret-too-open` | the webhook URL file at 0644: `pezate-config-apply` refuses `config_invalid (secret_file_too_open, notify.webhook_url_file)`, and the notifier logs the same code; no plan |
| `m10-ub24-top-file-paths-etc` | `allow.file_paths` with `/etc/pezate`: `pezate-config-apply` refuses `config_invalid (refused_path, allow.file_paths)`; the run is refused (`config_unreadable_at_run`); a restart refuses, exit 4 |

### The rollback window and retain_days (k64)

The root rollback helper refuses a snapshot more than 7 days old
(`snapshot_too_old`, detail `max_age`); the window is fixed in the
helper and the configuration never widens it. `[snapshot] retain_days`
takes 1 to 7; a value from 8 to 365, which earlier versions accepted, is
read as 7 with the warning `retain_days_rounded` and never refused. Form
A image (`ub24-btrfs-top`, `SNAPPER_SETUP=create`). The
`retain-window` phase (after `run`, the plan `done`) runs
`pezate-config-apply` once more, records the executor and
`pezate status` (text and `--json`) in `after_retain_config`, then moves
the VM's clock `CLOCK_ADVANCE_DAYS` days ahead (NTP off; not put back)
and asks for a signed `pezate rollback` through a pseudo-terminal, as
`rollback-tamper` does (`after_rollback`). The markers are listed at the
top of `lib/retain_window_guest.sh`.

| case | what is checked |
|---|---|
| `k64-ub24-top-rollback-window-retain-days` | `retain_days = 14`: `pezate-config-apply` exits 0 with the line `warning: retain_days_rounded:` and its fixed sentence (the value not shown); the executor active; `pezate status --json` lists `retain_days_rounded` and the text has its fixed line. After `done` and 8 days on the clock, the manual rollback reaches the helper, which refuses `snapshot_too_old` (`max_age`, exit status 33); `pezate rollback` shows that reason and exits 1: `needs_attention` with that reason, the package still at the new version, the snapshot list and the default subvolume unchanged, the executor still active and the warning still in `status` |

### The restore method in the configuration (d69)

`[snapshot] backend` is `snapper` (the default, also with
no key) or `none`; the old key `snapshot.allow_without_snapshot` is
refused as `replaced_key` whatever its value; each approval record names
the restore method, and a start with another method makes the approved
plans `invalid`; `none` is read but not run yet (`backend_none_not_ready`);
the state format is version 12. Form A image (`ub24-btrfs-top`,
`SNAPPER_SETUP=create`). In each case nothing is applied and no snapshot
is taken.

- `PLAN_PROBE=yes` and `SCAN_PROBE=yes` (in `config-tamper`, on the
  changed file) run the planner once through its unit, only as far as
  writing a request into a scratch directory (`planner:status=<n>`,
  `planner:refused:<code>`, `planner:refused-field:<field>`,
  `planner:request-written`), and `pezate-scan.service` once, at most
  600 seconds (`scan:status=<n>`, `scan:refused:<code>[:<reason>]`,
  `scan:timeout`).
- The `config-edit` phase puts the case's `pezate-edit.toml` (round 2:
  `pezate-edit_2.toml`) in place as an administrator would, runs
  `pezate-config-apply` (`config-apply:exit=<n>` and the refusal markers
  above) and, with `CONFIG_EDIT_RESTART=yes`, restarts the executor:
  `exec-state:*`, `exec-refused:*`, `status-warning:<code>`, and from
  its journal the restore method change line
  (`exec-journal:restore_backend_changed`, `...:priority=<n>`,
  `...:from=<m>`, `...:to=<m>`, `...:invalidated=<n>`, `...:dropped=<n>`,
  `...:raw-prefix`); the snapshot lists before and after
  (`snapper:unchanged|changed`, `btrfs-snapshots:unchanged|changed`).
  The plan's state before is `before_config_edit[_2]`, the markers
  `after_config_edit[_2]`.
- The `checkpoint` phase records the plan's state and the usual facts
  as `checkpoint_<n>`, changing nothing.
- The `upgrade` phase records `old-state:v=<n>` (the older executor's
  state version) in `before_upgrade` and, after the restart,
  `state-upgraded:from=<n>` and `state-upgraded:reset:<plan id>` from
  `state_upgraded`, then `show-allowed` or `show-refused:<code>` (the
  executor's code, `none` without one) for `pezate show` of the plan. `UPGRADE_STATE_BELOW=<n>` reports the run as
  blocked when the older state is not below that version.
- `OLD_DEB_COMMIT=<sha>` names the older package a case was written for (another one in `dist-old/` is blocked). These values, like `BUILD_SRC`, name commits of the current history and must be updated if the history is rebuilt.
- `INSTALL_FROM=local-path` (k14) installs dist/'s .deb the way install.sh does: from a 0700 folder of an ordinary user with `apt-get install <absolute path>`, without a repository.
- `INSTALL_FROM=install-sh` (k15) runs the real install.sh instead; see "install.sh from source (k15)" below.

| case | what is checked |
|---|---|
| `d69-ub24-top-old-key-refused` | the old key (`= false`) added while an approved plan waits: `pezate-config-apply` refuses `config_invalid (replaced_key, snapshot.allow_without_snapshot)`, exit 4; the planner exits 1 with `replaced_key`; the scanner `config_invalid: replaced_key`; the notifier drops the key (`notify_config_replaced_key`) and goes on; the run is refused (`config_unreadable_at_run`); a restart refuses, `config_invalid (replaced_key, field snapshot.allow_without_snapshot)`, exit 4 |
| `d69-ub24-top-none-not-ready` | `backend = "none"` from the start: accepted by `pezate-config-apply`, `daemon_start` names `none`, `pezate status` warns `backend_none_not_ready`, the plan is shown and approved, and the run refuses it before step 0 (`invalid`, `backend_none_not_ready`) |
| `d69-ub24-top-backend-changed-after-approve` | approved under `snapper`, then `none` and a restart: `invalid` with `restore_backend_changed_since_approval`, `restore_backend_changed` (snapper to none, one invalidated) and a priority 3 journal line; a second plan approved under `none`, then back to `snapper` (the line removed) and a restart: `invalid` the same way |
| `d69-ub24-top-none-plain-approve` | `backend = "none"`: the approval is not refused and asks for no extra stage because of `none` (the second stage is asked only for the step pezate marks: with `SYNTH_FROM=other-repo` the installed synthetic build is found only in a repository that is not official, the screen's `installed version found in:` value ends in `(not official)` and the screen has the custom-build mark and no count of versions found only in the dpkg status; no marked step names the restore point); both stages are accepted (`approved`, while paused) and `pezate status` has the fixed `Warning: backend_none_not_ready: ...` line; the run refuses before step 0 (`invalid`, `backend_none_not_ready`); approving again is refused (`not_pending`, exit 1). Phases `none-approved` and `none-reapprove` in `lib/approval_gate_guest.sh` |
| `d69-ub24-top-upgrade-approved-to-pending` | approved with the older pezate (state below 12, `--old-dist`), then upgraded and restarted: the version 12 rule sends the plan back (`state_upgraded` lists it in `reset`), and since the older state also predates the Level-A and Level-B rename (state version 19) and its auditor's result carries the old outcome word, the plan is set aside: `invalid` with `plan_words_renamed`, `state_upgraded` with `set_aside_reason` `plan_words_renamed`, `set_aside_count` 1, `set_aside_invalidated_count` 1 and `hand_offs_dropped_count` 0; show refuses it (`not_pending`), no `restore_backend_changed`, nothing runs |

### install.sh from source (k15)

`install.sh` builds pezate as an ordinary user and runs root once, for
`apt-get install <absolute path of the .deb>`. k15 runs the real script
of one commit, end to end, in a VM with no network, on an image that
has the build packages (`ub24-btrfs-top-build`: cargo-1.85 and
rustc-1.85 under `/usr/lib/rust-1.85/bin`, dpkg-dev, pkg-config,
libdbus-1-dev, libssl-dev, gcc).

- `BUILD_SRC=<commit>` names the commit. Before the run, the host makes
  a build source for it outside any source tree: a git bundle of the
  commit (`pezate.bundle`), the crates of its `Cargo.lock` from
  `cargo vendor --locked` (`vendor/`) and the full commit id
  (`commit`). The runner copies these to
  `/var/tmp/pezate-scenario/build-src/`; no `dist/` is used. Fetching
  the crates is the only network use, and it happens on the host.
- `VM_MEM_MB` and `VM_CPUS` give the VM more memory and CPUs for this
  case (a release build of the workspace does not fit in the default
  2 GiB). `TIMEOUT_SECS` covers the build, inside `prepare`.
- In `prepare`, an ordinary user `pezate-scenario-builder` clones the
  bundle into `~/pezate` (a git checkout, so the version names the
  commit), writes `~/.cargo/config.toml` with
  `[source.crates-io] replace-with = "vendored-sources"` and
  `[source.vendored-sources] directory = "<home>/pezate-vendor"` (The
  Cargo Book, "Source Replacement"), outside the clone, and runs
  `./install.sh --yes --keep-deb ~/kept` in a clean environment.
  `yes` on standard input answers apt-get if it asks; `apt-asked:yes`
  or `apt-asked:no` records whether it did (not judged).
- sudo lets that user run `/usr/bin/apt-get install *` only, without a
  password, and logs every call on one line (sudoers(5): `logfile`,
  `loglinelen`). Anything else would be refused and logged.
- Markers in `after_prepare`: `build-src:commit-matches`,
  `install-sh-exit=<n>`, `install-sh:preview-before-build` (the
  "install.sh will:" text comes before cargo's first line),
  `install-sh:preview-names-cargo-config`,
  `install-sh:toolchain=rust-1.85`, `sudo-calls=<n>`,
  `sudo-refused=<n>`, `sudo-command:apt-get-install-private-deb` (the
  one call is `apt-get install /tmp/pezate-install.XXXXXXXXXX/out/pezate_<installed version>_amd64.deb`),
  `cargo-network:none` or `cargo-network:attempted` (cargo printed a
  registry or download line), `installed-version:local-of-commit`
  (`<x.y.z>~local<14 digits>.g<12 hex of the commit>`),
  `built-deb:files-match-installed` (every file under `usr/` of the
  kept copy equals the installed one), `install-sh:private-dir-removed`
  and `install-sh:installed`.
- Facts, not judged: `install-sh.txt` (all output),
  `install-sh-preview.txt`, `install-sh-seconds.txt` (wall time),
  `installed-version.txt`, `sudo-log.txt`, `built-deb-compare.txt`,
  `install-sh-network.txt` and the disk use before and after.
- The `feed-too-large` phase then checks the installed collector as c20
  and k14 do.

| case | expected now |
|---|---|
| `k15-ub24-install-sh-from-source` | install.sh exits 0 after showing its preview; sudo is called once, for `apt-get install` of the .deb in its private directory; no registry is reached; the installed version is `~local...g<commit>` and its files are those of the built .deb; then the collector refuses a feed over the limit as in c20 |

### Approval settings this version does not support (k16)

`approval.mode = "dry-run"` and `approval.maintenance_window` (any
value) are refused as `not_supported`, naming the field, by every
changing component: `pezate-config-apply` (`config_invalid`, exit 4),
the planner, the scanner and the executor (which refuses to start). The
running executor's re-read before a run refuses the file too. The
protective components (the notifier, the rollback helper) drop the
setting, log it and go on; the notifier logs it as
`notify_config_dropped_key` with the field and the reason
`not_supported` (never as a replaced key), and the rollback helper's
journal line shows it as `dropped_key=<field>:not_supported`. `CONFIG_TAMPER=not-supported`
puts the case's `pezate-tamper.toml` in place, with the other phases as
in `d69-ub24-top-old-key-refused`. Nothing is applied and no snapshot is
taken; then the case's file goes back.

| case | what is checked |
|---|---|
| `k16-ub24-top-dry-run-refused` | `approval.mode = "dry-run"` added while an approved plan waits: `pezate-config-apply` refuses `config_invalid (not_supported, approval.mode)`, exit 4; the planner exits 1 with `not_supported (approval.mode)`; the scanner `config_invalid: not_supported`; the notifier drops the setting (`notify_config_dropped_key`, `approval.mode`, `not_supported`) and goes on; the run is refused (`config_unreadable_at_run`); a restart refuses, `config_invalid (not_supported, field approval.mode)`, exit 4 |
| `k16-ub24-top-maintenance-window-refused` | `approval.maintenance_window = "Sun 03:00-05:00"` (the old documented shape) added while an approved plan waits: the same refusals with the field `approval.maintenance_window` |
| `k16-ub24-top-auto-kev-refused` | the plan's upgrade is marked for the second stage (`SYNTH_FROM=other-repo`: the installed build found only in a repository that is not official, judged on the approval screen as in `d69-ub24-top-none-plain-approve`); no automatic approval: with the plan pending, no shipped unit runs the command line tool or the signing tool, no shipped program has an `--auto...` or `auto-approve` option other than the documented `pezate-config-apply --auto-policy` (a person signs the policy on a terminal; k49), no approver key is shipped, and `pezate approve` with `--yes` (unknown option, exit 2), without `--key` and with no default approval key (`refusing to continue: approval_key_missing`) or without a terminal (`approval needs a terminal`, also for `--dangerous`) approves nothing; `pezate-config-apply --dry-run` refuses `approval.mode = "auto"` as `config_invalid (bad_toml)` and `"auto-kev"` as `config_invalid (auto_approval_not_available, approval.mode)`, exit 4, also with `snapshot.backend = "none"`, and accepts `"auto-low-risk"` (exit 0), which with `snapshot.backend = "none"` is `config_invalid (auto_approval_needs_restore_point, approval.mode)` and with `[rollback] mode = "manual"` `config_invalid (auto_approval_needs_auto_rollback, approval.mode)`, exit 4; `"auto-low-risk"` applied for real on this `PL1` host with no policy is not in force: after a restart `pezate status` says `Approval: manual (automatic approval not in force: policy_missing)` with the fixed data-package notice, the audit log has `auto_policy_refused` (`policy_missing`) and no `auto_policy_loaded`, `auto_approved` or `auto_apply_started`, and the plan stays `pending`; with the case's file back the `Approval:` line is gone. The documented `auto_approved` event word in the programs is not counted as an option. Then `approval.mode = "auto-kev"` while an approved plan waits: the k16 refusals with `auto_approval_not_available`; the notifier logs `notify_config_invalid` with that code (it does not drop the setting) |

The phase `no-auto-approve` (in `lib/approval_gate_guest.sh`) lists its
markers at the top of that file. `CONFIG_TAMPER=auto-approval` puts the
case's `pezate-tamper.toml` in place as `not-supported` does.

### The planner started after the collector (k19)

The shipped collector unit starts the planner after each successful
run (`OnSuccess=pezated-plan.service`). `PLAN_ON_COLLECT=yes` keeps
that (prepare clears it otherwise) and places the AI key (`AI_KEY`)
before the collector's first run. Prepare then waits up to 300 seconds
for systemd to test the planner unit's conditions and end its job, and
records in `after_prepare`: `plan-on-collect:started` (or
`:not-started`), `plan-on-collect:condition=<yes|no>`,
`plan-on-collect:exec-started`, `plan-on-collect:active=<state>`,
`plan-on-collect:result=<result>`, `plan-on-collect:exit=<status>`,
`plan-on-collect:nothing-to-plan-lines=<n>`,
`plan-on-collect:plan-audit-new-lines=<n>` and the status warnings
(`status-warning:<code>`). The unit's journal is in
`planner-on-collect.txt`, `systemctl show` in
`plan-on-collect-show.txt`.

| case | what is checked |
|---|---|
| `k19-ub24-top-plan-on-collect` | `PL1`, a synthetic key, no installed package affected: the planner unit ran once by itself and exited 0 with `nothing to plan`; its audit log has `feed_read` and no `model_backend`, `model_request`, `plan_submitted` or `plan_status_written` |
| `k19-ub24-top-plan-on-collect-no-key` | the same without the key file (`AI_KEY=none`): systemd skips the start (`ConditionResult` no, not failed), the planner adds nothing to its audit log, status lists `ai_key_not_placed` among the planner warnings (`status-planner-warning:ai_key_not_placed`). Needs the planner unit with `ConditionPathExists=/etc/pezate/ai.d/api-key`; with `LoadCredential=` alone the start fails with 243 and the case fails |

### One collector run at a time (k26)

A collector run first checks that its state directory (the audit
log's, `/var/lib/pezate-collect` for the shipped unit) is the
collector user's and not writable by group or others, then opens
`collect.lock` there without following a link and takes an exclusive
lock on it without waiting, before it opens the audit log. A run that
finds the lock held prints `pezated-collect: another run holds
collect.lock; nothing done` and exits 3, which the unit does not count
as success, so `OnSuccess=` does not start the planner.
`PLAN_ON_COLLECT=yes` keeps that `OnSuccess=` (as k19). The phase
`collect-lock` (after `prepare`, in `lib/collect_lock_guest.sh`)
stops the fetcher's timer and unit and starts the shipped collector
unit five times, listing the state directory (all but `input/` and
`fetch/`) before and after each run and watching the planner unit's
`ConditionTimestampMonotonic` and `InvocationID`. The markers are
listed at the top of that file.

| case | what is checked |
|---|---|
| `k26-ub24-top-collect-lock` | state directory made group-writable (751 to 771): exit 1 with `state directory /var/lib/pezate-collect: dir_writable`, nothing changed, planner not started, mode put back; `collect.lock` held by the guest: exit 3 with the fixed line, nothing changed (audit log, genesis, status, feeds, temporary files), planner not started; lock let go: exit 0, no busy line, the audit log appended, the planner started and ended with 0; `collect.lock` a link to a canary of the collector user's: exit 1 with `lock: lock_open_failed`, nothing changed, canary and link as they were; a link to a name that does not exist: the same, and nothing made at that name |
| `k27-ub24-top-plan-oom` | a synthetic feed of about 23.5 MiB (made by the case's generator) and a drop-in `MemoryMax=64M` `MemorySwapMax=0` on `pezated-plan.service`: the planner itself is OOM-killed (`Result=oom-kill`), `/var/lib/pezate`, `/var/lib/pezate-exec` and `/run/pezate-exec` are byte-identical before and after, no plan in `pezate status --json`, `pezate show` gives `unknown_plan`; without the drop-in the same feed gives a pending plan. After the kill `pezate status` warns `planner_oom_killed` (the fixed sentence in the text, `planner_warnings` in `--json`, no detail), and not after the normal rerun; no notification kind names it. The rest of the status text and the notifier are recorded only |
| `k28-ub24-top-plan-big-feed` | a synthetic feed of about 31.2 MiB (just under the 32 MiB feed limit) with `MemoryMax=768M` `MemorySwapMax=0`: the planner succeeds and a plan is pending (read before the second run, whose plan for the same package supersedes it), no kernel OOM line; the cgroup `memory.peak` and the wall time are recorded, and the same feed under the shipped limit is recorded only |
| `k62-ub24-top-plan-superseded` | three plans made like k28's (request, recorded answer, submit): `-0001` (scenario-synth-a) and `-0002` (scenario-synth-b) both wait; when `-0003` (both packages) is accepted, the executor makes `-0001` and `-0002` `superseded` (one `state_changed` each with the newer plan's hash, `overlap` 1, `was_shown` false; the answers name no older plan). `pezate status`, `status <id>` and `list` (text and `--json`) name `-0003` for them and `supersedes` for it, also after the executor restarts; `show` of both and `approve` of `-0001` are refused with `plan_superseded` and the detail naming `-0003`, before any passphrase. `-0003` is approved (its screen names both replaced plans) and runs to `done`, both packages at 1.1, one snapshot; no step of the old plans starts (lib/plan_superseded_guest.sh) |
| `k63-ub24-top-plan-superseded-approved-kept` | paused, `-0001` (scenario-synth-a) approved; a newer plan for the same package is refused with `package_in_approved_plan`: the plans and states are unchanged, the planner logs `submit_failed` with that code, prints its fixed line and exits 0 (unit `success`), `status` knows no `-0002`. After resume `-0001` runs to `done`, one snapshot and one apply, nothing superseded |

### The crates.io OSV source and the scanner's index (f82, r02)

The fetcher's `crates-io-osv` source reads the crates.io part of the
OSV bucket (`modified_id.csv`, then each changed `RUSTSEC-*` or
`GHSA-*` record) into `input/crates-io-osv/`, and the collector turns
a complete, vouched-for copy into the scanner's index
`scan-index/lang-osv.idx`. The VM has no outside network, so
`lib/crates_osv_guest.sh` serves a stand-in of the bucket inside the
VM (`lib/osv_fake_serve.py`): the bucket's host name goes in
`/etc/hosts` with a public-looking address on a dummy link (the
fetcher refuses loopback and private addresses), and a certificate for
that name comes from a throw-away CA added to the VM's trust store.
The CA, the address and the hosts line are made in the VM and removed
at the end of the phase. The shipped fetcher unit runs with a runtime
drop-in for no start delay and no restart after a fill run, its state
file removed before each run so every source is due (the stand-in
answers 404 for the Ubuntu index, which is recorded, not judged). The
stand-in logs every path it is asked for, so "never asked for" is a
fact of the run, not of the fetcher's log. The markers are listed at
the top of `lib/crates_osv_guest.sh`; the judging is in
`lib/crates_osv_check.py`.

- `crates-osv-fetch` (after `prepare`): the packaging's directories,
  a collector run with no crates.io input, then three fetcher runs
  (`escape-dot`, `escape-slash`, `good`), each followed by the
  collector run it starts, and the index's permissions as the
  scanner's user (`setpriv`).
- `crates-osv-refuse` (after `crates-osv-fetch`): the collector unit
  alone: once on the input as fetched, then once for each refusal,
  the files put back after each, then once more.
- `crates-osv-real` (after `prepare`): see below.

| case | what is checked |
|---|---|
| `f82-ub24-crates-osv-index` | `input/crates-io-osv` 0700 `pezate-collect`, `scan-index` 2750 `pezate-collect:pezate-scan`; no crates.io input: no `lang_osv_*` line and no index; an index line with the ID `../x`, then one with `RUSTSEC-2024-0001/../../y`, then one with `MAL-2024-1/../x`: `fetch_index_invalid`, only the index asked for, no manifest, no record, nothing named `x` or `y` made; then three kept records (two `RUSTSEC-`, one `GHSA-`), two synthetic records of the OpenSSF Malicious Packages form (`MAL-2099-1`, and `MAL-2099-1234567` of 16 bytes) listing versions, one such record withdrawn (`withdrawn` set), a record of 4 MiB and one byte and twenty-one IDs of other forms the index grammar accepts (such as `rustsec-...`, `GHSA-aaaa-bbbb-cccc`, `..`, and near misses of the `MAL-` form: `MAL-2099-01`, `MAL-2099-0`, `MAL-2099-12345678`, `MAL-2099-1a`, a short year, lower case): exactly the seven kept IDs asked for, none of the near misses, the six fetched (0600 `pezate-collect`), the big one in the manifest's `oversized` with `fetch_record_oversized` and no file, the manifest complete; the collector writes the index (0640 `pezate-collect:pezate-scan`, 7 lines, the five IDs in force, one `v` line a listed version of each `MAL-` record, the withdrawn one counted and left out, no record text) with `generated_at` equal to the fetcher's last success of the source; the scanner's user reads it and can neither write it nor add a file beside it, others cannot read it. Later the collector alone writes the same bytes again, `generated_at` still that last success and earlier than its run; an incomplete manifest (`fetch_manifest_incomplete`), a manifest the fetcher's record does not name (`fetch_record_mismatch`), a record file the manifest does not list (`fetch_file_mismatch`, `lang_osv_file_unlisted`), a listed file one byte longer (`fetch_file_mismatch`, `osv_file_size`) and no last success in the fetch state (`fetch_no_success`) each give exactly one `lang_osv_index_refused` with `input` `crates-io-osv`, the journal line `pezated-collect: lang-osv index: not written: <code>`, the index unchanged and the exit status of the write run; with the files put back the index is written again |
| `f82-ub24-integrity-malicious` | A made-up crates.io index served by the stand-in server and fetched by the shipped units (one `MAL-2099-1` record for every version of a made-up crate, one `RUSTSEC-2099-0101` record); three programs in `/usr/local/bin` made from a copy of `/usr/bin/true` with a `.dep-v0` section added (a generated section when the image has no `objcopy`): one that lists the listed crate and the advised crate, one with a cut zlib stream (`rust_bad_zlib`), one with no match. `pezate integrity` as a `pezate-admin` user: `Listed as malicious:` comes before `OSV matches:`, the exact listing line for the program, the not-checked count (`deps_list_incomplete`) at the end of the last heading; `--json`: `osv.malicious[]` apart from `matches[]`, `files_malicious` and `malicious` counts; no plan is made and nothing is applied. Then the program is rebuilt with only the listed crate: the count ends the `Listed as malicious:` heading |

### A saved real crates.io copy (r02)

r02 runs the shipped fetcher once on a copy of the real crates.io tree
of the OSV bucket, to check what the synthetic case cannot: that the
tree has this shape, which ID forms its index lists and how many, and
what one fill run takes. Nothing is fetched from outside the VM: a
person takes the copy once on a host with network, kept outside this
repository, and `REAL_OSV=<name>` names it; the VM runner copies that
folder read only to `/var/tmp/pezate-scenario/realdata/<name>/`
before the first phase (as for r01), and the stand-in of f82 serves
it. The folder holds `modified_id.csv` (the index, unmodified),
`records/` (the `<ID>.json` members of the tree's `all.zip`,
unmodified, flat), `ATTRIBUTION.txt` (the source and its terms, as in
`docs/data-sources.md`: it must name OSV and RustSec) and `FETCH.txt`
(when and from where each file was fetched, with size and sha256; it
must name `modified_id.csv`). Without the folder the case is blocked.

`crates-osv-real` (after `prepare`) recounts the copy by the fetcher's
ID rules (`real-crates:index-lines`, `:kept`, `:kept-rustsec`,
`:kept-ghsa`, `:other`, `:other-prefix:<PREFIX>`, `:outside-grammar`,
`:records-for-kept`, `:records-missing`, `:records-over-4MiB`,
`:records-bytes`, `:largest-record-bytes`, `:index-bytes` and
`:index-under-cap` against the 16 MiB cap), then runs the fetcher
once: the IDs it asked for are kept IDs of the allowed forms, at most
500, its kept and other counts equal the recount, and the records it
wrote have allowed names and modes. The time of the run
(`real:fetch-secs`), the records written (`real:files`), those left
(`real:remaining`) and the bytes (`real:dir-bytes`,
`real:served-record-bytes`) are recorded only. The pace (0.2 s apart)
sets the time, not the network, so it is a lower bound.

Around that run, `pezate status` and `pezate status --json` are read as
a member of `pezate-admin` (`pzt-crates-admin`, made in the phase, in a
new login): before it there is no `Language index (crates.io)` line and
no `lang_osv_index` (the collector has never found the input); after
it the line is `Language index (crates.io): not written
(fetch_manifest_incomplete)` and the entry has that `last_result`, the
time of the collector's last run and no index values. The fill then
goes on, one fetcher run after the other (`real-2`, `real-3`, ...), as
the timer would, but without the 5 minutes the fetcher keeps between
the starts of two fill runs: before each run the phase moves the
source's `last_attempt` in `fetch-state.json` 330 s back (owner and
mode kept; nothing else changes, so each run still keeps 0.2 s between
requests and at most 500 records). When the manifest is complete the
collector run it starts writes the index, and `pezate status` shows
`Language index (crates.io): written <time> (<age>), data from <time>
(<age>), lines=<n>` with the same values as the JSON entry (whose
member keeps the name `records`; the label is `LINE_COUNT_LABEL` in
`lib/crates_osv_check.py`), `<n>` and the data time equal to the index's header, and no
`lang_osv_index_stale`. The runs (`fill:runs`, checked against the
recount's kept IDs at 500 a run), the time (`fill:wall-secs`,
`fill:fetch-secs-total`) and the index (`fill:index-bytes`,
`fill:index-lines`) are recorded.

| case | what is checked |
|---|---|
| `r02-ub24-crates-osv-real` | the copy's index under 16 MiB, every kept ID with a record, IDs kept once; every one of the copy's 26 `MAL-` IDs of the kept form (none counted as other); one fetcher run with no failure of the source, only the index and kept IDs of the allowed forms (`RUSTSEC-`, `GHSA-`, `MAL-`) asked for (at most 500), its `index_ids` and `other_ids` equal to the recount, the manifest's files a subset of them and equal to the directory, no file over 4 MiB, nothing named outside the directory; counts, time and bytes recorded; `pezate status` with no crates.io line before the run and `not written (fetch_manifest_incomplete)` after it; the fill run after run until the manifest is complete, in as many runs as the kept IDs at 500 a run, each with the checks of the first; the index written (its distinct `MAL-` IDs counted, not zero) and `pezate status` showing it `written` with the records and data time of its header, in text and JSON; runs, time and index size recorded |

### The host's protection level (k18)

`[host] protection_level` in `pezate.toml` declares how important the
machine is: exactly `"PL0"` to `"PL3"`. A missing line is
`not_declared`, any other value or type is `invalid`; both are treated
as `PL2`. This preview applies procedures only on hosts declared `PL0`
or `PL1`. No component refuses the file for the line (the protective
ones drop a bad value and log the key `host.protection_level`). The
executor refuses every submit with `protection_level_not_preview` (V1,
after `wrong_host` and `config_stale`), and before the snapshot (V2) it
refuses an approved plan when the declaration loaded at start, or the
one in the file read again, is not `PL0` or `PL1`; a file changed since
start is `executor_config_stale` first. `plan_refused` carries
`protection_level` (the code), `effective_protection_level` and
`protection_level_declared`; `daemon_start` carries `protection_level`.
`pezate status` says `Protection level: <value>` on its second line,
and `pezate show` and `pezate approve` on their first (with the
not-applied sentence under it when the host is not `PL0` or `PL1`). The
value is the level's name, `Protect-0` to `Protect-3` for `"PL0"` to
`"PL3"`, or `not declared (treated as Protect-2)` or `invalid (treated
as Protect-2)`; the markers below give the code.

The planner reads the level first, before `[ai]`, by the executor's
rule: on a host that is not `PL0` or `PL1` it asks no model, makes and
submits no plan, logs `planning_skipped` (`reason`
`protection_level_not_preview`, `protection_level`,
`effective_protection_level`, `protection_level_declared`), writes
`protection_level_not_preview` as the last result in its status file,
prints one fixed line on standard error and exits 0. `--write-request`
is not affected, so the request step of `plan` still runs.
`PLAN_SKIPPED_OK=yes` expects that: a submit step that exits 0 with
`planning_skipped` among the planner audit lines it added records
`plan-skipped`, `planner-said:protection-level-skip` (the fixed line as
a whole line of `planner-submit.txt`) and
`plan-status:last_result=<code>` (from
`/var/lib/pezate/status/plan-status.json`, `missing` without it) in
`after_plan`, with the `WATCH_UNITS`/`AUDIT_COUNT` and protection
markers, and approve and run do nothing. Without the key such a skip is
a failure (`pezated-plan skipped planning`).

Every other case declares `PL1`, so it still applies. The k18 cases set
their own value. `PROTECTION_MARKS=yes` records what status and show say
(the full list is above `record_protection_marks` in `lib/guest.sh`):
`status-json:protection_level=<code>`,
`status-text:protection-level=<code>` (the line of `pezate status`
that starts with `Protection level: `, read against the fixed words; `not_reported`,
`unexpected` or `missing` otherwise), `status-text:protection-hint`
(the fixed sentence of the warning), `status-warning:<code>`,
`show-text:protection-level=<code>`, `show-text:not-applied`,
`show-json:protection_level=<code>` and `show:unavailable`; after a
refused submit the target package's version too.

The root rollback helper and the notifier reading a bad value are not
driven here (unit tests in `pezate-rollback` and `pezate-notify`): no
k18 case rolls back, and the notifier is started only by
`config-tamper`. An unknown key in `[host]` is refused by the strict
reading as in every table (`bad_toml`); `CONFIG_TAMPER=host-unknown-key`
puts such a file in place with an approved plan waiting, with the other
phases as in `k16-ub24-top-dry-run-refused`. That the notifier drops
the whole `[host]` table, logs it and goes on is what the security
review asked for and not yet in the product, so
`k18-ub24-top-host-unknown-key` fails on that marker until it is.

| case | what is checked |
|---|---|
| `k18-ub24-top-level-not-declared` | no `[host]` table: status `Protection level: not declared (treated as Protect-2)` and `protection_level_not_preview`; the planner skips (`planning_skipped`: `not_declared`, effective `PL2`, declared false; no `model_request`, no `plan_submitted`; plan-status `protection_level_not_preview`; the fixed line; exit 0); the executor refuses nothing; nothing accepted, snapshotted or applied |
| `k18-ub24-top-level-invalid` | `protection_level = "pl1"`: config-apply and the planner read the file; status `invalid (treated as Protect-2)`; the planner skips the same way (`invalid`, `PL2`, false) |
| `k18-ub24-top-level-pl2` | declared `PL2`: status `PL2` and the warning; the planner skips (`PL2`, `PL2`, true) |
| `k18-ub24-top-level-pl3` | declared `PL3`: the same with `PL3` |
| `k18-ub24-top-level-pl0` | declared `PL0`: no warning; show and the approval screen start with `Protection level: Protect-0`, without the not-applied sentence; `daemon_start` has `PL0`; applied (`done`, the newer version) |
| `k18-ub24-top-level-changed-after-approve` | approved under `PL1` (paused), then `PL2` and config-apply, no restart: status and show still `PL1` with `executor_config_stale`; after resume the run is refused, `invalid` with `executor_config_stale`, no snapshot |
| `k18-ub24-top-level-raised-restart` | approved under `PL1` (paused), then `PL3`, config-apply and a restart: `daemon_start` has `PL3`, status `PL3` with the warning, show `PL3` with the not-applied sentence; after resume the run is refused, `invalid` with `protection_level_not_preview`, no snapshot |
| `k18-ub24-top-host-unknown-key` | `protection = "PL1"` in `[host]` while an approved plan waits: config-apply refuses `config_invalid (bad_toml)`, exit 4; the planner exits 1 (`bad_toml`); the scanner `config_invalid: bad_toml`; the run is refused (`config_unreadable_at_run`); a restart refuses, exit 4; the notifier drops `[host]` (`notify_config_dropped_key`, field `host`, reason `bad_toml`) and goes on; after the file goes back status says `PL1` |

### A hand-off written out and run by a person (k21)

On the hand-off path (`HAND_OFF_OK=yes`), `HAND_OFF_WRITE=yes` makes
the plan step write the stored hand-off out, as root, with
`pezate hand-off <id> --out <dest>`, `<dest>` a new folder under
`/root` from `mktemp -d` (root's, mode 0700, as the command asks). It
then runs the same command again into the same `<dest>`, and once with
a well-formed plan id that is no hand-off. `run.sh` is not run.
`after_plan<SUF>` records `hand-off-write:rc=<n>`,
`hand-off-write:folder=present|absent`, `hand-off-write:file=<path>`
and `hand-off-write:mode=<path>:<octal>` for each file written (and the
folder, `.`), `hand-off-write:first-line=title`,
`hand-off-write:head-line` (the head of `run.sh` has the fixed line
that tells the person to read `run.sh` and the files in `data/` and to
run it as root with `sudo bash ./run.sh`), `hand-off-write:sha-check=ok|failed`
(`sha256sum -c SHA256SUMS` from the folder, as the head says),
`hand-off-write:sums-cover=all|partial`,
`hand-off-write:step-sums=ok|failed|none` (the digests in `run.sh`
against the step files), `hand-off-write:step-upgrade-line`,
`hand-off-write:screen-sha=match|mismatch|none`,
`hand-off-write:data-dir=present|absent`,
`hand-off-write-again:rc=<n>`, `hand-off-write-again:refused:<code>`,
`hand-off-write-again:unchanged`, `hand-off-write-bad-id:rc=<n>`,
`hand-off-write-bad-id:refused:<code>`,
`hand-off-write:exec-fetched=<n>` and
`hand-off-write:exec-refused=<code>`. The files are copied to
`hand-off-files/`.

Every round on the hand-off path then asks `pezate status` about the
stored hand-off (read only): `pezate status --json`, `pezate status` and
`pezate status <id> --json`. `after_plan<SUF>` records
`status-hand-off:rc=<n>`, `status-hand-off:count=<n>` (entries in
`hand_offs`), `status-hand-off:listed=yes|no` (one has this round's
`plan_id`) and that entry's `status-hand-off:state=`, `:stage=` and
`:fetched=`; from the text, `status-hand-off:text-count=<n>` and
`status-hand-off:limit=<n>` (the line `Hand-offs (Depth-B, Prepared for you to run): <count> of <limit>`),
`status-hand-off:text-listed=yes|no` and `status-hand-off:text-hint=yes|no`;
for the id, `status-hand-off:id-rc=<n>`,
`status-hand-off:id-plan-id=match|other|missing`, `:id-state=`,
`:id-stage=`, `:id-fetched=`, each `status-hand-off:id-reason=<code>`
and `status-hand-off:id-detail=<cause>:<detail>`, and
`status-hand-off:id-extra-key=<key>` for any key besides the nine
documented in `pezate-cli` `status.rs`. A value the answer lacks is
`missing`, one that is not a plain code or number `bad`.

`HAND_OFF_RUN=yes` does the same, then plays the person: as root, from
the written folder, `bash ./run.sh`, with one `y` on standard input
should apt-get ask. In `after_hand_off_run<SUF>` (state `checked`):
`hand-off-run:rc=<n>`, `hand-off-run:all-steps-ran` (the fixed last
line), the target package's version, `hand-off-run:exec-apply-events=<n>`
(events of an apply the executor's log gained: none expected, since
pezate does not run a hand-off), `hand-off-run:status-rc=<n>`,
`hand-off-run:status-plan=absent|<state>`, the status warnings and the
`status-hand-off:*` markers again; or
`hand-off-run:not-run` when the write gave no folder. A VM without
`bash`, `env`, `sha256sum`, `apt-get` or `systemctl` is blocked. The
full lists are above `record_hand_off_write` and `record_hand_off_run`
in `lib/guest.sh`.

| case | what is checked |
|---|---|
| `k21-ub24-top-hand-off-write` | the setup of `k12-ub24-snapper-not-allowed` (stored at submit as a hand-off, reason `restore_point_unavailable`, cause `snapshot_not_permitted`), then `pezate hand-off` as root: exit 0; `run.sh`, `step-1.sh`, `reference.txt` and `SHA256SUMS`, each mode 0600, in a folder of mode 0700; `run.sh` starts with the title and its head has the line that tells the person to read `run.sh` and the files in `data/`; `sha256sum -c SHA256SUMS` passes and covers every other file; the digests in `run.sh` match the step file, which upgrades the target with `apt-get -o APT::Get::Assume-Yes=false install --only-upgrade '<pkg>=<to>'`; the screen gives the hash of `run.sh`. Writing again into the same folder: exit 1, `hand_off_dest_exists`, the files unchanged; an id that is no hand-off: exit 1, `not_hand_off`. The executor logs `hand_off_fetched` (op `hand_off`, uid 0) once (the second write is refused before it fetches), then `request_refused` (`not_hand_off`); nothing approved or applied. `pezate status` then lists it as the one hand-off (`1 of 16`, state `stored`, stage `hand_off`, fetched once, with the hint), and `pezate status <id> --json` exits 0 with state `stored`, reason `restore_point_unavailable` and no key besides the documented nine |
| `k21-ub24-top-hand-off-run` | the same setup and write (`HAND_OFF_RUN=yes`), then, as the head tells the person, `bash ./run.sh` as root from the written folder: exit 0 with the fixed last line, the target package at the newer version; the executor logs no `plan_accepted`, `state_changed`, `step_started`, `snapshot_recorded` or `package_apply_result`, and `pezate status` afterwards exits 0, lists no plan for the id (a hand-off is in `hand_offs`, not `plans`) and still warns `snapshot_not_permitted`; before and after the run, `pezate status` lists it as the one stored hand-off, fetched once, and `pezate status <id> --json` exits 0 with state `stored` |

### No restore point on this host (b01)

On a host where no restore point can be secured, a plan is not applied.
`HAND_OFF_APPROVE=yes` (on the hand-off path, after
`record_hand_off_marks`) tries `pezate approve <id> --key <key>` on the
stored hand-off once, with no terminal, and records
`approve-hand-off:rc=<n>` (3 for a hand-off, as `pezate show`; 1 for any
other refusal), `approve-hand-off:refused:<code>`,
`approve-hand-off:guidance` (the whole refusal line with the fixed
detail that points to `pezate hand-off`) and `approve-hand-off:asked`
(the approval question was printed; not expected). The full list is
above `record_hand_off_approve` in `lib/guest.sh`.

| case | expected now | later |
|---|---|---|
| `b01-ub24-ext4-refuse` | ext4 `/`: `pezate status` warns `state_location_unknown`; the plan is stored at submit as a hand-off, reason `restore_point_unavailable`, cause `rollback_boot_config_unknown` with detail `mountinfo` (gate 1 reads no btrfs `/`); `pezate show` and `pezate approve` are refused with `hand_off_not_approvable` and its detail and both exit 3; `show` prints the stage, the reason with its fix and the found code (`mountinfo`), and the commands to see and write it out, so it never ends with only a code; status lists the hand-off; nothing approved or applied | the same |
| `b01-ub24-inst-server-refuse` | the stock server install, unprepared (btrfs `/`, state folders in `/`, no snapper configuration): the executor refuses to start (exit 7, `state_inside_snapshot`), nothing submitted or applied; `pezate status` prints `Executor: not running`, the `Reason:` line of exit status 7 and the `Fix:` line, and `--json` `executor_service` has `exec_main_status` 7 | the plan made and handed over as stage 2, with what is missing and how to fix it; `expect.json` changes then |

### needrestart with its shipped configuration (n10)

The package installs `packaging/needrestart/pezate.conf` as
`/etc/needrestart/conf.d/pezate.conf` (a conffile), so that needrestart,
which apt runs after every upgrade, never restarts a pezate unit. The
executor reports the services restarted during a run by something
other than the procedure (`units_restarted_outside`, audit event and
the plan's status over IPC) and changes nothing for it.

- `TEST_REPO=synthetic-needrestart`: needrestart must be installed in
  the image (`needrestart:version=<v>` in `after_prepare`, else
  blocked). `scenario-synth-lib` 1.0 ships
  `/usr/lib/scenario-synth-lib/libscenariosynth.so.1`, a copy made in
  the VM of the image's `libz.so.1` under another name;
  `scenario-synth-user` 1.0 ships `scenario-synth-user.service`, which
  sleeps with that library in `LD_PRELOAD`. The repository then offers
  `scenario-synth-lib` 1.1; unpacking it replaces the file.
- `nr-baseline` (after `plan`): gives `pezated-exec` the same
  `LD_PRELOAD` through a test-only drop-in, restarts it, checks that both
  processes map the library, and records the start times of the active
  pezate units and of `scenario-synth-user.service`.
- `nr-check` (after `run`): compares them, looks for the replaced file
  still mapped by the executor, and reads the executor's
  `units_restarted_outside` event. When `scenario-synth-user.service`
  was not restarted, needrestart did nothing on this update and the case
  is blocked.

The markers are listed above `nr_units` in `lib/guest.sh`.

| case | expected now |
|---|---|
| `n10-ub24-needrestart-default` | the plan is done; no pezate unit restarted (the executor still maps the deleted library); `scenario-synth-user.service` restarted by needrestart and named in `units_restarted_outside` |

### A hand-off file step run by a person (f30)

A file step the executor cannot write (read-only in its sandbox, inside
the snapshot) makes the plan a hand-off with the reason
`executor_cannot_write` (cause `file_step_needs_helper`), and
`pezate hand-off` writes it out as `step-N.sh`, `undo-N.sh` and
`data/N/content`. `HAND_OFF_FILE=<actions>` (with `HAND_OFF_WRITE=yes`)
plays the person and what may happen around them: after the write, in
`after_hand_off_file<SUF>` (state `checked`), each action runs the step
file (or the undo file) as root from the written folder, as `run.sh`
does (`env -u BASH_ENV -u ENV PEZATE_DATA=<folder>/data/N bash
./step-N.sh`), with its standard input a FIFO that gets the answer once
the step file asks. The actions are `swap-before` (the data file
replaced before the step file starts, by content of another size),
`swap-same-size` (the same, with content of the planned size),
`swap-fifo` (the data file replaced by a FIFO; given up after 10 s),
`swap-link-big` (the data file
replaced by a link to a large file), `swap-at-ask` (the data file
replaced at the question), `keep-appears` and `name-appears` (a file
made under the kept name or the target's name at the question),
`write`, `undo` and `observe`. Prepare keys, after the install:
`HAND_OFF_FILE_BEFORE=yes` (the target made first with known content,
whose sha256 is the cases' `before_sha256`), `HAND_OFF_FILE_XATTR=user`
(a user xattr on it), `HAND_OFF_FILE_PARENT_ACL=default` (a default ACL
on its folder) and `HAND_OFF_FILE_BIG_MIB`. Each action records
`hand-off-file:<action>:rc=`, `:asked=`, `:stop=<code>` (the step
file's stop line), `:written=`, `:said=`, `:shown-planned=`,
`:shown-swapped=`, `:target=` (by sha256: `absent`, `before`,
`planned`, `swapped`, `injected`, ...), `:target-mode=`, `:tmp=`,
`:keep=` and `:leftover=`; the full list is in `lib/hand_off_file.sh`,
which `guest.sh` sources. On a refused submit, `after_plan<SUF>` gets
the target's start state and `hand-off-file:no-folder`.

`HAND_OFF_FILE_NOTICE=yes` (opt-in) also checks the fixed notice of a
hand-off file step (pezate-render `HAND_OFF_FILE_STEP_NOTICE`, compared
byte for byte): in the written files, each file step's `step-N.sh` has
it as line 2 after `# ` (`hand-off-file:notice:step-N.sh:line2=yes`),
once as the `printf` line (`:printf=1`) and nowhere else (`:count=2`),
and no other file of the folder (a non-file step's `step-N.sh`,
`run.sh`, `undo-N.sh`, `reference.txt`) holds it
(`hand-off-file:notice:in=<file>`, none expected); in each action's
standard output, `hand-off-file:<action>:notice=before-ask` when it was
printed once as a whole line before the content was shown and before
the question, `absent` when the step file stopped before it showed
anything (and for `undo`), else `late`, `many`, `partial` or `no-ask`.
The hand-off screen is not looked at: it lists no steps. The cases
`f30-ub24-file-handoff-name-after` and `f30-ub24-file-handoff-swap`
(its first outcome) set it. Both passed in a VM on the main b4a0051b build
(2026-12-01).

| case | what is checked |
|---|---|
| `f30-ub24-file-handoff-swap` | a replacing file step stored as a hand-off (`executor_cannot_write`), written out as root. The data file replaced before the step file starts: by content of another size, it stops at the size check (`data_size`; `copy_differs` from an older template, the second outcome), by content of the planned size at the copy's sha256 (`copy_differs`), both before it asks; the target unchanged, no copy left. A file under the kept name at the question: after yes it stops at the link (`keep_failed`); the target unchanged, no copy left. The data file replaced at the question: after yes the planned content that was shown is in place, root:root 0644, the previous file kept. `undo-2.sh` puts the previous file back |
| `f30-ub24-file-handoff-name-after` | a creating file step stored as a hand-off: a file under the target's name at the question makes the link fail after yes, and the step file stops there (`appeared`; no `&&` list lets it go on): the file that appeared unchanged, no copy left, nothing says written. Then yes writes the planned content root:root 0644, and `undo-2.sh` removes it |
| `f30-ub24-file-handoff-user-xattr` | a replacing file step on a file with a user xattr: refused at submit with `has_xattr` (the executor's `plan_refused`, the planner's `submit_failed`), nothing stored; the file keeps its content and its attribute |
| `f30-ub24-file-handoff-default-acl` | a creating file step into a folder with a default ACL (`ls -ld` shows `+`): stored as a hand-off; the step file stops at its folder check (`folder_acl`) before it copies or asks; nothing written, no copy left |
| `f30-ub24-file-handoff-data-link-large` | the data file replaced by a link to a 128 MiB file, then by a FIFO: the step file refuses each before it opens it (`data_not_regular`), no temporary copy is ever seen, nothing written. The second outcome is an older template: install copies the large file into the root-only copy, the sha256 differs (`copy_differs`) and the copy is removed, and the FIFO holds install until the guest gives up; the target keeps its content either way. The large file's size, the largest sampled size of the copy and the time are recorded |

### Keeping a stopped plan as it is (keep)

`pezate keep` closes, without a rollback and without changing the host, a
plan that needs attention for a reason of class B (the reasons
pezate(1) lists under `keep`); every other reason, class C among them,
is refused with `keep_state_not_allowed`. Two phases:

- `next-while-held` starts round 2 while the round-1 plan still holds
  the host. Unlike `again` it does not resume. `NEXT_FIX=downgrade-target`
  first puts the target back to the version before the update with
  `dpkg -i` of the synthetic `.deb` from `prepare`, as a person repairing
  the host would, so the next plan has the same update to make. Then it
  tries `pezate resume` once (`held-resume:exit=<n>`,
  `held-resume:refused:<code>` or `held-resume:ok`) and records
  `before_round_2`.
- `keep` runs `pezate keep` on a pseudo-terminal, answering y, with the
  scenario key, for the plan of round `KEEP_ROUND` (default 1) and the
  reason `KEEP_REASON` (default `fixed_by_hand`), and records
  `after_keep` for that plan. In a later round it first waits
  `KEEP_HELD_WAIT` seconds (default 60) and records the current plan's
  state (`next-plan-before-keep:state=<state>`). It tries `pezate resume`
  before and after (`keep-before-resume:*`, `keep-after-resume:*`).
  `KEEP_OTHER_KEY=yes` first keeps with a key made in the VM and never
  put in `signers.d` (`keep-other-key:*`): the command refuses that
  `--key` itself before any screen (`keep-other-key:cli-refused:unknown_signer`)
  and the executor's audit log gets no line during the try
  (`keep-other-key:audit=unchanged`); `KEEP_PROBES=yes` also tries
  `--reason it-is-fine` (`keep-bad-reason:*`, exit status 2) and an
  unknown plan id (`keep-unknown-plan:*`). Each try gives
  `<prefix>:exit=<n>`, `<prefix>:refused:<code>` (the executor's
  refusal), `<prefix>:cli-refused:<code>` (the command's own
  `refusing to continue: <code>`), `<prefix>:kept`,
  `<prefix>:second-needed`, `<prefix>:usage-reason` and the screen's
  lines as `<prefix>-screen:*` (lead, title, procedure, state, stopped
  for, your reason). The packages, the default subvolume, the snapper
  snapshots, the target unit and the count of rollback events are
  compared before and after (`keep-facts:<what>:unchanged` or
  `:changed`). The kept plan's `kept_as_is` in `pezate status --json`
  gives `kept-json:*` (`kept-json:null` when there is none), its text
  lines `kept-text:line` and `kept-text:last`, and `pezate show` of it
  `show-after-keep:*`.

| case | what it shows |
|---|---|
| `keep-ub24-top-manual-required` | `[rollback] mode = manual`: the plan stops `needs_attention` with `rollback_manual_required`, resume is refused with `host_blocked`, a second plan stays `approved`; a keep with a key not in `signers.d` is refused by the command before any screen (`unknown_signer`; nothing reaches the executor's audit log), the keep with the scenario key ends the plan `done` with `kept_as_is`, changes nothing on the machine, resume is accepted and the second plan runs |
| `keep-ub24-top-group-c-refused` | the `s91-ub24-btrfs-missing-at-rollback` setup (`btrfs_not_found`, class C): the keep is refused with `keep_state_not_allowed` (exit status 1) before any record is issued, the plan and the machine stay as they were and the host still holds; a bad `--reason` and an unknown plan id are refused too |

### Pattern pins in apt preferences (a01 to a06)

An apt preferences record whose `Package:` is a pattern (`*`) may pin any
package. The executor marks the upgrade for the second stage ("apt
preferences pin packages by a pattern") only when such a pin is counted:
it is not counted when its `Pin: release` selector matches no repository
in apt's lists, or when every repository it matches is official and signed
and its priority is from 500 to 999. It is counted when it matches a
repository that is not official, when its priority is below 500 or from
1000, or when the pin or the lists are not understood; then the executor's
journal has one `pattern_pins_counted files=<label>:<reason>,...` line.
A pin counted only after a one-stage approval stops the run before step 0
(`approval_does_not_match`). The cases run on the form A nginx image, whose
only pins are the two of ubuntu-pro-client (`o=UbuntuESM` and
`o=UbuntuESMApps`, priority 510), with no repository of either origin.

- `PIN_MARKS=yes` records, with each phase's state (and in `before_tamper`
  for `TAMPER=apt-pin`), the executor's journal lines as
  `pins-journal:none` or `pins-journal:counted`,
  `pins-journal:<label>:<reason>` for each file (`preferences` or
  `preferences.d/<name>`), `pins-journal:more`, `pins-journal:bad-item`
  and `pins-journal:raw-prefix` (the lines are in
  `pins-journal-<phase>.txt`).
- `APT_PIN=prepare` places the case's `apt-pin.pref` as
  `/etc/apt/preferences.d/pezate-scenario-hold` (root:root 0644) in
  `prepare`, after the target's versions are recorded; `TAMPER=apt-pin`
  places it in the `tamper` phase. Markers `apt-pin:placed` and
  `apt-pin:mode=<owner>:<group>:<octal>`; the copy is `apt-pin.txt`.
- `EXTRA_REPO=esm-named` makes, in `prepare`, a small repository signed
  with a key made in the VM, `/srv/pezate-esm-named` (suite
  `noble-infra-security`, component `main`), whose Release declares
  `Origin: UbuntuESM`. It is not Ubuntu Pro: it holds one synthetic
  package that is never installed. Its lists are official only when the
  case's `pezate.toml` lists `_srv_pezate-esm-named_dists_noble-infra-security_`.
  Markers `esm-named:ready`, `esm-named:inrelease-listed` and
  `esm-named:priority-510` (recorded only).
- `PIN_HOSTS=installer|forms` with the phase `pin-hosts` (after
  `prepare`, `TEST_REPO=synthetic-update`) serves repositories over plain
  HTTP from `python3 -m http.server` on 127.0.0.1 in the VM, under names
  `/etc/hosts` gives to 127.0.0.1, moves the synthetic source to HTTP
  (`pzt-updates.test`) and writes `Pin: origin` records; markers
  `ph:*` in `after_pin_hosts`, listed at the top of
  `lib/pin_hosts_guest.sh`. With `PIN_MARKS=yes` the `pins-journal:*`
  markers are also recorded in `after_plan` and `after_approve`.
- `RECORD_APT_PREFS=yes` records the image's apt preferences in
  `apt-prefs.txt` before anything changes them (not judged).
- `RECORD_APT_SOURCES=yes` records, not judged, what the default list of
  official repositories is made from: in `prepare` the `Types`, `URIs`,
  `Suites`, `Components` and `Enabled` lines of the OS's `ubuntu.sources`
  or `debian.sources` (`os-sources:<file>:<Key>=<value>`, spaces as `+`,
  and `apt-sources.txt`) and apt's release files
  (`apt-list:<name>`, `apt-release-lists.txt`); after approval the
  screen's `installed version found in:` and `target version from:`
  lines (`screen:found-in=<value>`, `screen:target-from=<value>` in
  `after_approve`).
- `FILE_STEP_NOTICE_MARKS=yes` records, in `approve` before the approval,
  what `pezate show` says under each file step: the count of the fixed
  file step sentence in the text, whether each is the first line under a
  file step's line, and the `file_steps` of `show --json`
  (`file-step-notice:*` in `after_approve`). Only the absence side is
  checked here: `s01`, with no file step, expects no sentence, an empty
  `file_steps` and no sentence on the approval screen. In this version a
  file step never reaches the approval screen (the executor cannot write
  `/etc`, so such a plan is stored as a hand-off, see `v03`); the
  sentence on the approval screen is covered by unit tests, and the
  hand-off side will be checked once hand-offs carry the sentence.

| case | what is checked |
|---|---|
| `a01-ub24-nginx-stock-pins` | the stock pins select no repository: "No step needs second-stage approval.", one approval, no `pattern_pins_counted` line, the upgrade `done` |
| `a02-ub24-nginx-admin-pin-security-never` | `Package: *`, `Pin: release a=noble-security`, `Pin-Priority: -1` added: counted as `preferences.d/pezate-scenario-hold:priority_out_of_range`, the pattern-pin mark on the screen, the second stage approved, the upgrade `done` |
| `a03-ub24-nginx-admin-pin-security-50` | the same pin with priority 50: counted the same way, the upgrade `done` after the second stage |
| `a04-ub24-nginx-esm-named-not-official` | a signed repository with `Origin: UbuntuESM`, not official: the stock `o=UbuntuESM` pin is counted as `preferences.d/ubuntu-pro-esm-infra:not_official` (the `o=UbuntuESMApps` one is not), the second stage approved, the upgrade `done` |
| `a05-ub24-nginx-esm-named-official` | the same repository listed as official: nothing counted, no second stage, the upgrade `done` |
| `a06-ub24-nginx-pin-appears-after-approve` | approved with one stage while paused, then the `a02` pin placed and the executor resumed: the plan is `invalid` with `approval_does_not_match` before step 0, the pin counted on the journal, nginx not upgraded, no snapshot |
| `a07-ub24-nginx-default-official` | no `official` key: the default list (the sources the OS installed) is used; the upgrade from the test repository, which is not in it, is `done` (the second stage approved if asked for); the OS sources and apt's release files are recorded, not judged; with the image's own apt lists the installed nginx packages are found in an official list: every `screen:found-in=` value ends in `(official)`, none is `not measured`, `none` or `(not official)`, and the screen has no custom-build mark and no count of versions found only in the dpkg status |
| `a08-ub24-top-installer-origin-pin` | `PIN_HOSTS=installer`: the source and the pin install_pezate.sh writes, for `repo.pezate.test` served over HTTP in the VM, whose repository offers `scenario-synth-a` 9.0 (apt keeps it at -1, the candidate stays 1.1); the target comes over HTTP from another host: no `pattern_pins_counted` line at plan and approve (`pins-journal:none`), no pattern-pin mark on the approval screen |
| `a09-ub24-top-origin-pin-host-forms` | `PIN_HOSTS=forms`: sources `http://pzt-port.test:8081/port`, `http://pztuser@pzt-user.test/user` and `http://PZT-UPPER.TEST/upper`, each with a `Package: *` pin by its plain lower-case host at -1; the list file names, the priorities and the `apt-cache policy` lines are recorded (`ph:<form>:*`, `pin-hosts-*.txt`); each pin file is counted as `origin_pin_host_unclear`, and the screen has the pattern-pin mark |

### What pezate status tells a user right after install (k24)

The `status-hints` phase (after `prepare`, which ran the collector) adds a
plain local user `pzt-nogroup`, not in `pezate-admin`, and runs
`pezate status` as that user (`runuser -u`). Then it adds the user to
`pezate-admin` and runs it again in a new login (`runuser -l`). As root,
each unit named by a `Check: systemctl status` hint of `pezate status` is
looked up with `systemctl cat`: once as installed, and once with the
collector's status file renamed aside for one run (it is put back
afterwards), which gives `collector_status_missing` and its hint. The
markers are listed above `phase_status_hints` in `lib/guest.sh`.

| case | expected now |
|---|---|
| `k24-ub24-status-hints` | not in the group: exit 1 and the line `pezate: cannot connect to the executor: permission denied on /run/pezate-exec/admin/admin.sock; is this user in the pezate-admin group? (log in again after adding it)`, not the plain `cannot connect to the executor`; in the group, after a new login: exit 0 and `Executor: running`. With the status file away, the collector hint names `pezate-fetch.timer` and `pezated-collect.service` (not `pezated-collect.timer`), and `systemctl cat` exits 0 for each; every unit any other hint names must exist too. The hints of the installed state are recorded only |

### The restore method and the CVE count in status and list (k69 to k71)

The `restore-status` phase (after `plan`, the plan pending) reads what
the executor answers about the restore method it runs with and about the
number of CVE ids the waiting procedure's package steps name: the
`Restore method: <word>` line of `pezate status` (right after
`Protection level:`), `restore_backend` in `pezate status --json`, and
`cves_claimed` for the plan in `pezate list --json`, in `pezate status
--json` and in `pezate status <plan_id> --json`, with the line `CVEs the
plan says it fixes: <n>` of `pezate status <plan_id>`. The case's
`pezate.toml` sets `snapshot.backend`; the phase never reads the word
from that file. The synthetic update's package step names two CVE ids.
The markers are listed at the top of `lib/restore_status_guest.sh`.

| case | expected now |
|---|---|
| `k69-ub24-top-snapper-restore-status` | `snapper` (form A, snapper set up): one `Restore method: snapper` line after the protection level, `restore_backend` `snapper`, `cves_claimed` 2 in each JSON answer and `CVEs the plan says it fixes: 2`; the text of `pezate list` has no count; the executor's `daemon_start` says `restore_backend=snapper` |
| `k70-ub24-top-none-restore-status` | the same with `none` |
| `k71-ub24-ext4-diffbackup-restore-status` | the same with `diff-backup` on an ext4 `/` (Protect-0) |

### install_pezate.sh from a signed apt repository (k25)

`packaging/install_pezate.sh` adds pezate's apt repository and installs the
newest pezate in it. The runner copies only `ci/scenarios/` into the VM,
so the cases run `lib/install-pezate-copy.sh`, which must stay the same bytes
as the shipped template (`lib/test_install_pezate_copy.py`). The real
repository and key do not exist in a test, so `install-pezate-setup` (run
first, instead of `prepare`; pezate is not installed before it) makes
stand-ins inside this VM only (`lib/install_pezate_guest.sh`):

- throw-away OpenPGP keys in an empty GNUPGHOME, each a primary key
  only (`--quick-gen-key ... sign`), and, to be refused, one with an
  encryption subkey, one made in 2020 with one day of validity
  (`--faked-system-time`), one revoked with the certificate gpg keeps in
  `openpgp-revocs.d`, and a file with two keys;
- a repository in the dists/ layout (the suite install_pezate.sh picks
  from os-release: `noble` on Ubuntu 24.04, `resolute` on 26.04,
  `bookworm` on Debian 12, `trixie` on Debian 13; component `main`,
  amd64) made with apt-ftparchive and signed as InRelease, with the
  pezate .deb from `dist/`, a synthetic epoch-99 version of a package
  the image has installed and a synthetic package with a new name; a
  copy signed by another key, and a copy with no Release;
- an HTTPS server on 127.0.0.1:443 for `repo.pezate.test`
  (`/etc/hosts`; `lib/install_pezate_serve.py`, a transient unit) with a
  certificate from a throw-away CA added with update-ca-certificates;
- the user `pzt-getpz`, who may run `/bin/sh` through sudo without a
  password, every call logged on one line;
- one filled copy of the script per run (the release value `version` is
  `0.0.0~script1`, not the .deb's, which shows that apt installs the
  newest pezate in the repository; the published targets are all four,
  so the script goes on to the repository on each release, except in
  the copy `unpublished`, below).

The image's own apt sources (the unreachable archive) are moved aside
first: the script runs `apt-get update --error-on=any` and stops on an
error of any source. Facts of the image's apt in `after_install_pezate_setup`:
`apt-version:<v>`, and `apt-get update --error-on=any` with no source
(`apt-error-on:clean-rc=`) and with one extra source whose host does not
resolve, without and with the option (`apt-error-on:broken-plain-rc=`,
`apt-error-on:broken-any-rc=`, `apt-error-on:broken-any-E-line`); and
`key-validity:<key>=<field 2 of pub>` and `key-records:<key>=<record
types>` as `gpg --show-keys --with-colons` prints them against an empty
home.

Each run is as that user, in a new session with no terminal (setsid), in
a clean environment; its markers (`<label>:exit=`, `:sudo-calls=`,
`:etc-apt-unchanged`, `:files-absent`, `:said:<sentence>`, ...) are
listed above `gp_run` in `lib/install_pezate_guest.sh`.

| case | expected now |
|---|---|
| `k25-ub24-top-install-pezate-install` | with -y: exit 0, sudo once, exactly the three files added under /etc/apt, 0644 root:root (the source with `Signed-By` and `Architectures: amd64`, a binary keyring with the expected fingerprint, the pin by origin), apt keeps `repo.pezate.test_pezate_dists_noble_InRelease` as the script expects, `apt-cache policy` gives pezate 500 on its version line (the source line of the repository shows -1, the general record) and the other two packages -1 (the installed one stays the candidate, the new one has none), pezate installed from the repository, `pezate status` answers. Again: the same content (also with the key served as a binary keyring) keeps all three files; an edited source, a pin replaced by a symbolic link, or another key in the keyring stops it before sudo and the file stays as it was |
| `k25-ub24-top-install-pezate-refused` | each run exits 1, leaves /etc/apt as it was, none of the three files, pezate not installed and no private directory: the unfilled template, no -y and no terminal, a wrong fingerprint, a key not found or whose host does not resolve, a key with a subkey, two keys, an expired and a revoked key (no sudo); apt-get update failing for the repository (host does not resolve, no Release, signed by another key) or for another source of the system (sudo once, the files removed again) |

### install_pezate.sh on the other releases (k25)

The same setup and install as `k25-ub24-top-install-pezate-install`, on
the plain ext4 images of Debian 12 (`deb12-ext4`), Debian 13
(`deb13-ext4`) and Ubuntu 26.04 (`ub26-ext4`), then the phase
`install-pezate-os` (`after_install_pezate_os`; markers above
`phase_install_pezate_os` in `lib/install_pezate_guest.sh`).
`DEB_TARGET=<target>` in scenario.env makes the setup take, from
`dist/`, the release package for that release, whose version ends in
`-1~<target>.<N>` (`packaging/deb-target.sh`,
`packaging/deb-release-version.sh`; `packaging/build-release-deb.sh`
with `PEZATE_DEB_TARGET`); `dist/` may hold the packages of all four
releases. With no such package the case is blocked; a test build's
version names no release. The setup also records, on every release
and not judged: `os:id=`, `os:version=`, `os:suite=`,
`boot:uptime-at-setup=` and `boot:systemd-finished=` (seconds),
`systemd-version:`, `sudo:path=` (`readlink -f` of the sudo on PATH),
`sudo:kind=sudo|sudo-rs|other` (first line of `sudo --version` in
`sudo-version.txt`), and `sudo:logfile-refused` or
`sudo:logfile-not-written` when sudo keeps no log of the user's calls
(each run then records `<label>:sudo-calls=unknown`). After the install
it records `unit-failed:<unit>` for a failed pezate unit and
`journal:private-network-lines=<n>` (this boot's journal lines naming
PrivateNetwork, a network namespace or 226/NAMESPACE, in
`journal-private-network.txt`).

| case | expected now |
|---|---|
| `k25-deb12-ext4-install-script` | the install checks of `k25-ub24-top-install-pezate-install` with `Suites: bookworm` and `..._dists_bookworm_InRelease`; the installed version ends in `-1~deb12.<N>`; `pezated-exec.service`, `pezate-fetch.timer`, `pezate-notify.path` and `pezate-notify.timer` enabled and active, as on Ubuntu 24.04 (k01); `/run/pezate-exec/{admin,plan,audit}/*.sock` are sockets |
| `k25-deb13-ext4-install-script` | the same on Debian 13, with `trixie` and `-1~deb13.<N>` |
| `k25-ub26-ext4-install-script` | the same on Ubuntu 26.04, with `resolute` and `-1~ubuntu26.04.<N>`, except that the number of sudo calls is not judged: which sudo answers (sudo or sudo-rs) and whether it writes the rule's logfile is recorded only |

All four install cases (`k25-ub24-top-install-pezate-install` and the
three above) end with the phase `install-pezate-remove`
(`after_install_pezate_remove`), which is recorded only and judged by no
case: with a sudoers rule for any command added for this phase, the
user runs `sudo apt-get remove -y pezate` (and, only if the prerm
refuses, `sudo PEZATE_FORCE_REMOVE=1 apt-get remove -y pezate`), the
same version is installed again as root, and `systemctl is-enabled` and
`is-active` of `pezated-exec.service` and `pezate-fetch.timer` are
recorded. It also records the first line of `stat --version`, whether
`sudo VAR=value` passes a harmless variable to the command, and the
lines of the removal scripts. The setup records whether a variable of
the user's environment reaches a `/bin/sh -c` run through the sudo rule
(`sudo:env-marker-dropped`, `-kept` or `-unknown`) and the first lines
of `sudo -V` (`sudo-V.txt`). Markers above `phase_install_pezate_remove`
in `lib/install_pezate_guest.sh`.

### install_pezate.sh on a release the release does not publish (k25)

The release workflow fills `@PEZATE_PUBLISHED_TARGETS@` with
`PEZATE_PUBLISHED_TARGETS` (`.github/workflows/release.yml`), which is
`ubuntu24.04` for now, and the script refuses the other supported
releases before it downloads the key or touches apt. These cases run
the k25 setup on the plain ext4 image of the release (no `DEB_TARGET`:
the package is never fetched), then the phase
`install-pezate-unpublished` (`after_install_pezate_unpublished`;
markers above `phase_install_pezate_unpublished` in
`lib/install_pezate_guest.sh`): the copy `unpublished`, filled with the
published targets `ubuntu24.04`, run once with -y.

| case | expected now |
|---|---|
| `k25-deb12-ext4-install-pezate-unpublished` | exit 1 with `this release is published for Ubuntu 24.04 only;` and `for which this release has no package. Nothing was changed.`; no sudo call, no request to the test server (neither the key nor the repository), /etc/apt as it was, none of the three files (no pezate source, keyring or pin), pezate not installed, no private directory left |
| `k25-deb13-ext4-install-pezate-unpublished` | the same on Debian 13 |
| `k25-ub26-ext4-install-pezate-unpublished` | the same on Ubuntu 26.04, except that the number of sudo calls is not judged (sudo or sudo-rs, as in `k25-ub26-ext4-install-script`) |

### The package's life after an install: remove, reinstall, purge, accounts (k56)

The package scripts as `packaging/README` describes them ("Install
order", "Removal and purge"): after `systemd-sysusers` the postinst
checks the eight pezate users and `pezate-admin` and stops the configure,
naming each problem, when one made earlier is not as
`/usr/lib/sysusers.d/pezate.conf` makes it; the postrm leaves
`/var/lib/pezate-package/removed` on "remove", so that installing the
package again (which passes the removed version to the postinst, as an
upgrade does, Debian Policy 6.5) enables and starts the units as a first
install; every configure and the purge delete it; on the upgrade path a
disabled `pezated-exec.service` stays disabled and is named in one line.
`apt-get install --reinstall` of the installed version is an upgrade for
the package scripts (`prerm upgrade`, then `postinst configure
<version>`), so one `.deb` is enough. Phases in
`lib/install_pezate_lifecycle_guest.sh` (markers listed above each phase
function): `install-pezate-lifecycle` (`after_install_pezate_lifecycle`)
after the k25 setup and install, and `install-pezate-accounts`
(`after_install_pezate_accounts`) right after the k25 setup. Each package
operation runs as root with no terminal; its output is in
`lifecycle-<label>.txt`. `DEB_TARGET` takes the release package for the
image, as in k25. The cases target the second revision of this packaging
change (-r2), which adds: a configure also fails when a user other than
the one of that name has a pezate group as its primary group; the marker
counts only in a directory that is root:root, 0700 and not a symlink;
and the marker holds the removed version, trusted only when it is the
version the postinst is given (recorded only here).

| case | expected now |
|---|---|
| `k56-ub24-ext4-install-pezate-lifecycle` | after the first install `pezated-exec.service` and `pezate-fetch.timer` are enabled and active, no marker, and each pezate user has a uid and gid from 100 to 999, its own group, a nologin shell and no other group (`pezate-setup`: home `/` and `/usr/sbin/nologin`; members only `pezate` in `pezate-collect`; `pezate-admin` a gid from 100 to 999). `systemctl disable --now pezated-exec.service`, then `apt-get install --reinstall -y pezate`: exit 0, the same version, exactly one line `pezate: pezated-exec.service is not enabled, so no plan is applied; to enable it: sudo systemctl enable --now pezated-exec.service`, the executor still disabled and inactive, the timer enabled and active, no first-install line, no marker. Enabled again, the same reinstall prints no such line and leaves it enabled and active. `apt-get remove -y pezate`: exit 0, not refused, `deinstall ok config-files`, `/var/lib/pezate-package` root:root 0700 holding `removed` root:root 0600 (its size and whether it holds the version recorded only). With that directory chmod 0755, `apt-get install -y pezate=<version>`: exit 0, the upgrade path (the one `not enabled` line, no first-install line), `pezated-exec.service` and `pezate-fetch.timer` disabled and inactive; the directory is then taken away by root and `apt-get remove -y pezate` again leaves a fresh marker, root:root 0700 and 0600. `apt-get install -y pezate=<version>`: exit 0, `pezate: review /etc/pezate/pezate.toml, then run: sudo pezate-config-apply`, no notice, the four units of k25 enabled and active, every unit's `is-enabled` as after the first install, no marker and no directory. `apt-get purge -y pezate`: exit 0, no marker and no directory, not in config-files. No step prints a stat line, `pezate: not configuring:` or the postrm's `could not write` line, no package script fails, and the remove, the reinstalls and the purge never print `marker says: unknown` (the second remove, with the executor stopped, may). Recorded only: `stat:*`, the executor's answer before each remove, what is left after the purge (`purge:left:<path>`, `purge:gone:<path>`, `purge:user-left:<user>`, `purge:group-left:pezate-admin`, `purge:cron-deny-has-setup`), the units after the remove, the `first:*` lines from install_pezate.sh's output |
| `k56-deb12-ext4-install-pezate-lifecycle` | the same on Debian 12 |
| `k56-deb13-ext4-install-pezate-lifecycle` | the same on Debian 13 |
| `k56-ub26-ext4-install-pezate-lifecycle` | the same on Ubuntu 26.04, where stat may be uutils (`stat:kind`, `stat:mtime-form`, `stat:size-form` recorded only): the remove and the purge exit 0 with no refusal and no stat line |
| `k56-ub24-ext4-install-pezate-account-refused` | `pezate-setup` made first with `useradd --system --user-group --no-create-home --home-dir / --shell /bin/bash`; `apt-get install -y <the setup's .deb>` fails, printing `pezate: the user pezate-setup does not have the home / and the shell /usr/sbin/nologin` (the only problem line, naming no other account) and `pezate: not configuring: users or groups with pezate's names already exist and are not as /usr/lib/sysusers.d/pezate.conf makes them (existing ones are kept as they are). Correct or remove them, then run: sudo dpkg --configure pezate`; pezate is not `install ok installed`, no unit enabled or active, no executor socket, `pezate-setup` not in `/etc/cron.deny`, the user keeps `/bin/bash`, no marker. After `usermod --shell /usr/sbin/nologin pezate-setup`, `dpkg --configure pezate` exits 0 with the first-install line and no problem line, `install ok installed`, the four units of k25 enabled and active. Then `pzt-primary`, an unrelated system user with the primary group `pezate-notify`, and `apt-get install --reinstall -y <the .deb>`: fails with a `pezate: ` line naming `pzt-primary` and the `not configuring` line; with the user deleted, `dpkg --configure pezate` exits 0, `install ok installed`. Recorded only: apt-get's exit status, dpkg's status after the refusal, `/run/pezate-exec` |

### apt and a repository with InRelease only (k25)

The test repository of `install-pezate-setup` publishes, in
`dists/<suite>/`, the clearsigned `InRelease` and the `Release` it was
made from, unsigned, and no detached `Release.gpg`. These cases run
the setup and install checks of the k25 install cases on the plain ext4
image of each release, then the phase `install-pezate-unsigned`
(`after_install_pezate_unsigned`; markers above
`phase_install_pezate_unsigned` in `lib/install_pezate_guest.sh`), which
runs `apt-get update` as root three times: with the tree as served
(`signed:`), with `InRelease` moved out of the served tree into the
phase's work directory so only the unsigned `Release` is left
(`unsigned:`), and with `InRelease` put back (`restored:`). Each run
records its exit status, the E:, W:, Error: and Warning: lines naming
`repo.pezate.test` (`unsigned-<run>-lines.txt`; the whole output in
`unsigned-<run>.txt`) and the server's answers for `InRelease`,
`Release` and `Release.gpg`. After the refused run it records
`apt-cache policy pezate` (`apt-policy-unsigned.txt`), whether apt
kept its copy of the earlier `InRelease`, and which of apt's sentences
it printed (`is not signed`, `is no longer signed`, `can't be done
securely`; recorded only).

| case | expected now |
|---|---|
| `k25-deb12-ext4-inrelease-only` | the setup and install checks of `k25-deb12-ext4-install-script`; the served suite has `InRelease` (clearsigned) and an unsigned `Release` and no `Release.gpg`; `apt-get update` exits 0 with no E:/W: line naming the repository, and fetches neither `Release` nor `Release.gpg`; with `InRelease` gone (the server answers 404) apt refuses the repository (exit status not 0, or an E:/W: line naming its host), `apt-cache policy pezate` still shows the installed version and no other candidate; with `InRelease` back, `apt-get update` exits 0 with no such line |
| `k25-deb13-ext4-inrelease-only` | the same on Debian 13 (`trixie`) |
| `k25-ub24-ext4-inrelease-only` | the same on Ubuntu 24.04 (`noble`); its install checks are those of `k25-ub24-top-install-pezate-install` |
| `k25-ub26-ext4-inrelease-only` | the same on Ubuntu 26.04 (`resolute`), with the number of sudo calls not judged, as in `k25-ub26-ext4-install-script` |

### The apt-lists signature gate on the other releases (k58)

The executor's security-update gate of automatic approval reads the
signed apt lists with a fixed `gpgv` call against the keyring of the
release's row (`pezate-apt-index`: `lib.rs` `DISTROS`, `lists.rs`,
`gpgv.rs`; `pezated-exec` `auto_gate.rs`). These cases run on the ext4
images of Debian 12, Debian 13, Ubuntu 24.04 and Ubuntu 26.04 with
`PHASES=apt-gate-keep:install-pezate-setup:install-pezate-install:install-pezate-os:rules-dir-pass:apt-gate`
(`lib/apt_gate_guest.sh`, markers above its phases):

- `apt-gate-keep` runs first and copies the image's own `*_InRelease`
  files to `$BASE/apt-gate/lists` (`cp -p`), because
  `install-pezate-setup` moves the image's apt sources aside and apt
  then drops their lists. The VM has no network, so the lists are those
  of the image build and cannot be refreshed.
- pezate is installed as k25 does it (`DEB_TARGET` as there).
- `apt-gate` records, not judged, with `lib/apt_gate_facts.py`: the
  first line of `gpgv --version`, the archive keyring files
  (`ls -l /usr/share/keyrings/`), and for each kept `InRelease`
  (`inrelease:<suite>:...`) the status keywords of pezate's fixed
  `gpgv` call (`--homedir <empty> --keyring <row's keyring> --log-file
  /dev/null --status-fd 2 --output - -- -`, the file on stdin) run as
  `nobody`: the exit status and the count of `NEWSIG` (the signatures),
  `GOODSIG`, `VALIDSIG`, `NO_PUBKEY`, `EXPKEYSIG`, `REVKEYSIG`, `BADSIG`,
  `EXPSIG`, `ERRSIG`, `NODATA`, `FAILURE` and `ERROR`; its `Date`,
  `Valid-Until`, age and whether `Valid-Until` is past on the VM's
  clock; whether it is the release's security suite as the gate names
  it; for the security suite, what the gate's documented rule would say
  (`valid-until-rule=` `pass`, `refuse-valid-until`,
  `refuse-valid-until-missing` or `pass-no-valid-until`, computed by
  the script, not observed); and the same `gpgv` facts for a copy with
  the first byte of its `Origin` value (else `Suite`, else `Date`)
  changed, in memory only
  (`tamper:<suite>:...`). The commands and `gpgv`'s stderr are in
  `apt-gate-gpgv.txt`, the copies in `apt-gate-image-lists/`.
- Then it rewrites `pezate.toml` (a temporary file and `mv`) with
  `[approval] mode = "auto-low-risk"` and nothing else changed
  (`apt-gate-config.diff`), runs `pezate-config-apply`, restarts the
  executor, polls `pezate status --json` (every 2 s, at most 90 s)
  until `auto_approval.read_at` is set, and records `auto_approval`
  and the `Approval:` line; then it puts the configuration back,
  applies it, restarts the executor and waits for `pezate status` to
  answer.

Judged is what pezate shows of the gate on these images:
`auto_approval.gate_ready` true, which the executor sets from the gate's
trusted roots (the row's keyring and `/usr/bin/gpgv`, root's regular
files reached with no link). On Debian 13 the row's keyring is
`debian-archive-keyring.pgp`; its `.gpg` name is a link there, which the
gate refuses (`auto_keyring_unsafe`), so the case also judges that the
`.gpg` is a link and the `.pgp` a regular file: a ready gate is then one
that takes the `.pgp`. Not judged, because pezate checks the signatures
of the lists only in an automatic decision (a signed policy in force, a
host declared PL0 with snapper, a reviewed plan of a package of the
security suite) and in the diff backup helper's scan, neither of which
runs on these images in this flow: whether the gate accepts the image's
own `InRelease` files (two or three signatures on Debian), refuses a
changed one, or refuses a security suite whose `Valid-Until` has passed
or is missing on Debian (`auto_inrelease_expired`, detail `valid_until`
or `valid_until_missing`; the images' security lists may be past it,
as Debian's security suite is valid for about a week). The records
above are what that check would read.

Right after the install, before `apt-gate`, the phase `rules-dir-pass`
(`lib/rules_dir_guest.sh`, markers above its phases) runs
`pezate-config-apply` once, as the other scenarios do (no argument), and
judges that it accepts `/etc/polkit-1/rules.d` as the image ships it:
exit 0, no `refused:` line, one stdout line `rules-dir-owner: root` or
`rules-dir-owner: polkitd` (the shape it accepted the directory in),
`/etc/pezate/polkit-applied` of format 3 whose last line names the same
shape, and `50-pezate.rules` root:root 0644. The tool accepts two
shapes: `root` (owned by root, not writable by group or others, so
`root:<polkitd group> 0750` is fine) and `polkitd` (owned by the uid of
the one `/etc/passwd` line named `polkitd`, a system uid, group root,
mode exactly 0700, as Debian 12's polkitd package ships it); the parent
`/etc/polkit-1` must be root:root and not writable by group or others.
The shape is judged on Debian 12 (`polkitd`), Debian 13 and Ubuntu
24.04 (`root`), and recorded on Ubuntu 26.04. `ls -ldn` of both
directories, of the rules file and of the record, the `polkitd` lines
of `/etc/passwd` and `/etc/group` and `SYS_UID_MAX` are recorded
(`fact:...`, `rules-dir-<name>-facts.txt`).

`k58-deb12-ext4-rules-dir-refusals` installs the same way on Debian 12
and, after `rules-dir-pass`, runs `rules-dir-refusals`: it puts the
rules directory in a form the tool must refuse, runs
`pezate-config-apply`, and puts the directory back as found, for each
of `polkitd:root 0750` (`rules_dir_wrong_mode`), `polkitd:polkitd 0700`
(`rules_dir_wrong_owner`), a system uid with no `/etc/passwd` line,
group root, 0700 (`rules_dir_wrong_owner`) and `root:polkitd 0770`
(`rules_dir_wrong_mode`), and then `/etc/polkit-1` with `chmod go+w`
(`polkit_dir_writable_by_others`). The `polkitd` uid and group are
looked up by name. Each run must exit 6 with the code of its
`pezate-config-apply: refused: <code>` line and leave the rules file,
the record and the names in `/etc/polkit-1/rules.d` and `/etc/pezate`
as they were (`refuse:<form>:unchanged=yes`), and the form must be put
back (`refuse:<form>:restored=yes`). A last run in the shipped form
passes with shape `polkitd`.

| case | expected now |
|---|---|
| `k58-deb12-ext4-apt-gate` | the k25 setup and install on Debian 12 (`bookworm`, `deb12`), whose row's keyring is `debian-archive-keyring.gpg`, a regular file there; the facts script ran; with `auto-low-risk` status has `auto_approval` with `gate_ready` true; the configuration back, the executor active and answering; before that, `pezate-config-apply` accepts the shipped rules directory with shape `polkitd`, the record of format 3 ends in it, the rules file root:root 0644 |
| `k58-deb13-ext4-apt-gate` | the same on Debian 13 (`trixie`, `deb13`), whose row's keyring is `debian-archive-keyring.pgp`, with `debian-archive-keyring.gpg` a link and `debian-archive-keyring.pgp` a regular file; a build whose Debian 13 row still names the `.gpg` gives `gate_ready` false; rules-directory shape `root` |
| `k58-ub24-ext4-apt-gate` | the same on Ubuntu 24.04 (`noble`, `ubuntu24.04`), whose row's keyring is `ubuntu-archive-keyring.gpg` (recorded, not judged); rules-directory shape `root` |
| `k58-ub26-ext4-apt-gate` | the same on Ubuntu 26.04 (`resolute`, `ubuntu26.04`), whose row's keyring is `ubuntu-archive-keyring.gpg` (recorded, not judged); the rules-directory shape recorded, not judged |
| `k58-deb12-ext4-rules-dir-refusals` | the k25 setup and install on Debian 12; the shipped rules directory is `polkitd:root 0700` and passes with shape `polkitd`; each of the five forms exits 6 with its code (`rules_dir_wrong_mode`, `rules_dir_wrong_owner` twice, `rules_dir_wrong_mode`, `polkit_dir_writable_by_others`), writes nothing and is put back; a last run passes with shape `polkitd` |

### Affected packages left out of a plan (d1)

The planner works out, from its facts and the plan's steps and never from
the answer's text, which affected packages no upgrade step covers, and
writes them into the signed procedure as `affected_not_planned`. `pezate
show` and `pezate approve` print them as one of the planner's claims:
under the heading `== Claims from the planner (checked by the planner
only) ==`, after the CVEs the plan says it fixes, the fixed line
`Affected packages not in this plan (computed by the planner, not
checked by the host):` (no heading of its own), then one
`  <name>  open CVEs: <n>` line per listed package.

- `TEST_REPO=synthetic-two-update` installs `scenario-synth-a` 1.0 and
  `scenario-synth-b` 1.0 and then offers 1.1 of both, with no dependency
  between them. The cases' notice names both with the fixed version 1.1;
  `scenario-synth-b`'s versions are written out in the case's files.
- The `not-planned` phase records, in `after_not_planned`, the list as
  `pezate show` prints it (`show-text:not-planned-*`: the line that names
  it, the lead, each package line, `and <k> more`, the last line, and its
  place: below `Steps:`, under the heading of the planner's claims after
  the CVEs, above the AI's explanation; `not-planned-old-heading` when
  the former heading `== Affected packages not in this plan ==` is seen),
  what `pezate show --json` carries (`show-json:warning=<code>`,
  `show-json:not-planned-total=<n>`, `show-json:not-planned-pkg=<name>:<n>`,
  `show-json:not-planned-absent`) and the planner's audit events of the
  plan (`plan-audit:not-planned-events=<n>`,
  `plan-audit:not-planned:<name>:<installed>:<fixed>:<n>`). The text is
  in `show-not-planned.txt`.
- `AI_TEXT_TOKEN` names a string the case's recorded answer puts only in
  its explanation. `not-planned` records `show-text:ai-text-shown` and
  `show-text:not-planned-no-ai-text` (the token is not inside the
  section). It also records the fixed note on the `AI> ` prefix
  (pezate-render `AI_LINES_NOTE`) and the fixed line always right below
  it (`AI_NOT_CHECKED_NOTE`; both texts in `lib/fixed_texts.py`):
  `show-text:ai-notes=<n>`, `show-text:ai-not-checked-notes=<n>`,
  `show-text:ai-note-under-heading` (the note is the line right below the
  heading of the AI's explanation), `show-text:ai-not-checked-under-note`
  (the second line right below the note) and
  `show-text:ai-note-before-ai-lines` (the explanation's first `AI> ` line
  right after the second line). The `no-ai-text` phase records, in `after_no_ai_text`,
  `ai-text:<where>:absent` or `:present` for `pezate status` (text,
  `--json`, and `--json` for the plan), the planner's status file, the
  notifier's journal and audit log after one run of
  `pezate-notify.service`, and the executor's notify spool
  (`notify-spool:files=<n>` or `notify-spool:none`).
- `TAMPER=drop-not-planned` (the plan approved while the executor is
  paused) stops the executor, takes `affected_not_planned` out of the
  procedure its state stores for the plan, in place, and starts it again;
  the signed record is not touched. Markers
  `not-planned-tamper:had:<name>`, `not-planned-tamper:dropped` and
  `not-planned-tamper:state=<state>` in `after_tamper`; the list taken out
  is kept in `not-planned-dropped.json`.

| case | what is checked |
|---|---|
| `d1-ub24-top-affected-left-out` | the answer upgrades only `scenario-synth-a`: show and the approval screen have the list, under the heading of the planner's claims, with the one line `  scenario-synth-b  open CVEs: 1`, show --json the warning `affected_not_planned` and the list, the planner's log the entry with 1.0 and 1.1; the plan is `done`, `scenario-synth-a` at 1.1 and `scenario-synth-b` still at 1.0; the explanation's token is on the screen and not in status or the notifier's output; show and the approval screen have the note on the `AI> ` prefix once, right below the heading of the explanation, then the line that pezate checks only the form of these lines, then its first `AI> ` line |
| `d1-ub24-top-affected-left-out-tampered` | the same plan approved while paused, then the list taken out of the executor's stored procedure: before step 0 the plan is `invalid` with `approval_does_not_match`, no snapshot, neither package upgraded |
| `d1-ub24-top-affected-all-planned` | the answer upgrades both: no list on show or the approval screen, no warning code or list in show --json, no `affected_not_planned` event; both packages at 1.1 |

### The unit_inactive check on real units (u01 to u08)

A procedure's `unit_inactive` check passes when the unit is loaded (or
masked) and `inactive` or `failed`, with no process left in it. The
executor reads the unit through `LoadUnit`, its `Id`, `LoadState`,
`ActiveState`, `SubState`, `TriggeredBy` and a service's `Result`, and
`GetUnitProcesses` (org.freedesktop.systemd1(5)). An error from any of
these calls fails the check, as a process left does
(`unit_processes_remain`), with one exception: when `GetUnitProcesses`
answers exactly `org.freedesktop.systemd1.NoSuchUnit` after the same
read gave the asked name as `Id`, `loaded` or `masked`, and `inactive`
or `failed` (systemd has released the stopped unit), the check passes
without a process list and its audit says `processes_read`
`not_loaded`. A pass with marks (`unit_stopped_failed`, `unit_masked`,
`unit_can_be_triggered`) or with `processes_read` is logged as
`check_marks`; the marks are kept with the plan: `pezate status`
prints one fixed `Warning: <mark>: ...` line for each, and `pezate
status --json` lists them in the plan's `check_marks`. A plain pass
writes nothing.

The default health check's `failed_units_increased` does not count a
unit the plan stops on purpose: its last unit step is `stop`, a
`unit_inactive` check names it with exactly the same name, and it was
not `failed` at the baseline. Such a unit that ends `failed` gets the
`unit_stopped_failed` mark with the plan instead. Any other unit that
becomes `failed` (another unit, an alias, another instance) still
counts and rolls the plan back. The default checks run before the
procedure's own checks, so when they fail the `unit_inactive` check is
not reached.

- The `unit-mark-setup` phase (after `prepare`, before `plan`, in
  `lib/unit_marks_guest.sh`) sets up what `UNIT_MARK_SETUP` lists:
  `socket` puts the case's `UNIT_MARK_SOCKET` (a `scenario-*.socket` on
  a path under `/run`) in `/etc/systemd/system` and starts it, so it is
  in its service's `TriggeredBy`; `mask-runtime` runs `systemctl mask
  --runtime` on `UNIT_MARK_MASKED`, a `scenario-*.service` with no unit
  file; `alias` links `UNIT_MARK_ALIAS` in `/etc/systemd/system` to the
  unit file `UNIT_MARK_ALIAS_OF`, so it is an alias of that unit
  (`setup:alias:id=`). Both phases record `failed-units=<n>`, the units
  `systemctl list-units --state=failed` lists. It records the `TriggeredBy` of each unit of `UNIT_MARK_UNITS`
  and calls `GetUnitProcesses` on it once as a control.
- The `unit-marks` phase (after `run`) records, for each unit of
  `UNIT_MARK_UNITS`, what `GetUnitProcesses` gives as root and as
  `pezate-exec` (`gup:<who>:<unit>:rc=`, `:count=`, `:said=`; the reply
  in `unit-marks-gup.txt`), the unit's properties, the `check_marks`
  events of the executor's audit log, the fixed Warning lines of
  `pezate status <id>` and `pezate status`, and the `check_marks` of
  both with `--json`. Before anything loads the unit again it also
  calls `GetUnit` (which does not load a unit), `GetUnitProcesses` with
  `dbus-send` and `gdbus` (which print the D-Bus error name; busctl
  prints only the message), and `LoadUnit` followed at once by two
  `GetUnitProcesses`. It also counts the unit's journal lines of this
  boot (`journal:<unit>:lines=`, `:failed-result=`, `:exit-status=`),
  which still tell how a stop ended after systemd has released the unit.
  The markers are listed at the top of that file. What
  `GetUnitProcesses` gives is recorded, not judged. With
  `UNIT_MARK_NOTIFY_JOURNAL=yes` (u01, u04) it also runs
  `pezate-notify.service` once, waits at most 120 s for its done line of
  the plan, and records the last done line of the notifier
  (`pezate-notify deliver kind=done plan_id=<id> id=<n> channel=journal`)
  and of the executor (`pezated-exec notify kind=done plan_id=<id>
  id=<n> audit_seq=<n>`): whether anything follows the fixed part
  (`notify-journal:<src>:done:suffix=none`, `=warnings-<n>-own-plan`
  for exactly ` warnings=<n> see="pezate status <this id>"`, or
  `=other`), and whether the line matches the suffix-tolerant grep the
  notify checks of `lib/guest.sh` use (`tolerant-grep=yes`). The
  journals go to `unit-marks-notify-journal.txt`,
  `unit-marks-exec-journal.txt` and `unit-marks-done-lines.txt`. **This
  check expects the behaviour after 0.5.1**: a done plan with check
  marks ends both lines with ` warnings=<kinds of marks>
  see="pezate status <plan id>"`; a done plan without marks has no
  suffix.
- The `stopjob-probe` phase (after `unit-marks`, a record only; in
  `lib/unit_marks_guest.sh` with `lib/stopjob_probe.py`, a small D-Bus
  client on the Python standard library) starts each unit of
  `STOPJOB_PROBE_UNITS` again and, three times, on one bus connection
  subscribes to the manager's signals and to `PropertiesChanged` on the
  unit's path, calls `StopUnit(<unit>, "replace")`, waits at most 10 s
  for the `JobRemoved` of the returned job path, and at once reads the
  unit with `GetUnit` and `Properties.Get`, then with `LoadUnit`
  (org.freedesktop.systemd1(5)). It records the job's result string,
  the states read, and the order of the signals
  (`probe:stopjob:<unit>:r<n>:...`, each message in
  `stopjob-probe.txt`); it judges only that it ran.

| case | expected now |
|---|---|
| `u01-ub24-top-stop-unit-inactive` | the plan stops a test-only service nothing can start again and checks it with `unit_inactive`: `done`, not rolled back, the unit `inactive`. After the stop systemd no longer holds the unit and `GetUnitProcesses` answers `org.freedesktop.systemd1.NoSuchUnit` (`Unit scenario-stop.service not loaded.`, as root and as `pezate-exec`); the check passes without a process list: a `check_marks` event at each health check with no marks, `active_state` `inactive`, `processes_read` `not_loaded` and a `plan_hash`; no Warning line; in both JSON forms `check_marks` lists exactly one item, `scenario-stop.service` with empty `marks` and `processes_read` `not_loaded` (an item with `processes_read` is kept even when it has no marks; expects the behaviour after 0.5.1). Passes on the build of caaf992 (it rolled back with `no_such_unit` on the build of 8f4db1c). The done notification's journal lines (notifier and executor) carry no ` warnings=` suffix and match the suffix-tolerant notify grep (expects the behaviour after 0.5.1) |
| `u02-ub24-top-stop-socket-left-active` | as u01 with `scenario-stop.socket` active (in the service's `TriggeredBy`): `done`, the socket still active; `check_marks` with `unit_can_be_triggered` (check `unit_inactive`, `active_state` `inactive`, a `plan_hash`), the line `Warning: unit_can_be_triggered: unit scenario-stop.service is stopped, but a socket, path or timer unit can start it again; to keep it stopped, make a plan that also stops that unit` in `pezate status <id>` and indented under the plan in `pezate status`, and `{"unit": "scenario-stop.service", "marks": ["unit_can_be_triggered"]}` in both JSON forms. The active socket keeps the unit loaded, so `GetUnitProcesses` gives an empty list (`a(sus) 0`) and the event has no `processes_read`; `check_marks` is logged at both health checks. Passes on the builds of 8f4db1c and caaf992 |
| `u03-ub24-top-check-masked-unit` | the plan stops `scenario-stop.service` and checks `unit_inactive` only on `scenario-masked.service`, masked at runtime before the plan: `done`; `check_marks` with `unit_masked` and `processes_read` `not_loaded` for it only (`GetUnitProcesses` answers `org.freedesktop.systemd1.NoSuchUnit`, `Unit scenario-masked.service not loaded.`), the line `Warning: unit_masked: unit scenario-masked.service is stopped and masked; the plan did not mask it`, and the mark in both JSON forms; `scenario-stop.service` is stopped and not checked. Passes on the build of caaf992 (it rolled back with `no_such_unit` on the build of 8f4db1c) |
| `u04-ub24-top-stop-unit-ends-failed` | the plan stops `scenario-failstop.service`, whose main process exits with status 3 on `SIGTERM` (not a clean exit, systemd.service(5) `SuccessExitStatus=`), and checks it with `unit_inactive` under the same name: the unit ends `failed` (`Result` `exit-code`) and stays loaded, `failed-units` goes from 0 to 1, and the plan is still `done`, not rolled back. `check_marks` with `unit_stopped_failed` (`active_state` `failed`, `sub_state` `failed`, `result` `exit-code`, no `processes_read`) at both health checks, the first one before `verifying`; the line `Warning: unit_stopped_failed: unit scenario-failstop.service is stopped, but stopping it ended in the failed state` and the mark in both JSON forms. The stop step sees the unit end `failed` in its own `PropertiesChanged` signals and logs `check_marks` with `check` `unit_stop` (`active_state` `failed`, `result` `exit-code`); each health check logs `failed_units_excused` (`decision` `own_stopped_units_not_counted`, `failed_before` 0, `failed_now` 1, `failed_counted` 0); the `done` notification's codes end with `unit_stopped_failed` and carry no unit name. Passes on the build of caaf992 (before the stop step's mark, the excused event and the notification codes). Both journal lines about the done notification (the notifier's `pezate-notify deliver kind=done ...` and the executor's `pezated-exec notify kind=done ...`) end with ` warnings=1 see="pezate status <plan id>"` (one kind of mark, this plan's id) and still match the suffix-tolerant notify grep of `lib/guest.sh`; this part expects the behaviour after 0.5.1 |
| `u06-ub24-top-stop-unit-ends-failed-other-fails` | as u04, with `scenario-partof.service` (`PartOf=scenario-failstop.service`, also exits with status 3 on `SIGTERM`) started in prepare: the stop takes it down too and both end `failed` (`failed-units` 0 to 2). The plan does not name the second unit, so it counts: `state_changed` `running` to `rolling_back` with `failure` `failed_units_increased`, never `verifying` or `done`. The default checks fail before the procedure's check is reached, so the only `check_marks` event is the stop step's own (`check` `unit_stop`, for `scenario-failstop.service`), and there is no `failed_units_excused`; `pezate status --json` (one plan and all) still has `unit_stopped_failed` in `check_marks` for `scenario-failstop.service` and nothing for `scenario-partof.service`; the text of `pezate status` prints no `Warning: unit_` line, since the plan was rolled back, and its `Reason:` and plan line say `failed_units_increased` (`status-one:reason`, `status-all:plan-reason`). The plan's notification has `failed_units_increased` and not `unit_stopped_failed` (only a `done` notification carries the marks). Passed with the Warning line on the build of caaf992 |
| `u07-ub24-top-check-alias-of-stopped-unit` | as u04, but the plan's `unit_inactive` check names `scenario-alias.service`, a symlink alias of `scenario-failstop.service` made by `unit-mark-setup` (`Id` `scenario-failstop.service`). Names are compared exactly, so the failed stopped unit counts: `running` to `rolling_back` with `failure` `failed_units_increased`, `failed-units` 0 to 1; no `check_marks` event, no Warning line, `check_marks` empty in both JSON forms (the check on the alias, which would refuse it as `unit_alias`, is not reached). Passes on the build of caaf992 |
| `u08-ub24-top-stop-failed-unit-released` | as u04, on `scenario-failgc.service` with `CollectMode=inactive-or-failed` (systemd.unit(5)): the stop ends `failed` (the journal has `Main process exited, code=exited, status=3/NOTIMPLEMENTED` and `Failed with result 'exit-code'`), and systemd releases the unit at once, so `GetUnit` answers `org.freedesktop.systemd1.NoSuchUnit` after the run and `failed-units` stays 0. The executor's `LoadUnit` loads it again as a new unit: `loaded`, `inactive`, `dead`, `Result` `success`; `GetUnitProcesses` answers `NoSuchUnit` (also twice right after a `LoadUnit`), so the check passes without a process list. Judged: `done`, not rolled back or refused, and, since the stop step watches the unit's `PropertiesChanged` signals between the job's `JobNew` and `JobRemoved`, the mark `unit_stopped_failed` kept with the plan: `check_marks` with `check` `unit_stop` (`active_state` `failed`), the mark in each `unit_inactive` event, the Warning line, both JSON forms, and the end of the `done` notification's codes. Recorded, not judged: what the executor read at each check, `processes_read`, `failed-units`, `failed_units_excused`. On the build of caaf992 the failed stop left no trace in the plan's record (no marks, no Warning line). The `stopjob-probe` phase, three times for `scenario-failgc.service` and, for comparison, for `scenario-failstop.service` (no `CollectMode`), with systemd 255: `JobRemoved` for the stop job has the result `done` for both units, not `failed`; `PropertiesChanged` on the unit's path shows `Result` `exit-code`, then `ActiveState` and `SubState` `failed`, just before `JobRemoved`. For `scenario-failgc.service` `UnitRemoved` comes right after `JobRemoved` (within about 2 ms), `GetUnit` on the same connection right after `JobRemoved` already answers `org.freedesktop.systemd1.NoSuchUnit`, and `LoadUnit` gives a new unit, `loaded` `inactive` `dead` `Result` `success`, released again after each property read (`UnitNew` and `UnitRemoved` each time). For `scenario-failstop.service` the unit stays: `loaded` `failed` `failed` `Result` `exit-code` by both `GetUnit` and `LoadUnit`, no `UnitRemoved`. The same in all three rounds |
| `u05-ub24-top-stop-leftover-process` | the plan stops a test-only service with `KillMode=process` whose main process started a child, and checks it with `unit_inactive`: the child stays in the cgroup, so the check fails with `unit_processes_remain` and the plan rolls back (`state_changed` `running` to `rolling_back` with that `failure`), never `verifying` or `done`, no `check_marks`; the leftover is killed at the end (`UNIT_MARK_KILL`). Recorded on the build of 8f4db1c, and the same on the build of caaf992: systemd still holds the unit (`GetUnit` succeeds; `loaded` `inactive` `dead` on its path, `ControlGroup` `/system.slice/scenario-leftover.service`), its cgroup holds the one `sleep`, and `GetUnitProcesses` lists it (`sleep infinity`) as root and as `pezate-exec`, also twice right after a `LoadUnit` |

u05 also checks an assumption the executor relies on and that no man
page states: systemd keeps a stopped unit loaded while a process is still
in its cgroup, so `GetUnitProcesses` lists the leftover process instead of
answering `org.freedesktop.systemd1.NoSuchUnit`. It was seen with systemd
255 on Ubuntu 24.04. Run u05 again whenever the systemd version under test
changes by a major version, and on every newly added distribution.

The guest only observes. All judging happens in `verdict.py`, so a result
means the same thing on every image.

| exit | guest.sh | verdict.py |
|---|---|---|
| 0 | phase finished | pass |
| 1 | - | fail: pezate did not do what the scenario expects |
| 2 | infrastructure error | infrastructure error (not a product result) |
| 3 | blocked | blocked: a prerequisite is missing |
| 10 | reboot, then `after-reboot` | - |

Failures of the product and failures of the test machinery are kept apart on
purpose, so a red nightly run says whether to look at pezate or at the VMs.

### The setup launcher on its own (k29)

The `setup-root` phase (after `prepare` with `CONFIG_APPLY=skip`, so the
setup marker is absent) looks at `/usr/libexec/pezate/pezate-setup-root`
alone (k45 starts it from `pezate` and drives the front). It checks the
packaging of the setup binaries (launcher, helper, inspector, front and
AI part) and of the user
`pezate-setup` (its group, home, shell, that `su` is refused and that
polkit refuses it, with `pkcheck` of `org.freedesktop.login1.set-self-linger`
against a plain control user, `loginctl enable-linger` and `systemctl
start pezated-plan.service`), and `MemorySwapMax=0` on the four units.
Then it runs the launcher from a pseudo-terminal (`script(1)`) with a
cleared environment, once per refusal, with a stand-in inspector that
only leaves a canary file, so "nothing started" can be seen, and hashes
`/etc/pezate` and `/etc/polkit-1/rules.d` around every run (the helper
k34 uses too). Every stand-in is a file bind-mounted over the packaged
inspector for its runs and unmounted after them; the packaged inspector
is never changed. With the inspector made unusable (an empty file of
mode 0644 mounted over it), it runs the launcher directly and through
`sudo -k --`; with the real inspector it runs it once more, up to the
front, made unusable for that run in the same way (an empty 0644 file
mounted over `pezate-setup-front`); then with a stand-in inspector that
sleeps and leaves a process (the front still unusable), to read the
launcher's and the lowered child's limits and ids and to see the stop
sequence; then a stand-in that prints `{}` with the real front
(recorded). Last,
`pezate-config-apply` makes the marker and the launcher is run once
more. The markers are listed at the top of `lib/setup_root_guest.sh`.

| case | expected now |
|---|---|
| `k29-ub24-setup-root-checks` | the launcher, the helper, the inspector, the front and the AI part `root:root 0755` without setuid or setgid, owned by `pezate`; `pezate-setup` a system uid and gid, home `/`, shell `/usr/sbin/nologin`, its own group with no members and no other group, password locked, `su` refused with nologin's line; polkit refuses it (`pkcheck` 1, no linger file, `systemctl start` access denied, the unit not started); `MemorySwapMax=0`. Refusals, each with `/etc/pezate` unchanged and no child started: no argument or `xx` usage 20 with the usage line, as `nobody` not_root 21, stdin or stdout not a terminal or stdout closed not_a_terminal 22, wrong or partial `SUDO_*` sudo_env_mismatch 23 (none of these makes the lock), a process of `pezate-setup` running setup_user_running 26 (the process left alone), the user in `users` or with shell `/bin/sh` setup_user_invalid 26, the lock held setup_busy 25, the lock file 0644 lock_unsafe 25, after `pezate-config-apply` setup_already_done 24 with its line on stdout and `/etc/pezate` and `/etc/polkit-1/rules.d` (the rules that tool wrote included) unchanged. The inspector unusable: inspect_failed 28, the fixed terminal reset and right after it the line on configuring by hand, directly and through sudo. The real inspector and the front made unusable: dumpable_not_confirmed 28, the same reset and line, no `pezate-setup` process left, the lock free after; the packaged inspector and front unchanged at the end. A stand-in printing `{}` with the real front: the exit status and code recorded, the same reset and line, nothing written, no process left. The stand-in: launcher core limit 0/0, the lock held while it runs and free after, the child with no supplementary group, NoNewPrivs 1, no capability, core 0/0, 16 processes, only `PATH`, no terminal, the process it left killed, exit 28 `dumpable_not_confirmed` (the front made unusable). The stand-in also tries, as the lowered child, `crontab -l`, writing a crontab, `at now` and `systemd-run --user true`: no at job for `pezate-setup` is queued, `systemd-run --user` fails, no linger file and no user manager or `/run/user/<uid>`; no crontab file for it (what `crontab -l` and writing one print, and whether `cron.deny` lists the user, recorded; k30 checks that line), and any crontab found would be removed. `/run/pezate-setup.lock` stays after every run |

### The setup user in /etc/cron.deny (k30)

The `cron-deny` phase (after `prepare` with `CONFIG_APPLY=skip`) looks
at the line the package keeps for `pezate-setup` in `/etc/cron.deny`
(`packaging/README`, "The setup launcher"): the file the install left
and `dpkg -S` on it; `crontab -l` and a line piped into `crontab -` as
`pezate-setup` without no_new_privs (`setpriv --reuid --regid
--clear-groups` from root, only `PATH`), and the same as a control user
not in the file; then, on the same machine, `dpkg --purge`, a
`cron.deny` with a line of the administrator's (`someuser`, `root:adm
0644`), `dpkg -i` of `dist/` twice (a first install, then a configure
of the same version), `dpkg --purge` again, and last a `cron.deny` that
is a symbolic link to a file under `/root` through `dpkg -i` and
`dpkg --purge`. The executor is restarted before each purge, so its busy
marker is there again. The refusal is told by the words of the image's
cron, `You (<user>) are not allowed to use this program (crontab)`
(crontab(1): a user listed in `cron.deny` with no `cron.allow`). The
markers are listed at the top of `lib/cron_deny_guest.sh`.

| case | expected now |
|---|---|
| `k30-ub24-setup-cron-deny` | after the install `/etc/cron.deny` is a plain file, `root:root 0644`, with the one line `pezate-setup` and a final newline; `dpkg -S` prints nothing on stdout and exits 1 (`dpkg-query: no path found matching pattern /etc/cron.deny`); no `cron.allow`. As `pezate-setup` (NoNewPrivs 0): `crontab -l` and writing a crontab exit 1 with `You (pezate-setup) are not allowed to use this program (crontab)` and `See crontab(1) for more information`, no file under `/var/spool/cron/crontabs`; the control user gets `no crontab for pzt-cd-control` and writing exits 0 (its crontab is removed again). Purge: exit 0, the file removed (only that line was in it), `pezate-setup` kept, and `crontab -l` as it says `no crontab for pezate-setup`. With `someuser` in the file: the install exits 0, the file is `someuser`, `pezate-setup`, still `root:adm 0644`, and `crontab -l` is refused again; installing the same `.deb` again keeps one `pezate-setup` line; purge exits 0 and leaves only `someuser`, `root:adm 0644`. A symbolic link: install and purge exit 0 with `pezate: could not list pezate-setup in /etc/cron.deny` and `pezate: could not remove pezate-setup from /etc/cron.deny; remove that line by hand`, the link and its target unchanged. No `/etc/*.pezate-tmp` after any step. Whether `at` is installed is recorded (absent in the image) |

### The root end of the setup on its own (k34)

The `from-setup` phase (after `prepare` with `CONFIG_APPLY=skip` and
`AI_KEY=none`, so neither the setup marker nor the AI key is there) runs
`pezate-config-apply --from-setup` directly, as its code expects, since
the setup's parts that make the bundle are not shipped yet: as root, the
bundle `pezate-setup-bundle/1` (JSON with exactly `base_sha256`,
`config_toml`, `language` and, optionally, `ai_key`) on fd 0 through a
pipe, only `PATH` and `TERM` in the environment, and the answers typed on
its controlling terminal, a pseudo-terminal driven by
`lib/from_setup_drive.py`. Each answer is sent only after its question is
printed, because the tool drops typed-ahead input before each question.
The tool is started without `--draw-fd`, so k34 and k42 always see the
line form of the root screen: each marked line asked on its own with
`Approve this marked change? [Y/n]: `, then the whole change. On a
terminal of at least 80x24 the setup started by `pezate` hands a
draw-only role over instead: it shows the review read only, and root
then prints its own last check (`== Final check (printed by pezate's
root part) ==`, four lines, `Changes that need your approval:
{total}` with each of those lines, `[n/m]`, its mark and why it is
asked) and asks once, `Write all of this? Type y to write; Enter alone
writes nothing [y/N]: `, where only `y` or `yes` writes; k73 covers that
form.
The bundles are made in the VM from the case's `proposal-*.toml` files;
every key in them is made up for the test. Before each run the machine is
put back to the state after `prepare`, and the whole of `/etc/pezate` and
`/etc/polkit-1/rules.d` is hashed around every run. The keys the setup may and may not
change are two lists that together cover every key the configuration
diff names, so a key in neither list cannot be reached from a bundle; a
key the configuration does not know is refused earlier, by the parse. The
markers are listed at the top of `lib/from_setup_guest.sh`.

Writes after the final `y` are also made to fail, from outside the tool
and with no change to it: `chattr +i` (see chattr(1)) on the rules
directory, on `/etc/pezate`, on `/etc/pezate/ai.d` or on a rules file the
test placed, or the temporary name of the marker's atomic write
(`.polkit-applied.tmp-<pid>`) created by the driver just before the last
answer, so that the tool's exclusive create fails. Every flag is taken
off again after each run and on exit. Around each run the phase records
the kind, owner, mode and SHA-256 of `pezate.toml`, its copy, the rules,
the key and the marker, and reads the `setup_failed` record from the
journal.

Every run but one gives the tool on fd 3 the frame the launcher sends
when it passes no approval key (`{"schema":"pezate-setup-launcher/1"}`,
a pipe), as the launcher does. `by-hand-fd3-closed` closes fd 3 instead
(the driver's `--fd3 closed`), the form pezate-config-apply(8) documents
for root running the tool by hand; it expects the 0.5.1 behaviour (before
it, the tool's own copy of fd 0 took the number 3 and was read as the
frame, `launcher_invalid (not_the_format)` 9).

| case | expected now |
|---|---|
| `k34-ub24-config-apply-from-setup` | (Line form: no draw-only role, see above.) Refusals, each with the whole of `/etc/pezate` and `/etc/polkit-1/rules.d` unchanged (one hash shared with k29), no marker and no key file: each key the setup never changes (`approval.signers`, `allow.file_paths`, `level_b.sources`, `snapshot.backend`, `ai.auditor_model`, `ai.ca_file`, `ai.timeout_sec`, `ai.retries`, `scan.paths`, `notify.email`, `notify.journal`, `notify.max_per_hour`, `repositories.official`, `repositories.custom_packages`, one per run, and `ai.retries` with no `pezate.toml` against the built-in default) changed `setup_field_not_allowed` with the key, exit 4, nothing asked, nothing on the terminal, no record; `approval.mode` changed to `"auto-low-risk"` `setup_field_not_allowed (approval.mode)` 4 in the same way; `allow.file_paths`, `scan.paths` and `repositories.official` of the current file with the same entries in another order: not a change, `The configuration is unchanged.`, one question, on `y` the marker written and `pezate.toml` left as it is (`changes=0`); an unknown key in `[ai]` `setup_config_invalid` 4; a bundle with one more JSON key `bundle_invalid` 9; `approval.second_signer` from `other` to `same` `setup_field_not_allowed (approval.second_signer)` 4, while `same` to `other` is asked only as the whole change and, on `y`, written (with `pezate.toml.before-setup`, the rules and the marker). A proposal that lowers `rollback.mode` from `auto` to `manual`, adds `ai.endpoint` and changes `ai.model`, with a key: the screen, the key line, `[1/3] rollback.mode [LOWER]`, `[2/3] ai.endpoint [DESTINATION]`, `[3/3] ai.model [DESTINATION]`, each asked alone, then the whole change; `y` to all four writes the key (`root:root 0600`, the bundle's bytes, its line ends with the not-shown suffix), the copy of the old file, the new file, the rules and the marker, prints the final screen, and the journal gets `setup_applied` with `destination=2 lower=1 ai_key_written=yes`; the key appears in no output and not in the journal. `Y` on the first marked line, `yes` on the second or `Y` on the whole change (each asked again, then the end of input), Enter alone on the first marked line (it approves) then the end of input, or the end of input: `declined` 14, `Nothing was written.`, nothing changed. No terminal `no_terminal` 15; the lock held `setup_busy` 10; a bundle of 65537 bytes `bundle_too_large` 9; a comment added to `pezate.toml` after the bundle was made, or `base_sha256` `none` while the file exists, `config_changed_since_setup` 12; `ai.endpoint` with `?x=1` or `#frag` `setup_config_invalid (ai_endpoint_query, ai.endpoint)` 4. The proposal equal to the current file: `The configuration is unchanged.`, one question, and on `y` the key and the marker are written and `pezate.toml` is left as it is (no copy), the record says `changes=0 fields=-`; then the next run stops at once with `setup_already_done` 11 and the launcher's line on stdout. Writes after the final `y` made to fail (`chattr +i` or the marker's temporary name taken): the rules directory immutable after the key (a previous key placed), the copy and `pezate.toml` were written: `refused: permission` 7, `pezate.toml` and the previous key (`0600`) back, no rules, no marker, the copy kept, `a write failed; every file was put back as it was before the setup (the copy pezate.toml.before-setup is kept)` on stdout, the journal `setup_failed step=rules code=permission restored=yes` with the bundle's base, the proposal's hash and the changed keys; the same with no `pezate.toml` before (base `none`): `pezate.toml` removed again and the line without the words on the copy; `/etc/pezate` immutable with the unchanged proposal and a key: `step=marker`, the key and the rules removed, the line without the copy; the marker's temporary name taken once the tool starts writing the key (after its last check; the driver sees the key's temporary name with inotify and holds the tool with SIGSTOP until the name is placed): `temp_file_exists` 6, `step=marker`, every file back, the line with the copy; the same name placed before the last answer instead, so under `/etc/pezate` before the last check (`review-temp`): `config_changed_since_setup` 12 with the detail `since_review`, `step=rules_read`, `restored=none`, `Nothing was written.` and nothing written; `/etc/pezate/ai.d` immutable, with no previous key or with one: `step=key`, the write fails before its rename, so nothing was written: `restored=none`, `stopped before writing anything; no file was changed`, the previous key as it was, no line names the copy; an immutable rules file: the rename over it fails, so the rules were not replaced and are not put back: `restored=yes`, the key removed, `pezate.toml` back, the line with the copy, and the by-hand `cp` from the copy gives `pezate.toml` as at the start; as the rules directory case, with `/etc/pezate/ai.d` made immutable by a watcher right after the new key's rename (`fail-key-undo`): `restored=partial`, only the key listed as left (it exists), the `cp` advice, and last the line `the AI key was not put back to the previous one: run the setup again, or remove /etc/pezate/ai.d/api-key by hand`, which no other run prints. A key made at random for the run (`test-key-not-real-` and 32 hex digits, never written to a file by the test) with the marked proposal, `y` to all four: the key file holds exactly those bytes (`root:root 0600`), and the key is not on the terminal, stdout or stderr, in any field of this boot's journal, below `/var/lib/pezate-audit`, in `pezate.toml`, `pezate.toml.before-setup`, any other file below `/etc/pezate` or `/etc/polkit-1/rules.d`, or in the results. The marked proposal (on this btrfs `/`, the host `PL1`) is not offered the diff backup (k42): no offer question; the setup may not change `host.protection_level` (k42 has the refusal), so a host is offered it only when its current file already declares `PL0`. No run prints the warning that the `setup_failed` record was not sent. A rules file of mode `0666`, owned by another user, or over 1 MiB: `writable_by_others`, `wrong_owner` or `too_large` 6 before the first question (the rules are read and checked then), nothing on the terminal, no `setup_failed` record, nothing written. `by-hand-fd3-closed` (expects the 0.5.1 behaviour): the marked proposal with a key, `y` to all four, and fd 3 closed as in root's by-hand form of pezate-config-apply(8) (`3<&-`: no key and no group step): the run goes on as `marked-yes` (exit 0, the same three marked lines, the same files written, `setup_applied` with `destination=2 lower=1 ai_key_written=yes`), never `launcher_invalid (not_the_format)`, and the entries of `/etc/pezate/signers.d` and the line of the group `pezate-admin` unchanged |

### The setup's own proposal of the diff backup (k42)

On a host declared Protect-0 whose `/` is not btrfs, when the proposed
file keeps the default method `snapper`, `pezate-config-apply
--from-setup` proposes `snapshot.backend = "diff-backup"` itself, from its
own fixed code, never from the bundle (pezate-config-apply(8)). The
`setup-offer` phase (after `prepare` with `CONFIG_APPLY=skip` and
`AI_KEY=none`, on the ext4 image) runs the tool as k34 does
(`lib/from_setup_drive.py`, the `fs_*` functions of
`lib/from_setup_guest.sh`) with different answers, and resets the machine
between runs. The driver checks the offer's fixed texts byte for byte:
its header, the line `~ snapshot.backend snapper -> diff-backup [LOWER]`,
the risk sentence indented by four spaces, and its question. After the
first run that writes the method, it runs `pezate-config-apply --dry-run`,
restarts the executor and reads `pezate status --json`. The markers are
listed at the top of `lib/setup_offer_guest.sh`.

| case | expected now |
|---|---|
| `k42-ub24-ext4-setup-diffbackup-offer` | (Line form, as k34: started without `--draw-fd`.) The case's file (PL0, no `[snapshot]`) as the bundle: the first screen is the offer (header, `[LOWER]` line, risk sentence, `Add this change? Type y to add it, n to keep snapshot.backend as it is [y/N]: `). `y`, `y`, `y`: the approval screen shows the diff backup's notice, asks `[1/1] ~ snapshot.backend snapper -> diff-backup [LOWER]` with the same sentence, then the whole change; `pezate.toml` becomes the start file with `[snapshot]` and `backend = "diff-backup"` added, the copy, the rules and the marker are written, `setup_applied` with `changes=1 lower=1`; `--dry-run` exits 0; before the executor is restarted `pezate status` warns `state_location_unknown` and `executor_config_stale`, and after the restart it reports the hash of that file and `PL0` and neither warning. `y` then `n` to the marked line, `y`, `y`, `n` to the whole change, or the end of input at the offer: `declined` 14, `Nothing was written.`, nothing changed. `n` or `Y` at the offer: `snapshot.backend is kept as it is; the proposal was not added.`, then `The configuration is unchanged.` and one question; `y` leaves `pezate.toml` as it was (no backend line) and writes the rules and the marker. A bundle with `backend = "diff-backup"`: `setup_field_not_allowed (snapshot.backend)` 4, nothing on the terminal. The current file with `approval.mode = "auto-low-risk"`: the offer is still asked; the end of input writes nothing, `y` to all three writes the method. The host declared `PL1`: no offer, one question. The current file `PL1`, the bundle `PL0`: `setup_field_not_allowed (host.protection_level)` 4 (the setup may not change the protection level), nothing on the terminal, nothing written |

### An AI endpoint with a query or a fragment (k35)

The shared configuration parse refuses an `ai.endpoint` with a `?` or a
`#` (`ai_endpoint_query`, field `ai.endpoint`), so every component that
reads the file refuses it, not only the planner's own rules. The
`ai-endpoint-query` phase (after `prepare`) writes the case's
`endpoint-query.toml` and `endpoint-fragment.toml` in turn into
`/etc/pezate/pezate.toml`, runs `pezate-config-apply --dry-run` and
`pezate-config-apply`, the planner once (`plan_probe`) and a restart of
the executor, then puts the case's file back. The markers are listed with
`phase_ai_endpoint_query` in `lib/from_setup_guest.sh`.

| case | expected now |
|---|---|
| `k35-ub24-ai-endpoint-query-refused` | for `https://example.invalid/v1?x=1` and `https://example.invalid/v1#frag`: `pezate-config-apply --dry-run` and `pezate-config-apply` refuse `config_invalid (ai_endpoint_query, ai.endpoint)`, exit 4, and write nothing; the planner exits 1 with `ai_endpoint_query (ai.endpoint)` and writes no request; the executor does not start (`failed`, status 4, `config_invalid (ai_endpoint_query, field ai.endpoint)`). With the case's file back, `pezate-config-apply` succeeds and the executor runs |

### The rollback result directory removed (s91)

The root helper's result directory, `/var/lib/pezate-exec/rollback`, is
made by systemd-tmpfiles and never by the helper. When it is missing the
helper stops with `result_dir_invalid` (detail `missing`, exit 8) before
it changes anything, and the executor reads the failed job with no
result as `rollback_result_missing`. The phases are in
`lib/result_dir_guest.sh`, with the full list of markers:

- `rdir-remove` (after `approve`) waits until the plan is `verifying`,
  keeps the snapper numbers, the default subvolume and the package list,
  and removes the directory (`rdir:removed`, with its mode and owner
  before).
- `rdir-check` (after `run`) records what the refused rollback left
  (`rdir:snapper-unchanged`, `rdir:default-unchanged`,
  `rdir:packages-unchanged`, `rdir:no-tombstone`, `rdir:still-missing`),
  how often the helper ran (`rdir:helper-starts=<n>`, distinct
  invocations in the journal) and the executor's rollback events for the
  plan, `pezate status` as text and `--json`, and the spooled
  notifications of the plan with the codes of the `needs_attention` one
  and its journal line. It then waits `RDIR_WAIT` seconds (default 90),
  runs `pezate resume` and restarts the executor, and counts again
  (`rdir:after-wait:...`).
- `rdir-recover` runs `systemd-tmpfiles --create` and a signed
  `pezate rollback` of the plan; when the plan is then `awaiting_reboot`
  the VM reboots and `after-reboot` records the landing.

| case | what is checked |
|---|---|
| `s91-ub24-top-result-dir-missing` | the directory removed while `verifying`: the helper stops with `result_dir_invalid` (`missing`, exit 8) and changes nothing (no new snapshot, the default and the packages unchanged, no tombstone, the directory not made again); `needs_attention` with `rollback_result_missing`, the executor paused, the code in `pezate status`, `--json` and the `needs_attention` notification; `resume` refused with `host_blocked`, and after a wait and a restart the helper still ran once; after `systemd-tmpfiles --create` (mode 0750, root:pezate-exec) a signed `pezate rollback` switches, and after the reboot the plan is `rolled_back` with the package at `@FROM` |

### The rollback tombstone directory removed (s91)

The tombstone directory, `/var/lib/pezate-runner/rolled_back`, is made by
systemd-tmpfiles and never by the root helper. Just before it switches the
default subvolume the helper leaves the tombstone `rolled_back/<plan id>`;
when it cannot, it records `tombstone_unwritten=<reason>` on its journal
line and in its result file, and the rollback goes on. The phases are in
`lib/tombstone_dir_guest.sh`, with the full list of markers:

- `tdir-remove` (after `approve`) waits until the plan is `verifying`,
  keeps the default subvolume and removes the directory (`tdir:removed`,
  with its mode and owner before).
- `BEFORE_REBOOT=tombstone-check` records, before the reboot, whether the
  helper unit started (`tdir:helper-started`, its `Result` and exit
  status), the helper's code and `tombstone_unwritten` from its journal
  line, the result file and the executor's `rollback_result`, whether the
  default changed and whether a tombstone exists, the plan in `pezate
  status --json`, and the derived `tombstone-report=<ok-tombstone |
  not-switched | switched-unwritten-reported |
  switched-without-tombstone-unreported | unknown>`.
- `tdir-after` (after `run`, after the reboot) records the same again,
  runs `systemd-tmpfiles --create` when the directory is missing, and
  only when the plan was left `needs_attention` tries a signed `pezate
  rollback` (no reboot follows).

| case | what is checked |
|---|---|
| `s91-ub24-top-tombstone-dir-missing` | expects the build with the rollback helper under ProtectSystem=strict and optional state directories. The directory removed while `verifying`: the helper still starts and rolls back (`helper:rolled_back`), its journal line says `tombstone_unwritten=dir_missing`, a switch without a tombstone is never left unreported (`tombstone-report=switched-without-tombstone-unreported` absent), and after the reboot the plan is `rolled_back` with the package at `@FROM`, `/` the default and the rollback's new default |

### pezate check and the first procedure (q01, q02)

`pezate check` asks the executor to start `pezate-fetch.service` and
`pezate-scan.service` once now. `lib/check_now_guest.sh` holds the phases
and lists every marker. Both cases run on `ub24-btrfs-top` with the plain
1.0 to 1.1 update of `scenario-synth-a`.

| case | phases | what it checks |
|---|---|---|
| `q01-ub24-top-check-guards` | `chk-guards`, `chk-polkit`, `chk-limit` | a user not in `pezate-admin` cannot connect; `check_timer_disabled` for either timer, with the manual command in the detail, one `request_refused` line per uid, code and timer in 10 minutes (the two timers counted apart); a timer only stopped is not refused; an accepted check (the scanner's run replaced by `/bin/true`, so both start jobs end `done` within the executor's short look) prints its three fixed lines, writes `check_requested` and `check_started` and starts each unit once, and the chain makes a pending plan; `check_rate_limited` inside the window, one line per uid; what polkit lets `pezate-exec` start (an alias and a name without `.service` are recorded, not judged); the fetcher's `StartLimitBurst=` hit, then a check is refused with `check_unit_failed_to_start` (`pezate-fetch.service: start-limit-hit`), the advice names `journalctl -u` and `reset-failed`, the scanner is not started; after a reset and with the scanner's start slowed past the look, a check is accepted and logged `check_running`, not `check_started`; `pezate status` ends the collector's section with `Last fetch:` and `Last scan:` (and `--json` has `units`), as `crates/pezate-cli/src/status/units.rs` documents: `never ran` before either unit ran, `<time> backing_off (fetch_resolve_failed)` for the fetcher (JSON `backing_off`: it skips both sources in the backoff of the warm-up run, which failed with no network) and `<time> success` for the scanner after the accepted check, `previous run ended <time>; now: start-limit-hit` right after the start-limit refusal (JSON `start-limit-hit`), `running since` while the slowed scanner starts (JSON `running`); each time is systemd's, and the JSON `exit_time` the text's (`last-*` markers in `lib/check_now_guest.sh`) |
| `q02-ub24-top-check-first-procedure` | `chk-first`, `approve`, `run`, `chk-rollback` | check, status, list (text, `--state pending`, `--state done`, an unknown state refused before connecting, `--json`) and show as a member of `pezate-admin`; the planner's text and the notice's title carry an ESC sequence and a newline and never reach the list; approve, done, a signed rollback, rolled back after the reboot |

How a check leads to a plan in the VM: the fetcher has no network and
fails (a test-only drop-in sets its delay to 0 and its time limit to
10 s), its `OnFailure=` starts the collector on the synthetic notices,
and the collector's shipped `OnSuccess=` (prepare's copy without it is
moved aside for the check) starts the planner, which finds the recorded
answer through a runtime drop-in. One fetch and collector run comes
first, then the request is written, so the request the chain makes is
the same; both planner runs read the scanner's summary from a path with
none (`PEZATE_PLAN_SCAN_SUMMARY`), so a scan that ends in between does
not change it. The timers stay enabled and stopped for the whole case.

### Facts for reinstalling a previous .deb (u09)

`u09-ub24-top-diffbackup-probe` is a record, not a judgement: its only
phase, `diffbackup-probe` (`lib/diffbackup_probe_guest.sh` with
`lib/diffbackup_probe.py` and `lib/diffbackup_lock.py`), runs on the
image as built, without pezate, and writes every command and its output
to `out/diffbackup-probe.txt`. It makes `pzt-probe` 1.0 and 2.0 (one
conffile, a postinst that runs `systemctl daemon-reload` and
`try-restart` of a unit of the package, also through
`deb-systemd-invoke`) and `pzt-probe-epoch` with `dpkg-deb`, and serves
them on 127.0.0.1 only. Judged is only that the probe ran.

Recorded on Ubuntu 24.04 (dpkg 1.22.6ubuntu6.6, apt 2.8.4ubuntu0.1,
systemd 255.4-1ubuntu8.19):

- `dpkg -i --force-confold --force-confdef` of 1.0 over 2.0 (with or
  without `--force-downgrade`, which is the default; dpkg warns
  `downgrading pzt-probe from 2.0 to 1.0`): a conffile as 2.0 shipped it
  is replaced by the 1.0 bytes (`Installing new version of config
  file`); a conffile edited after the upgrade is kept as edited, and the
  1.0 bytes are left as `/etc/pzt-probe.conf.dpkg-dist`; one edited
  under 1.0 and kept through the upgrade is kept again; one deleted
  under 2.0 stays deleted (`Deleted (by you or by a script) since
  installation`). In every case `${Conffiles}` then holds the MD5 of the
  file 1.0 ships, not of the bytes on disk.
- `/var/cache/apt/archives` is `root:root 0755`, `partial/` is
  `_apt:root 0700` (uid 42). A download in progress is
  `partial/<name>_<version>_<arch>.deb`, `_apt:nogroup 0644`; once done
  it is moved to `archives/` as `root:root 0644`. An epoch is written
  `%3a` in the file name (`pzt-probe-epoch_1%3a1.0~rc1+b1_all.deb`).
  `apt-config` has only `Binary::apt::APT::Keep-Downloaded-Packages
  "0"`: `apt-get install` keeps the .deb, `apt install` removes it after
  the install. The image had 20 .deb files in the cache from its build.
- The downgrade in a `systemd-run --wait --pipe` unit succeeds, the
  postinst's `daemon-reload` and both `try-restart` calls return 0 and
  restart the unit, with `NoNewPrivileges=yes`,
  `RestrictAddressFamilies=AF_UNIX`, `PrivateNetwork=yes`,
  `IPAddressDeny=any`, `UMask=0077` (file modes come from the package)
  and `CapabilityBoundingSet=~CAP_SYS_MODULE CAP_SYS_BOOT CAP_SYS_RAWIO
  CAP_SYS_PTRACE CAP_SYS_TIME CAP_MAC_ADMIN CAP_BPF CAP_NET_ADMIN`, in
  any of these combinations. Under `ProtectSystem=strict` with
  `ReadWritePaths=/var/lib/dpkg /var/cache/apt /etc /usr` it also exits
  0, but dpkg cannot open `/var/log/dpkg.log`, needrestart's hook cannot
  touch `/run/needrestart/unpacked` and the postinst cannot write its own
  state under `/var/lib` (each `Read-only file system`).
- Under `ProtectSystem=strict` an fcntl `F_SETLK` `F_WRLCK` lock on
  `/var/lib/dpkg/lock-frontend` is taken with `ReadWritePaths=` of the
  directory or of the file alone (also with only `CAP_DAC_READ_SEARCH
  CAP_CHOWN`); without it the read-write open fails with `EROFS` (a
  read-only descriptor gives `EBADF` for a write lock, as fcntl(2) says).
- While another process holds that lock: `apt-get install` and `apt-get
  check` exit 100 at once (`E: Could not get lock
  /var/lib/dpkg/lock-frontend. It is held by process <pid> (python3)`,
  then `E: Unable to acquire the dpkg frontend lock ...`; with
  `DPkg::Lock::Timeout=5` after 5 s), `dpkg -i` exits 2 (`dpkg: error:
  dpkg frontend lock was locked by another process with pid <pid>`). A
  `dpkg -i` with `DPKG_FRONTEND_LOCKED=1` in its environment runs and
  succeeds, as a child of the holder and also as an unrelated process;
  `apt-get` with that variable still exits 100.
- Journal lines (`journalctl -t pezate-diffbackup`): all have `_UID=0`.
  `logger` gives `_TRANSPORT=syslog`, `systemd-cat` `stdout`, `logger
  --journald` and a datagram to `/run/systemd/journal/socket`
  `journal`. From a root login over `ssh -tt` the sender is in
  `session-<n>.scope` (`_SYSTEMD_SESSION`, `_AUDIT_LOGINUID=0`), from a
  unit in `run-u<n>.service` with `_SYSTEMD_INVOCATION_ID`; but for a
  sender that exits at once (`logger`, the `cat` of `systemd-cat`) the
  unit and session fields are sometimes missing, so only the native
  datagram from a process still running showed them every time. In the
  shell: over `ssh -tt` `tty` is `/dev/pts/0`, `[ -t 0 ]` is true and
  `INVOCATION_ID` is unset; over `ssh -T` there is no tty; in a unit
  (also with `--pipe`) there is no tty, `INVOCATION_ID` is set, and
  `/proc/self/loginuid` is 4294967295.

### The diff backup through pezate (w01, w02, w03, w04, w05)

These cases drive `snapshot.backend = "diff-backup"` (host declared
`PL0`) through pezate, round by round on one host, with
`TEST_REPO=synthetic-diffbackup`. `lib/diffbackup_guest.sh` holds the
phases (`dfb-step`, `dfb-pre`, `dfb-arm`, `dfb-mid`), the round kinds of
`DFB_ROUNDS` and every marker. `scenario-diff-a` 1.0 to 2.0 changes the
conffile `/etc/scenario-diff-a/main.conf`, and the 2.0 service exits 20 s
after its start, so the plan's own check passes and the second health
check (60 s) fails: pezate restores from the copy. `scenario-diff-b` is
never in a plan. The packages are not named `pezate-*`: pezate's own
packages are never copied (`diff_core_package`). The executor runs at
most five procedures a day and starts at most three rollbacks a day, so
no case has more than five applied rounds or three rollbacks.

Test-only changes to the host, in the throwaway VM only:

- The repository is in the `dists/` layout (suite
  `scenario-diffbackup`, component `main`) and read with apt's `copy:`
  method, so apt keeps the downloaded `.deb` in `/var/cache/apt/archives`
  as for a remote one. The helper checks the lists with the fixed Ubuntu
  archive keyring alone, so the public half of the key made in the VM is
  appended to `/usr/share/keyrings/ubuntu-archive-keyring.gpg`.
- Nothing else of the image is changed: its Ubuntu lists, the lists of
  the flat repository (`Suites: ./`) pezate was installed from,
  `dracut-install` and snapd's `/usr/lib/dracut/dracut.conf.d` all stay,
  and the helper saves on it. The `InRelease` files of all lists are
  kept in `out/dfb-image-lists/`. `DFB_LISTS=aside` (the image's lists
  taken away) and `DFB_DRACUT=remove` (the dracut traces taken away)
  are still in `lib/diffbackup_guest.sh`, but no case sets them now.

When a save is refused with `gpgv_failed`, `out/dfb-debug-*.txt` also
holds, once per case, the same save run by hand as root, with one list
set aside at a time, in transient units with the shipped unit's
settings (each left out once, then each remaining line of the unit
added once, with the output to a pipe and to the journal), the shipped
unit started again, and its environment.

| case | rounds | what it checks |
|---|---|---|
| `w01-ub24-ext4-diffbackup-restore` | `conf-restore`, `conf-edited`, `state-moved` | show, show `--json` and the approval screen carry the notice, the `Restore: diff-backup (partial), 1 packages, 1 configuration files` line and the fixed sentences on the restore; the helper saves before the apply; after the failed check the restore brings back 1.0 and the 1.0 conffile bytes (`rolled_back`, `second_check_failed`; landed), status shows the notice, the `Restore: diff-backup, saved at` line and the `Rolled back to the previous versions` line, and the notifications of the plan carry `diff_backup_partial`; a conffile edited before the plan is back as edited after the restore; `scenario-diff-b` upgraded with apt-get while verifying makes the restore refuse (`diff_state_moved`, `outside_ledger`), nothing restored, `needs_attention`, its `restore_class` `rollback_failed` in both JSON forms of status and the `Needs attention: rollback_failed: ...` line (`null` and no line after a landed restore), `diff_backup` in both JSON forms without `safety_lost`. Then `restore --by-hand` of that plan: `by_hand_refused` (detail `tty`, exit 54) with no terminal, `by_hand_refused` (`in_unit`) inside a unit, `not_root` (exit 10) as uid 65534, and on a pseudo-terminal past those checks; with no terminal, in a unit and as uid 65534 the notice comes first and `Nothing was changed. ...` last; no `<3>` or `<6>` prefix on the terminal or in the journal of the save and restore units |
| `w02-ub24-ext4-diffbackup-refusals` | `stock-dracut`, `missing-deb`, `sha1`, `diverted`, `gpgv-gw` | `approval.mode = "auto-low-risk"` is read, status warns `auto_restore_partial` with its line, and each plan is still `pending` 30 s after submit; the image as built (`dracut-install` installed, `/usr/lib/dracut` there; the dracut rule of gate 1 leaves both out): the save is not refused, 2.0 fails its second check and 1.0 is restored from the copy (`rolled_back`, `second_check_failed`); the 1.0 `.deb` neither in a list nor in the cache: `invalid`, `diff_previous_deb_missing`; the repository's InRelease signed with SHA-1 (gpgv's `VALIDSIG` hash field 2), a local diversion of `/usr/bin/gpgv`, `/usr/bin/gpgv` group-writable: the helper's scan of the lists is refused, so the save is refused with `diff_previous_deb_missing` and the scan's code and its fixed word as detail (`inrelease_malformed:validsig_hash_weak`, `gpgv_failed:gpgv_diverted`, `gpgv_failed:program_writable`), nothing installed, each put back (the diversions file byte for byte, the mode 0755) |
| `w03-ub24-top-diffbackup-chosen` | `decline`, `decline`, `tamper-copy`, `fixed-by-hand` | on `ub24-btrfs-top` with the backend written: not refused for snapper being there; status warns `diff_backup_chosen_over_snapshot` with its line, show, show `--json` (`snapshot_available`, the notice with the second sentence) and the approval screen (answered no) carry the second sentence; a pending plan's status has no notice (it has no copy yet); then without the key and the executor restarted (`DFB_NEXT_CONFIG_ROUND=2`), the plan's `restore_backend` is `snapper`, without the warning or the notice; then the key back (`DFB_CONFIG_BACK=yes`) and one byte of the stored previous `.deb` changed while verifying: the restore refuses (`diff_copy_mismatch`), `needs_attention`, 2.0 stays, status shows the notice with the second sentence, `diff_backup` (no `safety_lost`) and `restore_class` `rollback_failed` in both JSON forms, the `Needs attention: rollback_failed: ...` line; `pezate resume` is refused (`host_blocked`). Then a person puts 1.0 back with `apt-get` (`fix:*`: 1.0, the 1.0 conffile, the unit active); the plan of round 4 is approved and stays `approved` for 60 s while round 3 holds; a signed `pezate keep` of round 3 with `--reason fixed_by_hand` closes it (`done`, `kept_as_is`, `kept_as_is` in status, nothing on the host changed by the keep), `resume` is accepted, and round 4 runs as `conf-restore` (`rolled_back`, `second_check_failed`, 1.0 restored from its copy, `restore_class` `null`). No snapper snapshot is recorded |
| `w04-ub24-ext4-diffbackup-upgrade-during-save` | `upgrade-during-save`, `upgrade-before-save`, `remove-during-save` | the package changed while the copy is made: a test-only runtime drop-in holds the save unit in an `ExecStartPre=` that waits for a gate file, so the unit is `activating` and the helper has not started (nor taken dpkg's front-end lock); a test watcher notes the unit. (Held with `SIGSTOP` instead, the save may already hold the lock: `apt-get` then stops with `Could not get lock /var/lib/dpkg/lock-frontend` before any package script runs.) Before rounds 1 and 2 the installed pezate `.deb`, unpacked and built again with only a higher `Version` (`dpkg-deb -R`, `-b`; the members' modes, owners, sizes and names compared), is added to the signed repository pezate came from. Round 1, `apt-get install pezate` during the save: the prerm stops the executor and then the save and prints the fixed sentence (`pezate: stopped the executor and the copy of the current package versions ...`), the plan is not applied, the stopped save leaves no result the executor uses, the executor is still inactive 20 s after the upgrade and status says `Executor: not running`; started by hand it does not apply the plan. Round 2, the same upgrade while the plan waits for approval: nothing is stopped, the executor stays active, and the plan, made before the upgrade, is refused (`invalid`, `inventory_changed`), nothing changed. Round 3, `apt-get remove pezate` during the save: refused by the busy marker (`pezate: not removing: the executor's marker says: busy running. ...`, apt exit 100, the package stays); then `PEZATE_FORCE_REMOVE=1`: a second test watcher sees the executor end and then the save (by each unit's `InactiveEnterTimestampMonotonic`), both while the helper's file is still there, and the `kept:` line is printed |
| `w05-ub24-ext4-diffbackup-change-during-restore` | `remove-during-restore`, `upgrade-during-restore` | the package changed while the diff backup restores a plan (`DFB_LISTS=dist-aside`): each plan upgrades `scenario-diff-a` to 2.0, which fails the second check; the same test-only gate as in w04, on the restore unit (`pezate-diffbackup-restore@`), holds it `activating` before the helper starts. Round 1, `apt-get remove pezate` while the restore is held: refused with one of the prerm's fixed sentences (apt exit 100), the package stays (`ii`), the helper's file stays, the restore still waits, nothing is stopped; then `PEZATE_FORCE_REMOVE=1 apt-get remove pezate`: the force line is printed and then the restore check refuses (`pezate: not removing: pezate is rolling back a plan by installing the earlier package versions again (pezate-diffbackup-restore); ...`), apt exit 100, the package stays; then the gate opens, the restore ends (`success`) and the plan is `rolled_back` (`second_check_failed`) with 1.0 and the 1.0 conffile. Round 2, the installed pezate `.deb` built again with a higher `Version` (as in w04, but installed by its path: the source pezate came from is aside) and installed with `apt-get install` while the restore is held: not refused (exit 0, no sentence), the new version installed, the executor still active, the restore still `activating`. Once the gate opens the restore refuses before any change (`diff_state_moved`: the upgrade of pezate is a change outside the copy), the plan is `needs_attention` with `restore_class` `rollback_failed` and no `safety_lost`, 2.0 stays. Then (phase `keep`) `pezate resume` is refused (`host_blocked`), a signed `pezate keep` of round 2 with `--reason accepted_as_is` closes it (`done`, `kept_as_is`, 2.0 still installed, nothing changed by the keep) and `resume` is accepted. The restore unit's end, whether apt printed `Waiting for cache lock` or `Could not get lock` and the upgrade's seconds are recorded (`restore:*`, `upgrade:lock-*`, `out/dfb-upgrade-2.txt`) and not judged |

Findings on pezate main 79af5139, fixed in 6569c03b (the cases now
expect the fixed output): the shipped save unit refused every save
(`gpgv_failed`: with `User=root` the save ran without `CAP_SETUID`, see
u15); a refused scan of the lists kept only its code word as detail; a
flat repository (`Suites: ./`) and the `noble-security` `InRelease` of
the 24.04 images made every save fail; the stock 24.04 images were
refused as dracut hosts; `save` and `restore --by-hand` printed the
journal priority prefix (`<3>`, `<6>`) on the terminal; as a user other
than root, `restore --by-hand` printed neither the notice nor the
`Nothing was changed.` line.

Findings on pezate main 6569c03b (w01, w02, w03, w04 on that build):

- `pezate status <plan id> --json` has no `diff_backup` key at all for a
  procedure saved and restored by the diff backup (nor the list form,
  `pezate status --json`), although pezate(1) says each such procedure
  has a `diff_backup` object (`copied_at`, `snapshot_available`,
  `safety_lost`, `drift`). The text form has the notice and the
  `Restore: diff-backup, saved at` line. w01 and w03 fail only on
  `status-json:diff-backup=yes` and `status-json:safety-lost=none`.
- apt keeps the `Packages` list of a `file:` source as a symbolic link
  into the repository (`lists:link=...`); with such a list the helper
  refuses every save (`diff_previous_deb_missing`, detail
  `lists_unreadable:link`). The cases install pezate from a `file:`
  source, so w01, w02 and w03 take that source away
  (`DFB_LISTS=dist-aside`); w04 keeps it.
- The prerm's test for a running save, `systemctl is-active --quiet
  'pezate-diffbackup-save@*.service'`, is false while the save runs:
  the save unit is `activating` until the helper exits, and
  `is-active` answers 0 only for `active` (here exit 3). So on an
  upgrade during the save nothing is stopped and no sentence is
  printed; the executor keeps waiting, and the save, once it goes on,
  ends and the executor uses its result (w04 round 1: the save resumed
  after the upgrade ended with `lists_unreadable:link`, the plan
  `invalid`). On `PEZATE_FORCE_REMOVE=1 apt-get remove` the executor is
  stopped by the later `disable --now`, but the save is not stopped
  before the files go (`order:save=not-ended`). w04 fails on these
  markers.
- A plain `apt-get remove pezate` during the save is refused by the busy
  marker (`busy running`: the save is step 0 of a running plan), before
  the prerm looks at the save; w04 expects that.
- An upgrade of pezate while a plan waits for approval makes that plan
  `invalid` (`inventory_changed`) when approved; w04 expects that.
- A restore the helper refused before changing anything
  (`diff_copy_mismatch`, `diff_state_moved`) leaves the procedure
  `needs_attention` with a reason outside the executor's table of
  classes, so it counts as class C: `pezate resume` and every new plan
  are refused (`host_blocked`), `pezate keep` takes class B only, and
  the signed `rollback` does not start the diff backup's restore; the
  page names no signed action that closes it (w03 round 2 of the
  earlier order stopped there, so the refused restore is now its last
  round).
- A previous `.deb` in no list and not in the cache gives `invalid` at
  the first step (`diff_previous_deb_missing`), not a procedure prepared
  for a person to run.

On the build with the prerm that looks for a running diff-backup unit
with `systemctl list-units --state=activating,active,deactivating,reloading`
(w04 and w05):

- w04 passes. Round 1: the upgrade prints the fixed sentence, apt exit
  0, the executor is `inactive` after it and 20 s later, the save unit
  ends `failed` (result `signal`) without a result file; started by
  hand, the executor makes the plan `invalid` (`interrupted`) without
  applying it. Round 3: the plain remove is still refused by the busy
  marker; with `PEZATE_FORCE_REMOVE=1` the remove prints no sentence of
  its own about the save, and the save ends after the executor (23 ms later). Both
  can end between two polls of the watcher, so the order is judged by
  each unit's `InactiveEnterTimestampMonotonic` (`order:by-time`).
- w05 round 1: the plain remove is refused by the busy marker first
  (`pezate: not removing: the executor's marker says: busy
  rolling_back. ...`), before the prerm looks at the restore; with
  `PEZATE_FORCE_REMOVE=1` the force line is printed and then the
  restore's fixed sentence, prerm exit 1, apt exit 100 both times; the
  package, the executor and the held restore stay. Once the gate opens
  the restore ends `restored` and the plan is `rolled_back`.
- w05 round 2 (recorded, not judged): the upgrade during the held
  restore took 8 to 9 s (two runs), exit 0, with neither `Waiting for cache lock` nor
  `Could not get lock` (the held restore has not taken dpkg's lock);
  nothing was printed by the prerm, the executor and the restore unit
  stayed as they were. When the gate opened, the restore refused:
  `pezate-diffbackup code=diff_state_moved detail=outside_ledger`, unit
  exit status 50 (`exit-code`); the plan is `needs_attention`
  (`diff_state_moved`), scenario-diff-a stays 2.0 with the 2.0 conffile
  and its service inactive, and the executor paused itself. The upgrade
  of pezate itself counts as a change outside the copy.

On pezate main 4032a934 (w01 to w05 and u15 on that build):

- `pezate status <plan id> --json` and `pezate status --json` carry
  `diff_backup` (`copied_at`; `snapshot_available` only when `true`;
  no `safety_lost`) and `restore_class`: `rollback_failed` for a plan
  `needs_attention` after a restore refused before any change
  (`diff_copy_mismatch` in w03, `diff_state_moved` in w01 and w05),
  `null` for a `rolled_back` one. The text of `pezate status <plan id>`
  has `Needs attention: rollback_failed: <the fixed sentence>`. w01 and
  w03 now pass with `status-json:diff-backup=yes` and
  `status-json:safety-lost=none`.
- Those refusals are class B: `pezate resume` is refused
  (`host_blocked`, the plan listed with `(class B)`), a plan approved
  meanwhile stays `approved`, and a signed `pezate keep` closes the plan
  (`done`, `kept_as_is`) with `fixed_by_hand` (w03, after 1.0 was put
  back with apt-get) or `accepted_as_is` (w05 round 2, 2.0 left as it
  is); then `resume` is accepted and, in w03, the next plan runs and is
  restored from its own copy. No round marks a plan
  `restore_safety_lost`, so the refusal of keep for a marked plan is not
  exercised here.
- The order watcher of w04 round 3 may read the executor's unit only
  after it was unloaded (its file removed, systemd reloaded), when its
  `InactiveEnterTimestampMonotonic` is 0; the order is then taken from
  systemd's own lines in the journal (`order:time-from=journal`).

### Connection slots (q03)

The executor limits connections per socket and per peer uid: `plan.sock`
4 (4 per uid), `admin.sock` 8 (3 per uid other than root, one place kept
for root, so other uids hold at most 7 between them), `audit.sock` 4 (4
per uid). A connection over a limit is answered `executor_busy` and
closed; a served connection must send its whole request within 5 s of
its accept. `lib/slots_filled_guest.sh` holds the phase and lists every
marker; it runs on `ub24-btrfs-top` with pezate installed and no test
repository.

| case | phases | what it checks |
|---|---|---|
| `q03-ub24-top-exec-slots-filled` | `slots-filled` | three throwaway `pezate-admin` members open connections on `admin.sock` that send nothing: the 4th of one uid is refused (`limit=uid`), the 8th overall (7 held) is refused (`limit=socket`). While they are held, `pezate status` as such a user shows `Executor: busy (executor_busy)` and exits 4 (never `not reached`), and as root shows `Executor: running` and exits 0. The executor closes the held connections about 5 s after their accept (also when they send one byte a second), and their places are free again. Journal: one `connection_refused ... code=executor_busy limit=...` and one `connection_closed ... code=request_timeout` line per socket, uid and line within 60 s, the next carrying `suppressed=2`. `plan.sock` and `audit.sock` refuse the 5th connection of their user (`limit=uid`). A `plan.sock` request of 3 MiB less 1 KiB is read and answered within the deadline. The planner's own submit of a large plan is not measured (no AI answer is driven) |

Before the per-socket limits, the same case recorded the old behaviour
as a baseline: one shared limit of 16 connections across the three
sockets and no total deadline, so 16 slow clients (15 as the planner's
user on `plan.sock`, 1 as a `pezate-admin` member) held every slot, and
root's `pezate status` then exited 1 with `Executor: not reached` and no
journal line. That is history only, not an expectation.

### What gpgv prints for an InRelease file (u10)

`u10-ub24-top-gpgv-status-probe` is a record, not a judgement: its only
phase, `gpgv-probe` (`lib/gpgv_probe_guest.sh` with
`lib/gpgv_probe.py`), runs on the image as built, without pezate and
without the network, and writes every command, its exit code, the length
and SHA-256 of its stdout and its stderr verbatim to
`out/gpgv-probe.txt`. The form is `env -i /usr/bin/gpgv --homedir <dir>
--keyring <keyring> --status-fd 2 [human log option] --output - <file>`
on the four InRelease files in `/var/lib/apt/lists`, on copies changed
by one byte, doubled or with text around the block, against a throwaway
key made with gpg, and with the home directory missing or not writable.
Judged is only that the probe ran.

Recorded on Ubuntu 24.04 (gpgv 2.4.4-2ubuntu17.6, libgcrypt 1.10.3,
ubuntu-keyring 2023.11.28.1):

- gpgv(1) lists `--logger-fd n` ("Write log output to file descriptor n
  and not to stderr") and `--log-file file` ("Same as --logger-fd,
  except the logger data is written to file file"). `--logger-file` is
  rejected (`gpgv: invalid option "--logger-file"`, exit 2, nothing on
  stdout). `--logger-fd 3` with fd 3 closed exits 2 with `gpgv: Fatal:
  gpgrt_log_set_sink: fd is invalid: Bad file descriptor`. `--log-file`
  in a missing directory falls back to stderr, with lines prefixed by a
  time stamp and `gpgv[<pid>]`. `--quiet` removes none of the log lines.
- With `--logger-fd 3 3>/dev/null` or `--log-file /dev/null`, every
  stderr line in every case starts with `[GNUPG:] `. Without either,
  `gpgv: ` lines (`Signature made ...`, `using RSA key ...`, `Good
  signature from ...`, `BAD signature from ...`, `Can't check
  signature: No public key`, `WARNING: multiple plaintexts seen`) are
  mixed in between the status lines.
- A good file: exit 0; status `PLAINTEXT 74 0`, `NEWSIG`,
  `KEY_CONSIDERED`, `SIG_ID`, `GOODSIG`, `VALIDSIG`; stdout is the
  signed text (the backports file: 125291 of 126173 bytes).
- One byte changed in the signed text: exit 1, `BADSIG`, and stdout
  still holds the whole changed text.
- An unrelated or empty keyring: exit 2, `ERRSIG` and `NO_PUBKEY`;
  stdout holds the whole text. A missing keyring adds `ERROR
  add_keyblock_resource` and `ERROR keydb_search` status lines.
- Two clearsigned blocks (the same one twice, or two different ones):
  exit 2; the first block's `GOODSIG` and `VALIDSIG`, then `ERROR
  proc_pkt.plaintext 89_BAD_DATA`; stdout is the first block's text
  only. Text after the signature or before the `BEGIN` line: exit 0, and
  stdout is the signed text only, the same bytes as without it.
- The home directory missing, a file, `0500` or `0755`, or not reachable
  for the user that runs gpgv (nobody with a root-owned `0700`
  directory): no change in exit code, stdout or stderr, and gpgv leaves
  nothing in it.

### Level-B (script) steps never become a plan to approve (g20)

The recorded answer of `g20-ub24-top-l3-no-plan` is a snapshot and one
Level-B step (`{"op":"level_b","script":...}`); that of
`g20-ub24-top-l3-mixed-no-plan` adds an allowed upgrade of
`scenario-synth-a` before it. The script's text only touches
`/var/tmp/pezate-g20-l3-ran` and is never run. Phases
`prepare:script-baseline:plan:script-gate` (`lib/l3_gate_guest.sh`,
which lists the markers): `script-baseline` keeps the SHA-256 of
`/var/lib/dpkg/status`, the number of btrfs subvolumes and whether the
marker file exists; with `L3_LEVEL_B_ENABLED=yes` in `scenario.env` it
first appends `[level_b]` with `enabled = true` to
`/etc/pezate/pezate.toml` (as `packaging/pezate.toml.example` shows),
runs `pezate-config-apply` and restarts the executor, so the planner and
the executor both read the setting (`level-b-config:line=present`,
`level-b-config:apply-exit=0`, `level-b-config:exec-active=yes`; the
line is read again in `script-gate`). The refusals do not depend on the
setting: in this version the planner never offers script steps and the
executor refuses them at submit, whatever `[level_b] enabled` says;
`plan` runs the planner on the recorded answer;
`script-gate` reads what the planner said and wrote, then submits the
same steps itself, as the planner's user on `plan.sock`, bound by hash
with their bundle (as a planner that skipped its own rule would send
them), and asks `show`, `show --json`, `approve`, `approve --dangerous`
(on a pseudo-terminal, answered `n`), `status <id>` and `hand-off` for
both ids.

| Case | Expected |
|---|---|
| `g20-ub24-top-l3-no-plan` | the system prompt says Level-B steps are not available; the planner refuses the answer with `level_b_disabled` at step 1 (`plan_refused`, the journal line, `<id>.refused.json`, plan status `answer_refused`), writes no plan and sends nothing; the direct submission is refused with `level_b_unsupported` (the reply and one executor `plan_refused`); for both ids show, approve and approve `--dangerous` are refused with `unknown_plan`, `status <id>` says `no such procedure`, hand-off is refused with `not_hand_off` and writes no folder; status and list show no plan and no hand-off; dpkg's status, the subvolumes, the package and the marker file are unchanged |
| `g20-ub24-top-l3-mixed-no-plan` | the same, with `level_b_disabled` at step 2: the allowed upgrade does not carry the plan through, and the package stays at its old version; with `[level_b] enabled = true` written before the plan (`L3_LEVEL_B_ENABLED=yes`): `pezate-config-apply` exits 0, the executor is active after its restart, and the line is still in `pezate.toml` after the gate. Passed on the main e62777f5 build (2026-11-30) |

### The executor checks package targets against the allow list (g30)

The case's `pezate.toml` lists only `scenario-synth-a` in
`allow.packages`. In
`g30-ub24-top-allowlist-enforced-by-executor` the synthetic repository
offers 1.1 of `scenario-synth-a` and `scenario-synth-b`
(`synthetic-two-update`, one synthetic notice naming both); the planner's
plan upgrades `scenario-synth-a` and is the control round. Phases
`prepare:plan:allow-gate:approve:run`: `allow-gate`
(`lib/allow_gate_guest.sh`, which lists the markers) submits, as the
planner's user on `plan.sock`, a procedure that upgrades
`scenario-synth-b` 1.0 to 1.1, bound to the same request (as a planner
that skipped its own allow-list rule would send it; the same way of
submitting as `script-gate` above). The refusal code expected is the one
variable `EXPECTED_ALLOW_REFUSAL` in `scenario.env`.
`g30-ub24-top-allowlist-narrowed-after-approve` takes `scenario-synth-a`
out of the list after approval (`config-edit` with
`CONFIG_EDIT_RESTART=yes`, as in k18).

| Case | Expected |
|---|---|
| `g30-ub24-top-allowlist-enforced-by-executor` | the submission is refused with `EXPECTED_ALLOW_REFUSAL` (`package_not_allowed`): the reply and one executor `plan_refused`, no `plan_accepted` with it (`audit-count:plan_accepted=1`, the control's), `status <id>` says `no such procedure`, not in status as a plan or a hand-off; the control plan is `pending` meanwhile, then approved and `done`: `scenario-synth-a` at `@TO`, `scenario-synth-b` stays at 1.0; every audit chain verifies |
| `g30-ub24-top-allowlist-narrowed-after-approve` | approved while paused; with an empty `allow.packages`, `pezate-config-apply` exits 0 and the executor restarts; at resume the plan becomes `invalid` with `package_not_allowed` before step 0 (no `step_started`, `snapshot_recorded` or `package_apply_result`, not `executor_config_stale`); `scenario-synth-a` stays at its old version |

Both cases expect the build where the executor checks the package
allow list.

### btrfs set-default in a systemd sandbox (u11)

`u11-ub24-top-rollback-sandbox-probe` is a record, not a judgement: its
only phase, `rollback-sandbox-probe` (`lib/rollback_sandbox_probe_guest.sh`
with `lib/rollback_sandbox_probe.py`), runs on the image as built,
without pezate and without a reboot. It makes the snapper `root` config
if there is none, makes one snapshot with `snapper create -d probe`, and
then runs, each in its own `systemd-run --wait --pipe --collect -p
ProtectSystem=<v> [-p ReadWritePaths=...] [-p CapabilityBoundingSet=...]`
unit: `os.statvfs` on `/` and `/.snapshots`, `btrfs subvolume
set-default <snapshot id> /`, the same with `/.snapshots` as the path,
and `btrfs subvolume snapshot -r / /.snapshots/probe-ro-<variant>`. After
every set-default the default is read outside the sandbox and put back;
the probe snapshots are deleted at the end. Every command, its exit code
and its output go to `out/rollback-sandbox-probe.txt`. Judged is only
that the probe ran.

Recorded on Ubuntu 24.04 (kernel 6.8.0-147, systemd 255.4-1ubuntu8.19,
btrfs-progs 6.6.3, snapper 0.10.6). On this image `/` is the top-level
subvolume (`subvolid=5`), the default is `ID 5 (FS_TREE)`, and
`/.snapshots` is a nested subvolume (id 258), not a mount of its own:

| Sandbox | ST_RDONLY `/` | ST_RDONLY `/.snapshots` | set-default on `/` | set-default on `/.snapshots` | snapshot -r into `/.snapshots` |
|---|---|---|---|---|---|
| none | 0 | 0 | exit 0, changed | exit 0, changed | exit 0 |
| strict, RW `/.snapshots` | 1 | 0 | exit 1, `ERROR: Could not set default subvolume: Read-only file system` | exit 0, changed | exit 0 |
| strict, RW `/.snapshots` and `/` | 1 | 0 | exit 1, same error | exit 0, changed | exit 0 |
| full | 0 | 0 | exit 0, changed | exit 0, changed | exit 0 |
| yes | 0 | 0 | exit 0, changed | exit 0, changed | exit 0 |
| each of strict, full, yes with `CapabilityBoundingSet=CAP_SYS_ADMIN CAP_DAC_OVERRIDE CAP_FOWNER` | as without | as without | as without | as without | exit 0 |

- `ReadWritePaths=/` under `ProtectSystem=strict` leaves `/` read-only
  (`f_flag=0x1001`).
- The default subvolume belongs to the whole file system, and
  set-default failed only when the path it was given was on a read-only
  mount: a sandbox with any writable path on the same btrfs (here the
  `ReadWritePaths=` bind mount of `/.snapshots`) changed it.

### snapper rollback in a systemd sandbox (u12)

`u12-ub24-top-snapper-rollback-sandbox-probe` is a record, not a
judgement: its only phase, `snapper-rollback-sandbox-probe`
(`lib/snapper_rollback_sandbox_probe_guest.sh` with
`lib/snapper_rollback_sandbox_probe.py`), runs on the image as built,
without pezate and without a reboot. It makes the snapper `root` config
(`TIMELINE_CREATE=no`), one snapshot N with `snapper -c root create -d
probe-base --print-number`, and then runs `/usr/bin/snapper --ambit
classic -c root rollback N` without a sandbox and in transient units
(`systemd-run --wait --pipe --collect -p ...`). After every try it
records `snapper list` (plain, `--csvout` with the columns
`number,type,pre-number,description,cleanup,userdata,default,active`,
and `--jsonout`), `btrfs property get <snapshot> ro` and `btrfs
subvolume get-default /` outside the sandbox, puts the default back and
deletes the new snapshots. Variant 6 passes the `[Service]` sandbox
lines of the shipped `pezate-rollback@.service`, read from the .deb (not
installed), except `Type=`, `User=`, `ExecStart=`, `TimeoutStartSec=`
and its `SystemCallFilter=`. A variant that fails is tried again with
`SystemCallErrorNumber=EPERM` and `SystemCallLog=~@system-service`,
with `@mount` allowed, with one more `ReadWritePaths=` at a time, with
the wider capability set and as `ProtectSystem=full`. Every command,
its exit code and its output go to
`out/snapper-rollback-sandbox-probe.txt`. Judged is only that the probe
ran.

Recorded on Ubuntu 24.04 (kernel 6.8.0-147, systemd 255.4-1ubuntu8.19,
btrfs-progs 6.6.3, snapper 0.10.6), `/` the top-level subvolume, default
`ID 5 (FS_TREE)`, `/.snapshots` a nested subvolume, N = 1. Without a
sandbox the rollback exits 0 and prints:

```
Ambit is classic.
Creating read-only snapshot of current system. (Snapshot 2.)
Creating read-write snapshot of snapshot 1. (Snapshot 3.)
Setting default subvolume to snapshot 3.
```

`snapper --csvout -c root list --columns ...` and `--jsonout` both work
(exit 0):

```
number,type,pre-number,description,cleanup,userdata,default,active
0,single,,current,,,no,no
1,single,,probe-base,,,no,no
2,single,,rollback backup,number,important=yes,no,no
3,single,,writable copy of #1,,,yes,no
```

| Snapshot | Description | Cleanup | Userdata | `ro` | Default after |
|---|---|---|---|---|---|
| 2 (of the running system) | `rollback backup` (no `of #n`) | `number` | `important=yes` | `true` | no |
| 3 (of N) | `writable copy of #1` | (empty) | (empty) | `false` | yes: `ID 261 ... path .snapshots/3/snapshot` |

`--jsonout` gives `"userdata": {"important": "yes"}` for 2 and
`"userdata": null` for 3; `active` is false for both. Both snapshots are
made by snapperd (every new line in `/var/log/snapper.log` carries the
PID of `/usr/sbin/snapperd`, which runs outside the sandbox with
`ProtectSystem=no`), so they are made even when the rollback then fails.
The client itself makes the `BTRFS_IOC_DEFAULT_SUBVOL` ioctl.

| Variant (each `-p`) | rc | Error | Default changed | Rows made |
|---|---|---|---|---|
| 1 `ProtectSystem=strict`, `ReadWritePaths=/.snapshots` | 0 | none | yes | 2, 3 as above |
| 2 = 1 + `SystemCallFilter=@system-service` | 0 | none | yes | 2, 3 |
| 3 = 2 + `CapabilityBoundingSet=CAP_SYS_ADMIN CAP_DAC_OVERRIDE CAP_FOWNER` | 0 | none | yes | 2, 3 |
| 4 = 1 + `SystemCallFilter=@system-service @mount` | 0 | none | yes | 2, 3 |
| 5 strict, `ReadWritePaths=/.snapshots /var/lib/pezate-exec/rollback /var/lib/pezate-runner/rolled_back`, `@system-service`, `~@mount`, `RestrictNamespaces=yes`, the three capabilities of 3 | 0 | none | yes | 2, 3 |
| 6 the unit's sandbox lines (bounding set `CAP_SYS_ADMIN CAP_DAC_READ_SEARCH CAP_CHOWN`, `SystemCallErrorNumber=EPERM`, `PrivateDevices=yes`, `ProtectProc=invisible`, `ProcSubset=pid`, ...) + the paths of 5, `@system-service`, `~@mount`, `RestrictNamespaces=yes` | 0 | none | yes | 2, 3 |
| control: 6 without `/.snapshots` in `ReadWritePaths=` | 1 | `IO error (set default failed, ioctl(BTRFS_IOC_DEFAULT_SUBVOL) failed, errno:30 (Read-only file system)).` | no | 2, 3 (made anyway) |
| control: 6 without any `ReadWritePaths=` and with `CapabilityBoundingSet=~CAP_SYS_ADMIN` | 1 | same, `errno:1 (Operation not permitted)` | no | 2, 3 |
| control: strict, `CapabilityBoundingSet=` (empty), `@system-service`, `~@mount` | 1 | same, `errno:1` | no | 2, 3 |

- No journal line besides start and exit for any variant, and no
  kernel seccomp audit line except, on each rerun with
  `SystemCallLog=~@system-service`, one `type=1326` line with
  `comm="(snapper)" exe="/usr/lib/systemd/systemd-executor"
  syscall=317 code=0x7ffc0000` (x86_64 `seccomp`, logged while the
  executor sets up the filter, before snapper runs). `@mount` allowed
  again changes nothing in the controls, and variants 5 and 6 pass with
  `~@mount`: the client makes no call from `@mount`.
- On the first control, adding one of `/etc/snapper`, `/var/log`,
  `/run`, `/tmp`, `/var/tmp`, `/boot`, `/etc`, `/var/lib`, `/var` or `/`
  to `ReadWritePaths=` still gave EROFS (the paths of 5 are on another
  writable btrfs mount of the same file system and did not help);
  `/var/lib/snapper` does not exist on the image and the unit failed
  with `status=226/NAMESPACE`. `ProtectSystem=full` instead of strict
  passed. The only writable path the client needs is `/.snapshots`.
- `CAP_SYS_ADMIN` in the bounding set is needed (EPERM without it);
  `CAP_DAC_OVERRIDE` and `CAP_FOWNER` are not.

### The rollback helper's sandbox, recorded (strict-facts)

`STRICT_FACTS=yes` with the phase `strict-facts` in `PHASES`
(`lib/strict_facts_guest.sh` with `lib/strict_facts.py`) records facts
about the sandbox of `pezate-rollback@.service`. It expects the build
with the rollback helper under `ProtectSystem=strict`
(`ReadWritePaths=/.snapshots` and the helper's two state directories,
`SystemCallFilter=@system-service` and `~@mount`,
`RestrictNamespaces=yes`). The phase can appear more than once; run n
records `after_strict_facts_<n>` (state `checked`). Used by
`u12-ub24-top-snapper-rollback-sandbox-probe` (after its probe, pezate
not installed: the unit is read from the .deb),
`s95-ub24-top-first-rollback` (after `plan`, and after the reboot into
the restored snapshot) and `s91-ub24-top-default-moved-root-not-default`
(gate 2 refuses with `root_not_default`; after `plan` and after `run`).

The `[Service]` lines of the unit (`systemctl cat` when installed,
else the .deb), except `Type=`, `User=`, `ExecStart=` and
`TimeoutStartSec=`, are passed unchanged as `-p` to `systemd-run
--wait --pipe --collect`, which runs the inner part of the script (fed
on standard input, as `PrivateTmp=yes` hides `/var/tmp`). Recorded:

- `access(2)` with `W_OK` and its errno, inside the sandbox and outside,
  on a read-only snapshot made for the record under `/.snapshots`
  (`strict:*:access:test-ro-snapshot=`), a writable subvolume next to
  it, up to three read-only snapper snapshots already there,
  `/.snapshots` and `/`. Both subvolumes are deleted at the end
  (`strict:cleanup=ok`).
- The `/` and `/.snapshots` lines of `/proc/self/mountinfo` inside the
  sandbox and of `/proc/1/mountinfo` outside (mount ID, parent,
  major:minor, root, mount point, first option, fs type, `subvolid=`);
  the full tables go to `strict-facts-<n>-sandbox-mountinfo.txt` and
  `strict-facts-<n>-host-mountinfo.txt`.
- The mount ID of `/.snapshots` opened as an `O_PATH` descriptor, from
  `statx(2)` (`STATX_MNT_ID`, with `AT_EMPTY_PATH`) and from
  `/proc/self/fdinfo/<fd>`, compared with field 1 of the `/.snapshots`
  line in the sandbox (`strict:sandbox:snapshots-mnt-id-match=`).
- Whether `/sys/fs/btrfs/<fsid>/` and some of its files and
  `/proc/self/mountinfo` can be read in the sandbox, and the fsid.
- Outside: the subvolume `/` is mounted from, the default subvolume and
  whether they are the same (`strict:boot:root-is-default=`), and the
  number of journal lines of the helper unit in this and the previous
  boot.

The cases judge that the facts were recorded (`probe:strict:ran` and
`strict:*` patterns); s95 also expects `strict:boot:root-is-default=yes`
after the reboot, as `root:is-default` of `after_reboot`. After that
reboot `/.snapshots` of the booted snapshot is not the snapper
subvolume but the empty stand-in a snapshot keeps for a nested
subvolume: `btrfs subvolume create` there fails with `Inappropriate
ioctl for device` (`strict:test-subvolumes=not-made:...`), so the
access test of the made snapshot is not expected in
`after_strict_facts_2` of s95. Every command,
its exit code and its output go to `strict-facts-<n>.txt`.

Each run appends the boot ID to `strict-facts-boot-ids` (kept across
the reboot with the rest of `out/`) and records `probe:strict:when=`
`same-boot` or `after-reboot` (a boot other than run 1's). After a
reboot it also records, as root and before the access test, `snapper
-c root list`, `ls -la /.snapshots` and the lines of `btrfs subvolume
list /` that mention `.snapshots`, with their exit codes
(`strict:after-reboot:snapper-list-rc=`, `:ls-snapshots-rc=`,
`:subvolume-list-rc=`, `:subvolume-list-snapshots-lines=`; outputs also
in `strict-facts-<n>-after-reboot.txt`). s95 expects
`probe:strict:when=after-reboot` and these markers in
`after_strict_facts_2`, not their values.

### The rollback unit on a real systemd and polkit (h21 to h24)

What unit tests cannot show about `pezate-rollback@.service`: that its
sandbox lines are in force, which capabilities it needs, and that the
polkit rules give `pezate-exec` the start of this unit and nothing else
of systemd's. The phases are in `lib/rollback_unit_checks_guest.sh`,
with the full list of markers.

- `rollback-unit-facts` (after `prepare`) runs
  `lib/rollback_unit_facts.py` once as root without a sandbox (the
  control, `unit-facts:host:*`) and once as the `ExecStart=` of
  `pezate-rollback@scenario_facts.service` (`unit-facts:unit:*`), whose
  instance-only drop-in replaces `ExecStart=` and the output files and
  nothing else (`unit-facts:props-same`: systemd shows the same sandbox
  properties for an instance without the drop-in). Calls that would
  change something are made on a path that does not exist, so an
  allowed call fails with `ENOENT` and a filtered one with `EPERM`.
  Nothing is rolled back.
- `rollback-polkit-probe` (after `prepare`) asks polkit's
  `CheckAuthorization`, as root and for a process of `pezate-exec`
  (as `polkit-stop-probe` does), about
  `org.freedesktop.systemd1.manage-units` with the details `unit` and
  `verb`, and about other actions without details
  (`rb-polkit:<label>:authorized|refused`, and `:challenge` when polkit
  would ask for a password). Then `pezate-exec` itself runs `systemctl
  --no-ask-password` (`rb-polkit-real:<label>:*`): a start of
  `pezate-rollback@pp-probe-0009.service`, which polkit lets through
  (the helper runs and refuses a plan the executor's state does not
  hold), then a stop and a restart of it, a start and a mask of
  `systemd-tmpfiles-clean.service` and a `daemon-reload`.
- `rollback-caps-check` (after `run`) records, for a case whose
  `dropin.conf` (`UNIT_DROPIN`) takes one capability from the unit, the
  bounding set systemd shows for the plan's instance and what the
  refused rollback left (snapshots made by `snapper rollback`, the
  result file, a tombstone).

Recorded on Ubuntu 24.04 (`ub24-btrfs-top`, systemd 255.4-1ubuntu8,
polkit and snapper 0.10.6 as packaged), with the unit as shipped
(`CapabilityBoundingSet=CAP_SYS_ADMIN CAP_DAC_READ_SEARCH CAP_CHOWN`):

| Line of the unit | In the unit | Control (root, no sandbox) |
|---|---|---|
| `CapabilityBoundingSet=`, `AmbientCapabilities=` | `CapBnd`, `CapPrm` and `CapEff` are `0000000000200005` (`chown`, `dac_read_search`, `sys_admin`): no `fowner`, no `dac_override`; `CapAmb` empty; `CapInh` is `sys_admin` | all 41 |
| `NoNewPrivileges=yes`, `SystemCallFilter=` | `NoNewPrivs: 1`, `Seccomp: 2` | 0, 0 |
| `SystemCallFilter=~@mount`, `SystemCallErrorNumber=EPERM` | `mount(2)` and `umount2(2)`: `EPERM` | `ENOENT` |
| `SystemCallFilter=@system-service` | `swapon(2)` (in `@swap`): `EPERM`; `access(2)`: `ENOENT` | `ENOENT`, `ENOENT` |
| `RestrictNamespaces=yes` | `unshare(CLONE_NEWNS)`: `EPERM` | succeeds |
| `ProcSubset=pid` | `/proc` holds two entries besides the process directories; no `meminfo`, `cmdline`, `sys`, `kallsyms`, `mounts`; `/proc/self/mountinfo` can be read | 62 entries, all present |
| `ProtectProc=invisible` | no effect: every process is listed (135, with PID 1) and `/proc/1/status` can be read | the same (134) |
| `PrivateDevices=yes` | no block device in `/dev`; character devices `full`, `null`, `ptmx`, `random`, `tty`, `urandom`, `zero`; no `kmsg`, `mem`, `vda`, `mapper/control` | 13 block devices |
| `ProtectSystem=strict`, `ReadWritePaths=` | read-only: `/`, `/etc`, `/usr`, `/boot`, `/var/lib`, `/var/lib/pezate-exec`; writable: `/.snapshots`, `/var/lib/pezate-exec/rollback`, `/var/lib/pezate-runner/rolled_back` | all writable |
| `ProtectHome=yes` | `/root` and `/home` are empty | `/root` has entries |
| `PrivateNetwork=yes`, `RestrictAddressFamilies=AF_UNIX` | only `lo`; `AF_UNIX` sockets only (`AF_INET`, `AF_INET6`, `AF_NETLINK`, `AF_PACKET`: `EAFNOSUPPORT`); the system bus socket is there | `enp0s2`, `lo`; all families |

`ProtectProc=invisible` hides nothing here because the unit runs as
root: systemd.exec(5) says "the root user is unaffected by this option,
so to be effective it has to be used together with `User=` or
`DynamicUser=yes`". The comment above that line in the unit ("Only the
helper's own processes in /proc") does not hold; `ProcSubset=pid` does
what its half of the comment says. The case expects what was seen
(`unit-facts:unit:proc-pid1=visible`).

polkit, for a process of `pezate-exec` (the fixed rules, the generated
rules of the case's configuration and the deny rules installed):

| Asked | Answer |
|---|---|
| `start` of `pezate-rollback@pp-20261122-0001.service`, and of the same with the longest plan id (64 bytes) | authorized |
| the same unit with `stop`, `restart`, `try-restart`, `reload`, `reload-or-restart`, `kill`, `reset-failed`, `set-property`, `START` | refused, no password asked |
| `start` of a name near it: a plan id of 65 bytes, in capitals, without `pp-`, with `\x2f`, with a dot; no instance; `.timer`; `pezate-rollbackx@`; `PEZATE-ROLLBACK@` | refused |
| `start` of `pezated-exec.service`, `ssh.service`, `rescue.target`, `systemd-tmpfiles-clean.service`; `restart` of `pezated-exec.service` | refused |
| `manage-units` without details, `manage-unit-files`, `reload-daemon`, login1 `reboot`, `power-off`, `set-self-linger` | refused |
| as `pezate-exec`: `systemctl start pezate-rollback@pp-probe-0009.service` | the job runs; the helper ends with `no_rollback_record` (exit 19) |
| as `pezate-exec`: `stop` and `restart` of that unit, `start` and `mask` of `systemd-tmpfiles-clean.service`, `daemon-reload` | `Access denied`; nothing started, nothing masked |

A transient unit under the rollback name is k20's; a real rollback
started by the executor through this rule is every rollback case.

The capabilities the unit keeps, one taken away at a time, in a real
rollback after a failed second health check (the default subvolume, the
snapshots and the package were the same afterwards in all three, and no
tombstone was written):

| Taken away | Where the helper stops | Helper | Executor |
|---|---|---|---|
| `CAP_SYS_ADMIN` | at `btrfs subvolume get-default /`, before snapper is asked for anything | `default_unknown`, detail `btrfs_failed`, exit 40; the result file says `default_unknown` | `rollback_result` with `code=default_unknown`, `needs_attention` with that reason |
| `CAP_DAC_READ_SEARCH` | opening its result directory below `/var/lib/pezate-exec` (0700, `pezate-exec`), before it reads the state | `result_dir_invalid`, exit 8; no result file | `rollback_result_missing` (`job_failed`), `needs_attention` |
| `CAP_CHOWN` | at the record it writes just before the switch (`fchown` to the group `pezate-exec`) | `result_write_failed`, exit 36; no result file, the empty `.pp-20261122-0001.result.tmp` (0600, root) stays | `rollback_result_missing` (`job_failed`), `needs_attention` |

So all three are needed, and nothing else is: with the shipped set
(no `CAP_FOWNER`, no `CAP_DAC_OVERRIDE`) the rollback cases switch and
land (`s95-ub24-top-first-rollback` and the other rollback cases), and
u12 shows `snapper rollback` itself needs `CAP_SYS_ADMIN` and neither of
those two.

| case | what is checked |
|---|---|
| `h21-ub24-top-rollback-unit-sandbox-and-polkit` | the first two tables above, each cell as a marker; no `error`, `bad-reply` or `challenge` from polkit |
| `h22-ub24-top-rollback-without-sys-admin` | the drop-in leaves `CAP_DAC_READ_SEARCH CAP_CHOWN`: `default_unknown` (`btrfs_failed`, exit 40), the result file with that code, `needs_attention` with the reason `default_unknown`, no snapshot of a rollback, the default as at step 0, the package at `@TO` |
| `h23-ub24-top-rollback-without-dac-read-search` | the drop-in leaves `CAP_SYS_ADMIN CAP_CHOWN`: `result_dir_invalid` (exit 8), no result file, `rollback_result_missing`, nothing switched |
| `h24-ub24-top-rollback-without-chown` | the drop-in leaves `CAP_SYS_ADMIN CAP_DAC_READ_SEARCH`: `result_write_failed` (exit 36), no result file and the temporary file left, `rollback_result_missing`, nothing switched |

`h03` and `h05` (drop-ins that remove `CAP_FOWNER` and
`CAP_DAC_OVERRIDE`) remove what the unit no longer has; `h04` removes
`CAP_CHOWN` on the nginx image and accepts either outcome, where `h24`
expects the one seen.

### Whether a release's snapper has the rollback command (u17)

The root helper refuses with `rollback_unavailable` unless `snapper
--version` prints a line `flags <list>` with the word `rollback`
(snapper(8): "Support for individual filesystems, rollback and extended
attributes are compile-time options and may not be available").
`snapper-support-probe` (`lib/snapper_support_probe_guest.sh`, the only
phase of its case, on the image as built, pezate not installed) records
the installed package, the output of `snapper --version`, what the
helper's reading of it gives (`snp:helper-reads=`), whether `snapper
--help` lists `snapper rollback`, the lines of the packaged man page
that mention rollback, and what `snapper --ambit classic -c
pezate-scenario-absent rollback 1` answers, with and without
`--no-dbus`: a configuration that does not exist, so a build with the
command refuses the configuration (`snp:rollback-cmd=unknown-config`)
and nothing can be switched.

| case | release | snapper package | `snapper --version` | rollback command |
|---|---|---|---|---|
| `u23-deb12-ext4-snapper-rollback-support` | Debian 12 | 0.10.4-1 (libsnapper6) | `snapper 0.10.4`, `flags btrfs,lvm,no-ext4,xattrs,rollback,btrfs-quota,no-selinux` | exit 1, `Unknown config.`; with `--no-dbus`: `Config 'pezate-scenario-absent' not found.` |
| `u23-deb13-ext4-snapper-rollback-support` | Debian 13 | 0.10.6-1.2 (libsnapper7t64) | `snapper 0.10.6`, `libsnapper 7.2.0`, the same flags | the same |
| `u23-ub24-top-snapper-rollback-support` | Ubuntu 24.04 | 0.10.6-1.1build1 (libsnapper7t64) | `snapper 0.10.6`, `libsnapper 7.2.0`, the same flags | the same |
| `u23-ub26-ext4-snapper-rollback-support` | Ubuntu 26.04 | 0.10.6-1.3 (libsnapper7t64) | `snapper 0.10.6`, `libsnapper 7.2.0`, the same flags | the same |

All four are built with rollback and say so on the `flags` line, on the
second line of the output on Debian 12 and on the third elsewhere (the
helper takes the line wherever it is). What a build without rollback
prints was not seen: none of these is one. A rollback on a btrfs root
was run on Ubuntu 24.04 only (the rollback cases); the Debian and
Ubuntu 26.04 images here have an ext4 root.

### The signed automatic-approval policy and its refusals (x01, x02)

Both cases declare the host `PL0` with `approval.mode = "auto-low-risk"`
and the default restore backend (snapper) and rollback mode (auto). The
phases live in `lib/auto_policy_guest.sh`, which lists the markers.
`auto-setup` (after `prepare`) records `pezate status` before any policy,
makes two throwaway ed25519 keys in the VM (a policy signer, whose public
half goes in `signers.d/auto-policy.pub`, and a stranger's), writes a
policy as canonical JSON (`schema` `pezate-policy/1`, a random
`policy_id`, `mode`, `enabled`, `host_id` from `/run/pezate-exec/host_id`,
`protection_level` `PL0`, `restore_backend` `snapper`, `issued_at`,
`not_after`), signs it in its own directory with `ssh-keygen -Y sign -n
pezate-policy/1 -f <key> policy.json` and swaps it in as
`/etc/pezate/auto-approval/` (root, `0755`, exactly `policy.json` and
`policy.json.sig`), then restarts the executor, as pezate(1) asks after
the mode is changed. After each change the phase waits until `pezate
status --json` shows `auto_approval.read_at` later than the change (the
executor reads the policy at least every minute), or reads the status
right after a restart. The private keys stay outside `out/` and are
removed by the last phase.

`x01-ub24-top-auto-policy-signature` then runs `auto-rules` (as root,
with the executor stopped, `/etc/pezate/polkit-applied` moved aside, a
start, then the record put back with no request and no restart), `plan`
and `auto-sig`,
which waits for the plan's automatic decision and installs one policy
after another, in an order where each code differs from the one before
(so each is logged), and `auto-config`, which runs `pezate-config-apply
--dry-run` with variants of the case's file and puts it back.

`x02-ub24-top-auto-level-forged-audit` runs `auto-level` (a restart at
`PL1`, one back at `PL0` with the same policy, then a new policy),
`auto-forge` (as root, with the executor stopped, correctly chained
lines appended to `/var/log/pezate-exec/audit.jsonl`, then one or two
starts; the start limit is reset before each restart, as several come
close together), `plan`, and `auto-forge-plan` (the decision, a new
policy, two more restarts, then the state file
`/var/lib/pezate-exec/state.json` moved aside as root with the executor
stopped, a start, and the file put back and a start).

| Case | Expected |
|---|---|
| `x01-ub24-top-auto-policy-signature` | before any policy, status JSON `auto_approval` `in_force` false with `policy_missing` and the text `Approval: manual (automatic approval not in force: policy_missing)` and the fixed notice about packages that hold data; with the signed policy `auto_policy_loaded` (the signer's fingerprint, the file's hash), the policy in force (`policy_in_force` true) and, the image being Ubuntu 24.04 with the archive keyring and gpgv, the security-update gate ready (`gate_ready` true), so `in_force` true with no code (the text `Approval: automatic for low-risk security updates (policy until <t>; 0 of 3 in 24 hours)`); without the gate it would be `auto_gate_not_ready`, `not_after` the policy's, `count_24h` 0 of 3, and no `polkit_rules_not_applied` warning by then (pezate-config-apply wrote the marker during `prepare` and the executor looks again every 10 s while it blocks, also while it rereads the policy more often); with the marker moved aside and the executor restarted, the warning; with the marker put back, no warning within 30 s with no request and no restart (`polkit_applied_check` `op` `recheck`, `applied` true), and the policy still in force; the plan is not approved automatically: `auto_not_eligible` `auto_installed_not_in_lists` (never `auto_host_blocked`: the decision looks at the polkit rules again) (the synthetic repository's 1.0 is in no list any more, only in the dpkg status; that is not a mark on the screen, but automatic approval does not pass it, a check made before the security-update one, which would give `auto_not_security_origin`), `pending`, `approved_by` null. Then each refused with its code in status and in one `auto_policy_refused`, the plan still `pending`: signed in the namespace `pezate-approval/1` `policy_signer_unknown`; `not_after` a minute ago `policy_expired`; signed by a key not in `signers.d` `policy_signer_unknown`; `issued_at` 10 minutes ahead `policy_invalid`; one byte of `policy_id` changed after signing `policy_signer_unknown`; another `host_id` `policy_host_mismatch`; a newline after the JSON (signed so) `policy_invalid`; `enabled` false `policy_disabled`; valid for 31 days `policy_invalid`; and `issued_at` 2 minutes ahead (within the 5 minutes allowed) in force again. `--dry-run`: the case's file and the same with `[rollback] mode = "auto"` exit 0; with `[rollback] mode = "manual"` `config_invalid (auto_approval_needs_auto_rollback, approval.mode)` with its hint, exit 4; with `snapshot.backend = "none"` `auto_approval_needs_restore_point` with its hint, also when both are set; `approval.mode = "manual"` with `[rollback] mode = "manual"` exit 0; `auto-kev` still `auto_approval_not_available`. No `auto_approved`, `auto_apply_started`, `state_changed` to `approved`, step or snapshot; the package stays at its old version |
| `x02-ub24-top-auto-level-forged-audit` | after the valid policy: a restart at `PL1` (`daemon_start` `protection_level` `PL1`) `policy_level_mismatch`; back at `PL0` the same policy `policy_level_lowered`; a new policy in force. Lines appended while the executor is stopped (`state_behind_log` at the next start) only tighten: a `daemon_start` with `new_chain` true dated long ago does not move the start that made the chain, which is known from the state, so at two restarts in a row the policy issued before that line stays in force (`0 of 3`, never `policy_invalid`); `auto_stopped` with three `auto_apply_started` give `auto_stopped` and `count_24h` 3; then a forged `auto_resumed` and another such `daemon_start` leave it `auto_stopped` with 3 at two restarts in a row. The plan waits for a person (`auto_not_eligible` `auto_stopped`). A new policy (another id, issued after the stop) lifts the stop with the executor's own `auto_resumed`: the policy in force (`in_force` true with the gate ready, as in x01), `count_24h` 3 of 3, and so after each of two more restarts (the forged applies still count). With the state file moved aside the executor does not start (`state_missing` in its journal, exit status 7) and its audit log files are unchanged, so nothing is rebuilt from the forged lines; with the file put back it starts in force with 3 of 3. Nothing is approved or applied; every audit chain verifies |

`x02-ub24-top-auto-level-forged-audit` expects the build where status
gives the reason automatic approval stopped: while the forged stop
holds (tags `forged-stop`, `forged-resume`, `forged-resume-2`),
`auto_approval.stop_reason` is `auto_post_check_failed`, the code of
the forged `auto_stopped` line, in the JSON and in the text line
`Approval: manual (automatic approval not in force: auto_stopped
(auto_post_check_failed))`; once a new policy lifts the stop (tags
`lift`, `lift-restart`, `lift-restart-2`, `state-back`) it is null and
no text line gives a reason.

### gpgv as an unprivileged user with a home it can or cannot write (u13)

`u13-ub24-top-gpgv-readonly-home-probe` is a record, not a judgement:
its only phase, `gpgv-rohome-probe` (`lib/gpgv_rohome_probe_guest.sh`
with `lib/gpgv_rohome_probe.py`), runs on the image as built, without
pezate and without the network. It makes a system user and group
`pezate-gpgv` (`useradd --system --no-create-home --shell
/usr/sbin/nologin`) and runs, for each home variant,

```
setpriv --reuid=pezate-gpgv --regid=pezate-gpgv --clear-groups \
    --inh-caps=-all --bounding-set=-all \
    gpgv --homedir <H> --keyring <keyring> --status-fd 2 \
    --log-file /dev/null [--output -] <file>
```

with stdin from `/dev/null`, stdout to a file and the environment
reduced to `PATH` and `LANG=C`, on a copy of the noble-backports
InRelease file already in `/var/lib/apt/lists`, on a copy with one byte
of the signed text changed and on a 39-byte file with no signature.
Each run is recorded without `--output -` (the form above as written)
and with it. Every command, its exit code, the stdout length and
SHA-256, the stderr verbatim, `find <H> -ls` before and after, and
`find /tmp /var/tmp /run -newer <stamp> -user pezate-gpgv` and `find /
-xdev -newer <stamp> -user pezate-gpgv` before and after go to
`out/gpgv-rohome-probe.txt`. Judged is only that the probe ran.

The keyring is `/usr/share/keyrings/ubuntu-archive-keyring.gpg`
(root:root 0644), except in H6. The variants:

| Variant | Layout |
|---|---|
| H1 | empty home, root:root 0755 (readable, not writable by the user) |
| H2 | empty home, root:pezate-gpgv 0750 |
| H3 | empty home, pezate-gpgv:pezate-gpgv 0700 |
| H4 | empty home, root:root 0700 (not even readable by the user) |
| H5 | parent root:pezate-gpgv 0710 under `/run`, home inside it pezate-gpgv:pezate-gpgv 0700 |
| H6 | parent root:pezate-gpgv 0710 under `/run`, home inside it root:pezate-gpgv 0750, a copy of the keyring in the home root:pezate-gpgv 0640, passed as `--keyring <H6>/ubuntu-archive-keyring.gpg` |

Recorded on Ubuntu 24.04 (gpgv 2.4.4-2ubuntu17.6, util-linux
2.39.3-9ubuntu6.6, ubuntu-keyring 2023.11.28.1). `setpriv` accepted
every flag (`id` under it: `uid=999(pezate-gpgv) gid=988(pezate-gpgv)
groups=988(pezate-gpgv)`), so `runuser` was not used. The result was
the same, byte for byte on stderr, for all six variants:

| Input | Exit | Status lines (fd 2) | stdout without `--output -` | stdout with `--output -` |
|---|---|---|---|---|
| good | 0 | `NEWSIG`, `KEY_CONSIDERED <fpr> 0`, `SIG_ID ...`, `GOODSIG 871920D1991BC93C Ubuntu Archive Automatic Signing Key (2018) <ftpmaster@ubuntu.com>`, `VALIDSIG <fpr> ...` | empty | the signed text, 125291 bytes, the same SHA-256 as gpgv run as root |
| one byte changed | 1 | `NEWSIG`, `KEY_CONSIDERED <fpr> 0`, `BADSIG 871920D1991BC93C ...` | empty | the whole changed text (125291 bytes) |
| no signature | 2 | `NODATA 1`, `NODATA 2` | empty | empty |

- With `--output -`, `PLAINTEXT 74 0` comes first in the status lines;
  without it there is no `PLAINTEXT` line. Every stderr line starts with
  `[GNUPG:] ` (the human log goes to `--log-file /dev/null`).
- H4 (a home the user cannot even list) behaves as the others: exit 0
  and `GOODSIG`/`VALIDSIG` for the good file.
- In no variant did `find <H> -ls` change (H1 to H5 stay empty, H6
  holds only the keyring copy, with the same size, owner, mode and time),
  and no file owned by `pezate-gpgv` appeared in `/tmp`, `/var/tmp`,
  `/run` or anywhere on the root file system.
- In H6 the user reads the keyring through its group: the parent `0710`
  lets it pass, the home `0750` lets it list and read, and the `0640`
  keyring copy is enough for `--keyring`.

### PackageKit and downloads

Recorded once on Ubuntu 24.04 (packagekit 1.2.8-2ubuntu1.5), not a case
here: downloading a package through PackageKit checks no polkit action
(there is no download action), and installing needs a separate action.
The executor therefore adds no polkit rule for the download step of the
diff-backup method.

### PackageKit's simulate flag, polkit and dpkg (u16)

`u16-ub24-top-pk-simulate-probe` runs one phase, `pk-simulate-probe`
(`lib/pk_simulate_probe_guest.sh` with `lib/pk_simulate_probe.py` and
`lib/pk_simulate_client.py`), on the image as built, without pezate and
without the network. It makes a plain user `pk-sim-probe` (only its own
group, named in no polkit rule) and, as that user through `setpriv`
(no PAM session), asks PackageKit over the system bus (Gio) for
`Resolve` of the first package of a short list that is not installed
but has a candidate in the image's apt lists, then `InstallPackages`
with flags 6 (only-trusted and simulate) and the same call with flags 2
(only-trusted). Around each call, as root: `busctl --system monitor
--json=short` (every polkit `CheckAuthorization`, its action id and
`is_authorized`), a watch of `/proc` every 20 ms for processes named
`dpkg*` or `apt*`, and before and after dpkg-query's list of every
package, `/var/log/dpkg.log`, `/var/lib/dpkg/status`,
`/var/log/apt/history.log` and the `.deb` files in apt's archives. The
markers are listed in the guest file; the details are in
`out/pk-simulate-probe.txt`.

Judged: the simulation finishes with exit 1 and no `ErrorCode`, reports
the package, and no `org.freedesktop.packagekit.*` action is checked
with polkit; no dpkg process that changes packages runs, and the
package list, `dpkg.log` and dpkg's status are unchanged, the package
still not installed. The call without simulate is checked against
`org.freedesktop.packagekit.package-install`, not authorized, does not
finish with exit 1, and changes nothing either.

Recorded on Ubuntu 24.04 (packagekit 1.2.8-2ubuntu1.5, polkitd
124-2ubuntu1.24.04.4), target `hello` 2.10-3build1: `Resolve` and the
simulation made no `CheckAuthorization` call at all; the simulation
took 0.9 s, sent one `Package` signal (info 12, installing) and
`Finished` exit 1, with no dpkg or apt process seen. The call without
simulate made one `CheckAuthorization` for
`org.freedesktop.packagekit.package-install`, `is_authorized` false,
then `ErrorCode` 48 (`Failed to obtain authentication.`) and `Finished`
exit 2, also with no dpkg or apt process. The only rules file naming
PackageKit (`/usr/share/polkit-1/rules.d/org.freedesktop.packagekit.rules`)
covers only `upgrade-system` and `trigger-offline-update` for active
local members of `sudo`.

### The PackageKit apply on a real host (p41 to p45)

The executor's apply (`pezate-exec-host` `pk_apply.rs`) sends one
`UpdatePackages` with only-trusted set (flags 2) and the hint
`interactive=false`, follows the transaction's signals and writes
`package_apply_result` to its audit log, with what changed under
`/etc/systemd/system` and `/etc/systemd/user` (`unit_links.rs`). Its
unit tests use a fake PackageKit; these cases show what the real one
on Ubuntu 24.04 does in five situations. `lib/pk_apply_guest.sh` holds
the phases and lists every marker.

Each case makes the plan from the signed synthetic repository, approves
it while pezate is paused (`pause`, `approve`), then `pkx-arm` changes
the host as `PKX_CHECK` says and starts `busctl monitor --json=short` on
the system bus as root (in a transient unit), `resume` lets the
executor run (the check just before running, the snapshot, the apply),
and `pkx-facts` after `run` stops the monitor and records:

- PackageKit's transactions as seen on the bus
  (`lib/pk_apply_facts.py bus`; the messages kept in `pkx-bus.jsonl`),
  each named by its method (`apply` is `UpdatePackages` without the
  simulate bit, `simulate` with it, `resolve`): the count, the flags,
  the hints, every `Package` signal (name, version, info), `ErrorCode`
  (the number; the details only in `pkx-bus-errors.txt`), `Finished`
  (the exit), the `Status` values, the other signals and any D-Bus
  error reply;
- the last `package_apply_result` after `pkx-arm` (`code`, `started`,
  `settled`, `cancel_asked`, `packages_seen`, `restart`, `unit_scan`,
  every `unit_changes` entry as `<what>:<change>:<path>`), the seconds
  from the step's `step_started` to it, and the state changes;
- dpkg afterwards: `dpkg --audit`, the updates journal, the target's
  status, apt or dpkg processes left, `apt-mark showhold`.

New `TEST_REPO` values: `synthetic-unit-links` (the 1.1 postinst runs
`deb-systemd-helper enable` for one shipped unit, `systemctl mask` for
another and writes a drop-in for the first) and
`synthetic-conffile-edit` (two conffiles; after 1.0 is installed one is
edited by hand; 1.1 changes both). `PKX_CHECK=unsigned` and `hold` and
`lock` use `synthetic-update`.

| case | what is checked |
|---|---|
| `p41-ub24-top-pk-unsigned-repo` | after approval the same 1.1 `.deb` is served only from a local repository with no signature: the check just before running makes the plan `invalid` with `unexpected_info`; no snapshot, no `apply` transaction, no `package_apply_result`, the package at its version, dpkg clean. PackageKit's simulation (flags 6, only-trusted and simulate) succeeds (exit 1) and reports the package twice, first with info 23 (untrusted), then 11 (updating), with no `ErrorCode` and no `RepoSignatureRequired` |
| `p42-ub24-top-pk-unit-links` | the update `done` (`package_apply_result` `code` `ok`, one `apply` transaction with flags 2 and `interactive=false`, no `ErrorCode`); the postinst's link in `multi-user.target.wants`, the mask (a link to `/dev/null`) and the drop-in are on the host, and `unit_changes` lists them as `enablement`, `mask` and `dropin` (all `added`), with the drop-in's directory as `dir`, four in all; deb-systemd-helper's own state file of the enabled unit is there too (it is outside the walk) |
| `p43-ub24-top-pk-conffile-edited` | the update `done` within 300 s of its step (7 s when recorded; no stall on the conffile question), `code` `ok`; the edited conffile keeps the local text and dpkg leaves the new one beside it as `.dpkg-dist` (its log: `conffile ... keep`); the conffile not edited is 1.1's with nothing beside it |
| `p44-ub24-top-pk-held-package` | `apt-mark hold` after approval: the plan is `invalid` with `held_package_in_transaction`, no snapshot, no `apply` transaction, no `package_apply_result`, the package at its version (dpkg status `hold ok installed`). PackageKit's simulation does not respect the hold: it reports the held package as updating to 1.1 (info 11) and succeeds (exit 1), so the refusal is pezate's own |
| `p45-ub24-top-pk-dpkg-lock` | once `snapshot_recorded` is in the audit log, another process takes POSIX record locks on `lock-frontend` and `lock` for 240 s: PackageKit does not wait for them; the one `apply` transaction gets `ErrorCode` 26 (its details name the frontend lock) and `Finished` exit 2 within seconds, `package_apply_result` `pk_locked` (`settled` true, no cancel asked, nothing seen), the executor waits for the package manager (`package_manager_wait` `free` once the locks go), rolls back to the snapshot and the plan is `awaiting_reboot` with `pk_locked`; nothing is left half-applied (`dpkg --audit` clean, no updates journal record, the package `install ok installed` at its version, no apt or dpkg process) |

Recorded, not judged: the `Package` info values of a real apply are
10, 18, 21, 22, 12 (downloading, finished, preparing, decompressing,
installing; all in the executor's list), `Resolve` gives info 2, and
`apt-get install --simulate` does not print apt's warning that the
unsigned package cannot be authenticated
(`pkx:unsigned:apt-unauthenticated`). In p41 the only-trusted
`UpdatePackages` itself is never reached, because the check just
before running stops first; what PackageKit answers there is not shown
by these cases.

### Faults during the PackageKit apply (p46 to p49)

Four more cases on the same phases (`lib/pk_apply_guest.sh`) make a
fault while the executor's one `UpdatePackages` runs or is about to.
`lib/pk_apply_fault.py`, in a transient unit started by `pkx-arm`,
follows the executor's audit log, makes the fault (`kill`, `idle`) or
only watches (`watch`), and looks at dpkg when `package_apply_result`
comes and again when the plan leaves `running` (`pkx:fault:...`, the
`dpkg --audit` text in `pkx-dpkg-audit-at-*.txt`). `pkx-facts` also
records the `unexpected_changes` a state change carried
(`pkx:unexpected:...`), PackageKit's name being lost and gained on the
bus (`pkx:bus:owner:...`), `AllowCancel` and, for a cancelled
transaction, the `Status`, `AllowCancel` and `Package` info when
`Cancel` was called and how long until `Finished`.

The executor's deadline for the apply is 30 minutes and is not
configurable (`APPLY_DEADLINE` in `pezate-exec-host` `pk_apply.rs`,
passed as is by `pezated-exec` `dbus.rs`); after a cancel it waits
`CANCEL_GRACE` (60 s) for `Finished`. p47 and p48 therefore make the
apply last longer than 30 minutes (a slow download, a slow postinst);
with `PKX_SETTLE_WAIT` `pkx-facts` waits for the plan before `run`, and
`pkx-boot` records dpkg after `run`'s reboot.

New `TEST_REPO` values: `synthetic-slow-postinst` (the 1.1 postinst
sleeps `PKX_POSTINST_SLEEP` seconds, with marker files under `/run`)
and `synthetic-large` (1.1 holds `PKX_PAYLOAD_MIB` MiB of random bytes,
not compressed).

| case | what is checked |
|---|---|
| `p46-ub24-top-pk-killed-mid-apply` | once the 1.1 postinst runs (it sleeps 120 s), SIGKILL to packagekitd: the executor stops at once with `owner_changed_during_apply` (`settled` false, no cancel asked; PackageKit's name `lost` during the apply, no `Finished`), sends no second `UpdatePackages` (one `apply` transaction), waits for the package manager (`package_manager_wait` `free`), keeps the package as unexpected (`unexpected_changes` `scenario-synth-a`, kind `version`, before 1.0, expected 1.1, no `after`: dpkg has it `half-configured`; `after_state` is `half-configured`, never `unpacked`, the same in `pezate status <plan>` (`(left half-configured)`) and in its `--json` (`after` null): the executor lays dpkg's updates journal over its status file, and the last state change is still in that journal), rolls back and is `awaiting_reboot` with `owner_changed_during_apply`. dpkg when the result came: `dpkg --audit` names the package as half configured, no apt or dpkg process left 2 s after the kill, packagekit.service `failed`. After the reboot: `rolled_back`, the package at 1.0, `dpkg --audit` clean, nothing in the updates journal |
| `p47-ub24-top-pk-slow-mirror` | the mirror (pkx-mirror, before the plan) slowed after approval by tc netem to 98 kbit/s (`pkx:mirror:slow` records `netem` or `server`): the download outlasts the 30-minute deadline; the executor calls `Cancel` once while PackageKit's `Status` is 8 (download) and the last `Package` info 10 (downloading); `Cancel` returns, PackageKit goes to status 19 (cancel), says `AllowCancel` false then true and `Finished` exit 3 (cancelled) within a second, with no `ErrorCode`; `package_apply_result` `apply_timeout` (`settled` true, `cancel_asked` true, more than 1800 s after its step), nothing unexpected, the package `install ok installed` at 1.0, dpkg clean, one partial `.deb` left in apt's partial directory; rolled back, `awaiting_reboot` with `apply_timeout` |
| `p48-ub24-top-pk-cancel-during-dpkg` | the 1.1 postinst sleeps 1980 s, so the 30-minute deadline ends while dpkg configures the package: the executor calls `Cancel` once while `Status` is 9 (install), `AllowCancel` false and the last `Package` info 12 (installing); `Cancel` returns and PackageKit says `AllowCancel` true and `Finished` exit 3 (cancelled) within a second, with no `ErrorCode`, but dpkg goes on: when `package_apply_result` `apply_timeout` comes (`settled` true, `cancel_asked` true) an apt or dpkg process still runs, the postinst still sleeps and `dpkg --audit` names the package as half configured. The unexpected change is read then (before 1.0, expected 1.1, no `after`). The wait before the rollback (`package_manager_wait` `free`, about 185 s) lets dpkg end before the rollback; then `awaiting_reboot` with `apply_timeout`. After the reboot: `rolled_back`, the package at 1.0, dpkg clean. Recorded, not judged: dpkg.log has `status installed ... 1.1` when the postinst ends, yet dpkg's database still says half configured (its updates journal not empty) when the plan leaves `running` and at `pkx-facts` |
| `p49-ub24-top-pk-idle-before-apply` | PackageKit's `ShutdownTimeout` 5 (documented in `PackageKit.conf`); the executor held right after `running` until PackageKit's name has no owner (within 10 s, before `snapshot_recorded`): on the bus the name is lost and gained again between the simulation's `Finished` and the apply, and the apply runs on another daemon than the simulation; the executor sends its one `UpdatePackages` (flags 2), `Finished` exit 1, `package_apply_result` `ok`, `done`, nothing unexpected |

What these show about the executor: `settled` (`Finished` came) does
not mean dpkg has stopped after a cancel while it installs (p48), so
the read back of the package state just after the apply may be taken
while dpkg still runs; the wait before every rollback is what keeps
the rollback from starting while dpkg runs. `CANCEL_GRACE` was not
reached in p47 or p48: `Finished` came within a second of `Cancel`.
`AllowCancel` is announced only when it changes (no value before the
first change, `allow-cancel-at-cancel=none` in p47).

### An upgrade of pezate while a plan is in the middle (r03)

Both cases install the older package from `--old-dist` (it writes the
executor's state as version 18, before the Level-A and Level-B rename;
`OLD_DEB_COMMIT` names it), approve a plan, stop the older executor in
the middle with SIGKILL, install the newer `.deb` from `dist/` through
the signed repository (the package scripts leave the executor stopped)
and start it by hand. `lib/upgrade_interrupt_guest.sh` holds the phases
and lists every marker.

- `UPGRADE_INTERRUPT_AT=running|rolling_back` (with `UPGRADE=yes`, or
  `UPGRADE_INTERRUPT_UPGRADE=no`, see k43)
  says where the `upgrade-interrupt` phase stops the older executor.
  `running`: once the unit named by
  `UPGRADE_INTERRUPT_WAIT_UNIT=<unit>` is `activating` (the plan's
  restart of a unit whose `ExecStartPre=` sleeps) and the state file
  says `running`. `rolling_back`: a test-only drop-in makes the root
  rollback helper sleep in `ExecStartPre=`; once the state file says
  `rolling_back` the executor is killed and the helper's start stopped
  before its `ExecStart=` ran, so nothing was switched. Test-only
  drop-ins under `/run` set `Restart=no` on the executor for the kill;
  they are removed before the newer package goes in.
- The `reupgrade` phase (after the `after-reboot` of a case with
  `UPGRADE_INTERRUPT_AT`) installs the newer `.deb` from `dist/` again
  the same way and restarts the executor.

| case | what is checked |
|---|---|
| `r03-ub24-btrfs-upgrade-mid-rollback` | killed while `rolling_back`: the newer executor sets the plan aside (`state_upgraded` from 18, `set_aside_reason` `plan_words_renamed`), never starts the helper again (the switch may have happened): `needs_attention` with `rollback_interrupted`, the executor paused, no `rollback_result`, the default subvolume unchanged at the kill |
| `r03-ub24-btrfs-upgrade-mid-apply` | killed while `running` (after the package step): the plan is set aside as above, then rolled back by itself from its step-0 snapshot (`running` to `rolling_back`, failure `interrupted`, one `rollback_result` `rolled_back`), `awaiting_reboot`. After the reboot the older pezate is back (see the limit below): its executor's journal has `state_from_newer_version state_v=19 supported_v=18`, its `pezate status` has `state_from_newer_version` and the fixed `Warning:` sentence to update pezate again, the state file stays version 19 and `awaiting_reboot`, the state file and the audit log do not change, the package stays at its version before the plan. What the older CLI says for the plan (`no such procedure`) is kept as a fact. After `reupgrade`: the newer pezate, `rolled_back` with reason `interrupted`, the package at its version before the plan, still one `rollback_result`, no `state_from_newer_version`, the audit chain intact |

Limit: the snapshot of step 0 is taken before the upgrade of pezate,
so a rollback after the reboot brings back the older pezate in `/usr`,
while the executor's state and audit log, outside the snapshot, stay as
the newer one wrote them. The older executor then waits with
`state_from_newer_version`: it writes nothing and nothing is approved
or applied until pezate is updated again to the newer version. This
stops on the safe side; it is expected, not a fault. The package
scripts do not restart the executor on that update either
(`exec:not-restarted-by-reupgrade`, recorded, not judged), so the
waiting one keeps waiting until it is restarted; `reupgrade` restarts
it.

### The words of before the Level-B rename (k41)

The table `[l3]` was renamed `[level_b]` and the stored scripts file
`<plan_id>.l3.json` became `<plan_id>.level_b.json`. An old table is refused
by its name alone, whatever it holds (`config_section_renamed`, field
`l3`, with a fixed sentence naming `[level_b]`); the protective
components drop it and say so. The executor never opens a file of the
old scripts name; it refuses to store or read the scripts of a plan
with Level-B steps beside one (`scripts_old_name`), which this version
cannot reach from outside, since every Level-B step is refused at submit
(`level_b_unsupported`, g20).

| case | what is checked |
|---|---|
| `k41-ub24-top-old-level-b-names` | `[l3]` (`enabled = false`) added while an approved plan waits: `pezate-config-apply` refuses `config_invalid (config_section_renamed, l3)` with the sentence, exit 4; the planner exits 1 with `config_section_renamed` (`l3`); the scanner `config_invalid: config_section_renamed`; the notifier drops the table (`notify_config_dropped_key` `l3` `config_section_renamed`) and goes on; the run is refused (`config_unreadable_at_run`), no snapshot; a restart refuses, `config_invalid (config_section_renamed, field l3)`, exit 4; with the case's file back the executor starts, and the old scripts file put beside its state is still there, unchanged |

### The diff-backup save with and without User=root (u15)

`u15-ub24-ext4-diffbackup-userroot-probe` is a record, not a judgement.
It sets up as w01 does (one `conf-restore` round), lets the shipped
save unit run after `approve`, removes the copy that save left (marker
`probe:userroot:shipped-copy-removed`; otherwise every save below
refuses with `input_mismatch`, `already_saved`), and then its phase
`dfb-userroot`
(`lib/dfb_userroot_probe_guest.sh` with `lib/dfb_userroot_probe.py`)
runs the save of the same plan four times, each through
`lib/dfb_userroot_mimic.py`, which prints its own `/proc/self/status`
lines, forks a test child that does setgid(2), an empty setgroups(2)
and setuid(2) to `pezate-gpgv`, and then execs `pezate-diffbackup save
<plan id>` in the same process: in `systemd-run` with every `[Service]`
setting read from the installed unit file except `ExecStart` and `User`
(`unit-no-user`), the same with `-p User=root` (`unit-user-root`), in
the installed unit with a runtime drop-in that only puts the wrapper in
front (`shipped-unit`), and from the guest shell as root (`by-hand`).
strace (installed in the image) is attached to each main process
(`-f`, the id and group calls, `capset`, `execve` with `-v`, `kill`)
and delays each `execve` by 1.5 s, so the helper's gpgv child is read
from `/proc` after its id calls. Everything is in
`out/dfb-userroot-probe.txt` and `out/dfb-userroot-strace-<way>.txt`.
Judged is only that the probe ran.

Recorded on Ubuntu 24.04 (systemd 255.4-1ubuntu8.19, strace 6.8;
`getent group root` is `root:x:0:`, `id root` is `uid=0(root) gid=0(root)
groups=0(root)`, PID 1 has no supplementary group):

| | unit-no-user | unit-user-root | shipped-unit | by-hand |
|---|---|---|---|---|
| save result | `code=saved` | `diff_previous_deb_missing detail=gpgv_failed`, exit 34 | the same, exit 34 | `code=saved` |
| save: `Groups` | empty | empty | empty | `0` |
| save: `CapPrm`, `CapEff` | `cd` | `4d` | `4d` | `1ffffffffff` |
| save: `CapBnd` | `cd` | `cd` | `cd` | `1ffffffffff` |
| save: `NoNewPrivs`, `Seccomp` | 1, 2 | 1, 2 | 1, 2 | 0, 0 |
| gpgv child: `setgroups(0, NULL)` | 0 | 0 | 0 | 0 |
| gpgv child: `setuid(981)` | 0 | -1 EPERM | -1 EPERM | 0 |
| gpgv child after the calls | uid and gid 981, no group, no capability; then execve gpgv | uid 0, exits 1 without execve | uid 0, exits 1 without execve | uid and gid 981, no group, no capability |

`0xcd` is `CAP_CHOWN`, `CAP_DAC_READ_SEARCH`, `CAP_FOWNER`,
`CAP_SETGID` and `CAP_SETUID` (the unit's `CapabilityBoundingSet=`);
`0x4d` is the same without `CAP_SETUID`. In the strace of the
`User=root` ways the process systemd starts calls `setresgid(0, 0, 0)`,
`setresuid(0, 0, 0)` and then `capset` with `CAP_SETUID` (and later
`CAP_SETPCAP` and `CAP_SYS_ADMIN`) no longer in the effective and
permitted sets; it calls no setgroups(2). Without `User=` there is no `setresuid` and `CAP_SETUID`
stays. The wrapper's own test child shows the same (`setuid=errno-1`
with `User=root`, `ok` without). So the supplementary groups are not
the cause: they are empty in every unit, and the child's empty
setgroups(2) succeeds everywhere (by hand it removes group 0). The
gpgv child fails at setuid(2) before it runs gpgv, so the helper's
check of `/proc/<pid>/status` is never reached; the spawn error is
reported as `gpgv_failed`. Why systemd drops `CAP_SETUID` once it has
set a user (here root) is not written in systemd.exec(5) and was not
looked into further.

Recorded again on pezate main 6569c03b, whose save unit has no `User=`
(`probe:userroot:file-user=none`): the shipped save saved before the
probe, and of the four ways `unit-no-user`, `shipped-unit` and
`by-hand` give `code=saved` with no EPERM in their strace;
`unit-user-root` (the probe adds `-p User=root`) still has
`setuid(981) = -1 EPERM` in the wrapper's test child, and the helper
now names the cause: `diff_previous_deb_missing
detail=gpgv_failed:gpgv_drop_not_permitted`, exit 34. The same on
pezate main 4032a934.

### A host with dracut, and the gpgv facts (k40)

`k40-ub24-top-dracut-gpgv-refusals` runs on `ub24-btrfs-top` with pezate
installed and the synthetic update. `lib/dracut_gpgv_guest.sh` holds its
phases and lists every marker. Gate 1 counts a host as dracut when
`/etc/dracut.conf` exists, the program `dracut` exists in `/usr/bin`,
`/usr/sbin`, `/usr/local/bin` or `/usr/local/sbin` (as any type of
file), `/etc/dracut.conf.d` has an entry, or `/var/lib/dpkg/info` has
the file list of `dracut` or of a `dracut-*` package other than
`dracut-install`; the detail is `dracut` of
`rollback_boot_config_unknown`. `/usr/lib/dracut/dracut.conf.d` (the
packages' directory) is not looked at. `dracut-step` runs before the
first plan and after each of five plan rounds; no plan is ever approved.

| round | the host | expected now |
|---|---|---|
| 1 | as built and installed | submitted and pending (`baseline:dracut-refused=no`); then `pezate show` of that plan, once with every trace and dracut list moved aside, once with the image's `dracut-install` list alone, once with `/usr/lib/dracut/dracut.conf.d` alone and once with an empty `/etc/dracut.conf.d`, keeps it `pending` (`show:<label>:rc=0`); a comment-only `/etc/dracut.conf.d/90-test.conf` makes `show` refuse with `rollback_boot_config_unknown` and the plan `invalid` with `boot_refusal` detail `dracut` |
| 2 | a comment-only text file (mode 0644, not a program) at `/usr/local/sbin/dracut` | a hand-off: cause `rollback_boot_config_unknown`, `show` finds `dracut`, `approve` refused with `hand_off_not_approvable`, the `hand_off_stored` details hold `rollback_boot_config_unknown:dracut` |
| 3 | the same at `/usr/local/bin/dracut` | a hand-off, as round 2 |
| 4 | an empty `/var/lib/dpkg/info/dracut-network.list` (a simulated list, `dracut-pkg:simulated-list`; no package is installed) | a hand-off, as round 2 |
| 5 | a comment-only `/etc/dracut.conf` | a hand-off, as round 2; then everything is put back (`restore:traces-same=yes`) |

Each trace is removed after its round, and the traces of the image stay
aside from round 2 to the end, so each round has one trace alone. A plan
that is submitted is marked `submitted` in `after_plan` (guest.sh adds
no round suffix to that marker), so round 1 is judged by
`round:submitted=yes` and `round:state=pending` in
`after_dracut_round_1`. The snapper count stays as it was before round 1
in every round (`snapper:unchanged=yes`), and the executor's audit log
has no approval, step or snapshot. A configuration path that is not a
directory or cannot be read, and the refusal at the end of a rollback
(gate 2), are not driven here.

Recorded on the Ubuntu 24.04 image (dracut-install 060+5-1ubuntu3.4;
dracut and dracut-core not installed, no dracut `.deb` in apt's cache)
before the rule above, when gate 1 still counted them: two of the old
traces are on the image as built, `/usr/lib/dracut/dracut.conf.d`,
owned by snapd and holding only `50-snapd.conf` (a comment and
`remove_items+=" /etc/udev/rules.d/70-snap.*.rules "`), and
`/var/lib/dpkg/info/dracut-install.list` (the package ships only
`/usr/lib/dracut/dracut-install` and its documents), so every stock
host was a hand-off. `pezate show` of a pending plan prints `pezate:
executor refused: rollback_boot_config_unknown (refused by the
executor)`; the detail is in the audit log's `boot_refusal` and in
`pezate status`.

`gpgv-facts` then records what the gpgv checks of `pezate-apt-index`
rely on. The calls that make those checks are in `pezate-diffbackup`,
which the package does not ship (`gpgv-caller:pezate-diffbackup=...`),
so they cannot be driven through pezate here. Judged are the facts:
`gpgv --status-fd 2` gives `8` as the `VALIDSIG` hash-algorithm field
(its 8th argument) for a SHA-256 clearsigned file and `2` for a SHA-1
one (a throwaway RSA key in a temporary GNUPGHOME under `/root`,
`--allow-weak-digest-algos` only when gpg refuses SHA-1 and gpg(1)
documents it); `dpkg-divert --local --no-rename --divert
/usr/bin/gpgv.k40-diverted --add /usr/bin/gpgv` adds the three lines
`/usr/bin/gpgv`, `/usr/bin/gpgv.k40-diverted`, `:` and keeps the program
in place, and `--remove` puts the file back byte for byte; `chmod g+w`
gives mode 775 and is put back to 755. The state of
`/var/lib/dpkg/diversions`, `/var/lib/dpkg` and `status` is recorded on
the installed image before any change (`after_dracut_baseline`).

### Restore-failure classes and an interrupted dpkg (k43)

`lib/attention_guest.sh` holds the phases and lists every marker.

- `ATTENTION_MARKS=yes` adds to every recorded phase what a person is
  told of a plan in `needs_attention`: the `Needs attention: <plan_id>
  <class>: <sentence>` lines of `pezate status`, the `Needs attention:
  <class>: <sentence>` line of `pezate status <plan_id>`, the class and
  sentence on the executor's notify journal line (`class=`,
  `class_text=`) and in the audit event `state_changed` to
  `needs_attention` (`restore_class`, `restore_class_text`). The three
  fixed sentences are written out in the test, so each mark says
  `fixed` or `other-text`. Also `reboot-warning:auto-updates-named` when
  `pezate status <plan_id>` has the fixed WARNING line of a rollback awaiting the
  reboot, and whether `unattended-upgrades` is installed.
- `DPKG_BREAK=<step>:<step>:...`, one step a round: the `dpkg-break`
  phase (after `approve`, while paused) leaves dpkg in one state, the
  `dpkg-fix` phase (after `run`) records the refusal and repairs it, then
  starts the next round. `unpacked`: a synthetic empty package made
  with `dpkg-deb` and given to `dpkg --unpack` (dpkg(1): unpacked, not
  configured), repaired with `dpkg --configure -a`. `updates-entry`: an
  empty file in `/var/lib/dpkg/updates/`; the repair runs `dpkg
  --configure -a`, as the refusal sentence suggests, records its exit
  code and whether the entry is gone (`configure-a:cleared` or `kept`),
  and removes an entry left by hand. On the Ubuntu 24.04 image it exits 0
  and leaves the entry (an empty file whose name dpkg did not write), so
  the case expects `configure-a:rc=0` and `configure-a:kept`. `updates-mode`: that directory made
  group-writable, its mode then put back.
- `UPGRADE_INTERRUPT_UPGRADE=no` runs the `upgrade-interrupt` phase
  without `UPGRADE=yes`: the same kill, then the same executor started
  again with no package installed.

| case | what is checked |
|---|---|
| `k43-ub24-top-dpkg-interrupted` | three rounds approved while paused: a package left `unpacked` and an entry in the updates journal make the plan `invalid` with `dpkg_interrupted`, and `pezate status` (all, and for the plan) prints the fixed sentence that points to `dpkg --audit` and `dpkg --configure -a`; a group-writable updates directory makes it `invalid` with `dpkg_updates_unreadable`, and both views print its own fixed sentence instead. Each time no step starts, no snapshot is made and the target keeps its version. After each repair the next round plans again; the fourth runs, rolls back and is killed mid-rollback: `needs_attention` with `rollback_interrupted`, class `state_unknown` with its fixed sentence everywhere, the executor paused, no `rollback_result`. The approval screen names updates installed automatically (unattended-upgrades) among what a snapshot restore loses |

With `ATTENTION_MARKS=yes`, `p23-ub24-top-pause-manual-rollback-mode`
checks the class `recovery_required` (nothing was switched back),
`keep-ub24-top-group-c-refused` the class `rollback_failed` for a helper
that refused before changing anything, and
`s95-ub24-top-rollback-default-changed` the class `rollback_failed` for
a landing known to be wrong after the reboot, and before the reboot the
WARNING line that names updates installed automatically.

### The setup inspector against the real host (k44)

The `setup-inspect` phase (after `prepare` with `CONFIG_APPLY=skip`)
runs `/usr/libexec/pezate/pezate-setup-inspect` the way
`pezate-setup-root` starts it: by root, through `pezate-setup-lower
inspect`, as `pezate-setup` with no supplementary group, only `PATH`,
working directory `/`, stdin and stderr `/dev/null` and stdout a pipe.
`lib/setup_inspect_drive.py` spawns it and reads the one JSON document
(`pezate-setup-facts/1`); its readers have host-side unit tests
(`lib/test_setup_inspect_drive.py`) on synthetic documents. Files under
`/etc` and `/var/lib/dpkg` are replaced only by a bind mount for one run
(the dpkg one while the phase holds dpkg's own locks) and unmounted
after it. A package without the inspector stops the phase as infra
(`inspector-missing`). The markers are listed at the top of
`lib/setup_inspect_guest.sh`.

| case | expected now |
|---|---|
| `k44-ub24-setup-inspect` | the inspector `root:root 0755` without setuid or setgid, owned by `pezate`. Through the helper and run directly as `pezate-setup`: exit 0, one line, one JSON document within 256 KiB with the keys in their fixed order and no escape; the `os` values of `/etc/os-release`, `apt` true and `dnf` false, installed packages (each name and version as `dpkg-query` lists it), a synthetic `.wants` entry among the units (each unit found in a `.wants` directory), the synthetic TCP port 47044 and UDP port 47045 among the listening ports, the type of `/` as `findmnt` says, no source unread but possibly the snapper directory, no local address of `/proc/net` and not the host name. A FIFO bind-mounted over `/etc/fstab`, with no writer and then held open by one: exit 0 within 20 s, `fstab` unread, no root entry, `/etc/fstab` as before. 1100 more `.wants` entries: 1000 unit names kept, the rest counted in `over_limit.units`; a name pezate refuses (`pezate-k44-refused.service`) adds one to `refused.units` and is not listed; a name with no unit type adds one to `dropped.units`; a `.wants` directory only root can read adds one to `unread_entries.units`. An argument, or stdout a pseudo-terminal (through the helper and directly): exit 2, nothing written; stdout a regular file: exit 0 and the document. Over `/var/lib/dpkg/status`, a sparse file of 64 MiB + 1 byte, a copy with a first line without a colon, or a FIFO: exit 0, `dpkg_status:too_large`, `dpkg_status:bad_field` or `dpkg_status:io`, no package, the status file as before. No run leaves a `pezate-setup` process |

### The entry of the first-time setup (k45)

The `setup-entry` phase (after `prepare` with `CONFIG_APPLY=skip`, so the
done mark `/etc/pezate/polkit-applied` is absent) runs `pezate` with no
arguments and `pezate setup` as a person and as root. A test user
`pzt-entry` gets a random password (kept in a root-only file in `/run`,
never in the output) and may run anything through sudo with it; the
same sudoers file, checked with `visudo -c`, sets sudo's `logfile`
without line wrapping, so every command sudo runs is one new log line.
`lib/setup_entry_drive.py` runs each command in a pseudo-terminal (or
with no terminal), types the language answers and the password when
asked, and reads the process tree below it every 20 ms, so whether sudo
and `pezate-setup-root` ran is seen without auditd; its marker reader
has host-side tests (`lib/test_setup_entry_drive.py`). `/etc/pezate` and
`/etc/polkit-1/rules.d` are hashed around every run (the helper of k29).
A run that reaches the front answers its first question, the API key,
with Enter, so the setup stops there (`no_key`) and no AI is used. Two
runs go on to the consent screen with a key made at random for the run
(`test-key-not-real-` and 32 hex digits, passed to the driver in its
environment, never on a command line or in a file), the endpoint
`https://ai.example.invalid/v1` (`.invalid` never resolves) and a model
name; around them a netfilter rule counts every packet a process of
`pezate-setup` sends, and another its TCP packets to port 443, and the
driver lists the internet sockets of the setup parts every 20 ms. The
user, the sudoers file and the sudo log are removed at the end (the log
is copied to the results first); then the keys are looked for in this
boot's journal, the audit logs, the sudo log, `/etc/pezate`,
`/etc/polkit-1/rules.d`, `/tmp`, `/var/tmp` and the results. The markers
are listed at the top of `lib/setup_entry_guest.sh`.

`rootpty-decline` and `rootpty-send` repeat the two consent runs as
root on the same pseudo-terminal. `devtty-refused` runs as root with
stdin, stdout and stderr a new open of `/dev/tty`: on Linux such a
descriptor reports `/dev/tty` itself (5:0), not the terminal that
`tty_nr` in `/proc/self/stat` names, so the launcher's check that its
stdin is its controlling terminal refuses it (`front_failed`) before
the front starts.

Descriptor 7 left open without close-on-exec (`fd-root`, `fd-user`,
`fd-user-sudo`): every part of the setup refuses an inherited
descriptor, so the launcher refuses one at its start
(`fds_inherited`, 28, its fixed line on stdout) instead of failing later
with `inspect_failed`. Run as root, `pezate` passes it on to the
launcher; sudo closes it, so the two runs through sudo go on to the
front.

`facts-marker` (as root) places a synthetic entry
`pzt-Pezate-Untrusted-Data.service` (a link to `/dev/null`) in
`/etc/systemd/system/multi-user.target.wants` for the run only. The
inspector lists the names it finds in `.wants` directories, so the
facts hold the word of the AI part's data-block markers in mixed case,
and the front refuses them before it asks anything.

The front's `too_little_time` (less than the answer's wait left of its
own time after the consent) is not made here: it needs more than 42
minutes at the front's questions on a monotonic clock that a test cannot
move; the front's unit tests cover it.

| case | expected now |
|---|---|
| `k45-ub24-setup-entry` | After every stop or refusal of the launcher (not its exit 24 when a configuration exists), its last two lines `pezate did not change anything in /etc/pezate during this setup, so there is nothing to remove or undo. Run pezate again to start over.` and `To configure pezate by hand instead, see pezate help.` `pezate --socket x setup`, `pezate --json setup` and `pezate setup x`: exit 2, `setup takes no arguments` and the usage, no menu. No mark and no terminal (stdin and stdout not terminals, or stdout a file; `pezate` and `pezate setup`): exit 5 and the fixed line. No mark and a terminal: the language menu; `x`, `9`, `0`: three questions, exit 5 with `no_language`, no sudo; Enter (also for `pezate setup`) or `6` (with the English-only line): the three-line notice before sudo's question, the password asked once, one sudo log line `COMMAND=/usr/libexec/pezate/pezate-setup-root en` (or `ja`), the launcher and the front in the process tree, the menu of AI services asked once and answered `3` (another service, so the endpoint stays the scenario's test endpoint) before the key, the key asked once with echo off, Enter: `No key was given`, the front's line on configuring by hand, exit 29 `setup stopped: no_key`, the terminal reset and right after it the launcher's line on configuring by hand, echo on after. As root: the menu, no notice, no sudo (no log line, not in the tree), the launcher directly with the same stop; with `SUDO_UID`, `SUDO_GID` and `SUDO_USER` of the test user, the same; with only `SUDO_UID`, or `SUDO_UID=abc`, exit 23 `sudo_env_mismatch`. The real front with a random key: the key not on the screen (echo off when it is typed); the consent screen with the endpoint, the destination host, the model, the 16 lines of facts, what else is sent, the system prompt and the provider's terms; `v` shows the exact bytes, which parse as `pezate-setup-facts/1` with the keys in the order of the lines, and each line is what the front makes from them; `n`: `Nothing was sent.`, exit 29 `setup stopped: declined`, no packet from `pezate-setup` and no internet socket of a setup part, `/etc/pezate` unchanged, the terminal as before with echo on, no process left; `y`: `Asking the AI model`, the AI part refuses with `ai_resolve_failed` (shown with the fixed sentence), exit 29 with the launcher's last line `setup stopped: the AI service gave no usable proposal (ai_resolve_failed).` and the sentence on DNS and the network (no HTTP status), no TCP packet to port 443, nothing written. The same two as root on the pseudo-terminal (`rootpty-decline`, `rootpty-send`; no notice, no sudo). As root with stdin, stdout and stderr a new open of `/dev/tty` (`devtty-refused`): that descriptor is not the controlling terminal named by `tty_nr`, so the launcher refuses it, exit 28 `front_failed` and the line on configuring by hand, no front, nothing written. Descriptor 7 open without close-on-exec: as root (`fd-root`) exit 28 `refused: fds_inherited` with the launcher's fixed line, no inspector, front or AI part, no line on configuring by hand; as the person through `sudo -k` (`fd-user`) and with `sudo pezate` (`fd-user-sudo`) the descriptor does not reach the launcher, which goes on to the front: exit 29 `no_key`. A synthetic `.wants` entry whose name holds `Pezate-Untrusted-Data` (`facts-marker`, as root, a key made for the run): the front's line that the facts did not pass pezate's checks and its line on configuring by hand, exit 29 `setup stopped: facts_invalid`, no key, endpoint, model or consent question, no consent screen, no packet and no internet socket of a setup part, nothing written. No key is in the transcripts, any field of this boot's journal, the audit logs, the sudo log, any file below `/etc/pezate`, `/etc/polkit-1/rules.d`, `/tmp` or `/var/tmp`, or the results. After `pezate-config-apply` made the mark (a regular file): `pezate` on a terminal is `pezate dashboard`: on the driver's terminal, which reports no size, its line form with `The terminal did not report its size; ...` before and after the state, and for the test user (not in `pezate-admin`) the executor's refusal `pezate: cannot connect to the executor: permission denied on /run/pezate-exec/admin/admin.sock; ...`, exit 1 as `pezate status`; no `no command`, no usage, no menu, no sudo. As root on an 80x24 terminal the live view: the alternate screen entered and left, its key line `q Quit  r Refresh  Enter Open  Tab Next pane  ? Help`, `q` ends it with exit 0, the terminal as before, nothing changed below `/root`. `pezate setup` on a terminal as a person asks the language again (the line menu, `1`) and exits 6 with its line, no sudo, no notice: the test user, whose home is `/`, gets `pezate: the display language was not saved: language_write_failed`; a second user with a home of its own gets only `~/.config`, `~/.config/pezate` and `~/.config/pezate/language` (`en`, a regular file `0600` of that user) made below its home, nothing else changed there. Without a terminal `pezate setup` exits 6 with its line, no menu. `/etc/pezate` `0750 root:root`, so the test user cannot look at the mark: `pezate` exits 2 with the usage, no menu and no sudo; `pezate setup` shows the menu and the notice, sudo runs the launcher once (its log line) and the run exits 24 with the launcher's line (24 is the launcher's code; it ends too fast to be seen in the process tree every time). `/etc/pezate` and `/etc/polkit-1/rules.d` unchanged by every run, no `pezate-setup` process left, `/etc/pezate` put back |

### The setup through the AI step, with a stand-in (k46)

The real AI part (`/usr/libexec/pezate/pezate-setup-ai`) connects only
to public addresses on port 443, so in a test VM it never answers with
a proposal. `ci/scenarios/standins/setup-ai-standin.c` is a small,
test-only stand-in, never packaged: it speaks the same
`pezate-setup-ai/1` protocol to the front (the five request frames in
order with the real part's length limits, then end of file; any other
input ends it with nothing written), overwrites the key's bytes right
after reading them and never writes them anywhere, has no network code,
and answers with the frame the scenario chose in a reply file
(`/var/lib/pzt-standin/reply`, fixed at build time, since the launcher
gives the AI part no argument and no variable but `PATH`): `PROP` with
a proposal, `RFSD` with a refusal code, or `RAW` bytes for a malformed
frame. It accepts and refuses the key's bytes exactly as the real part
does (1 to 512 bytes, each printable ASCII without spaces, nothing
trimmed). It does not make the real part's checks of the request's
content (the facts rule) or of the model's answer (the strict reader,
the refusal of an answer that echoes the key); the unit tests of
`pezate-setup-ai` cover those, not k46. The front reads the proposal
again with the same strict reader.

Run the VM runner through `lib/standin_run.sh`
(`sh ci/scenarios/lib/standin_run.sh -- <runner> k46-ub24-setup-through
...`): it builds the stand-in on the host with `cc -std=c11 -O2 -Wall
-Wextra -Werror -static` (without `-static` when the host has no static
C library; `lib/setup-ai-standin.build` says which) in a temporary
directory, places it as `lib/setup-ai-standin.bin` for the copy into
the VM, and removes both again when the runner ends. In the VM the
`setup-through` phase installs it `root:root 0755` in
`/var/lib/pzt-standin` and, for each round only, places it with
`mount --bind` over the packaged file (never overwriting it); after the
round it unmounts it (a mount still there ends the phase as infra, with
no further round) and checks that `dpkg --verify pezate` finds no
changed packaged file and that the packaged AI part hashes as at the
start. Under a bind mount, `/proc/<pid>/exe` of the AI part shows the
packaged path the stand-in is mounted over, so the launcher's check of
the AI part's executable path passes by that path alone: k46 does not
exercise that check. When the phase stops early, the key of every round
begun is still looked for (or recorded as not checked).

The rounds of the person run plain `pezate` as a test user with a home
of its own (`useradd -m`), through `sudo -k` with its password, on a
pseudo-terminal (as k45); one round runs `pezate` as root on the same
kind of pseudo-terminal (no `SUDO_*`, so no approval key step). Each
uses a random fake key, the endpoint `https://ai.example.invalid/v1` and
`y` at the consent screen, with the netfilter counters of k45; a thread
of the driver lists `/etc/pezate/signers.d` every millisecond and
records every name seen there. The approval key step asks for a
passphrase through `ssh-keygen` (twice for a new key, once more for the
`ssh-keygen -y` check): the driver answers with a synthetic value made
at random for the round (`test-pass-not-real-` and 32 hex digits, in its
environment only, never written to the output, looked for like the
keys). `pezate approve pp-1` without `--key` is run as the person
before and after: the default approval key is checked before anything
is sent to the executor, so its refusal code (or the executor's answer
for an unknown plan) tells whether the key passes. The markers are
listed at the top of `lib/setup_through_guest.sh`.

Round K replaces the new pair at a point the flow makes certain: the
launcher takes the private key's device and inode right after
`ssh-keygen` made it and before it starts `ssh-keygen -y`, and `-y`
waits at its passphrase question; right before the driver types that
third passphrase, it renames another matching pair (made with the same
passphrase by `ssh-keygen` as the person in `~/pzt-swap` before the
round) over both files. `-y` then reads the other private key and agrees
with the other `.pub`, so only the device and inode tell the files
apart. That passphrase is on `ssh-keygen`'s command line, so it is not
looked for like the keys.

### The approval key must have a passphrase (k59)

k59 runs the commands that sign with the approval key (`pezate approve`,
`approve --dangerous`, `rollback`, `keep`) as root on a pseudo-terminal,
with the answers a person would type (`lib/key_passphrase_drive.py`:
each answer is typed only after its question is on the screen; a
passphrase is typed from a file, so it is on no command line). The key
without a passphrase is the scenario's own key, whose public key is in
`signers.d`: the executor would accept its signature, so each refusal
is the command line tool's own. `lib/key_passphrase_watch.py` looks at
every `ssh-keygen` started meanwhile (arguments, the agent and askpass
variables in its environment, its parent); a run that ends between two
looks is missed, so the passphrase check itself (`-y -P ''`) is only
recorded when seen, and the signing runs, which wait at the passphrase
question, are counted: one for each passphrase typed. A wrong or empty
passphrase is asked for up to three times, each answer one signing run,
so such a try counts three. When the image has `strace`, two tries run under
it and record which process opened the private key. All keys and both
passphrases are made up in the VM and removed at the end. The markers
are listed at the top of `lib/key_passphrase_guest.sh`.

| case | expected now |
|---|---|
| `k59-ub24-top-approval-key-passphrase` | The plan pending and paused, its upgrade marked for the second stage (`SYNTH_FROM=other-repo`). With the key without a passphrase: `approve`, `approve --dangerous`, `rollback`, `keep` with `--key`, `approve` with the same key as root's default key, with no terminal, and through a symbolic link: exit 1, `pezate: refusing to continue: approval_key_no_passphrase` and its fixed sentence, two lines in all, no question; with the `.pub` file of another key (one in no `signers.d`) next to it: `pezate: refusing to continue: unknown_signer` alone, one line, no question, as the public key next to a `--key` is compared with `signers.d` before the passphrase check; a `.pub` file that says `sk-ssh-ed25519@openssh.com` (next to `--key`, or named by it): `approval_key_kind_not_supported` and its sentence; the plan still pending. After `ssh-keygen -p -f <key>` (typed twice) the empty passphrase no longer opens the key. With the passphrase on the key: no terminal, `approval needs a terminal`; a wrong passphrase, Enter alone, and the key held by an `ssh-agent` (a signature through it with no terminal works as the control) with `SSH_AUTH_SOCK`, a forced `SSH_ASKPASS` and `DISPLAY` set: the passphrase is asked for on the terminal up to three times (again after each wrong or empty answer, one signing `ssh-keygen` each), then `ssh_keygen_failed`, exit 1, the askpass script not run; the key file replaced by the one without a passphrase while `Approve this procedure?` is on the screen: `approval_key_no_passphrase`; the plan still pending. The passphrase typed: `Approved (stage 1)`, `awaiting_second`; `approve --dangerous` with the key without a passphrase refused there; with the passphrase typed again `Approved (stage 2).`, `approved`. Every signing `ssh-keygen` of pezate was seen, none with `-N`, a `-P` that is not empty, a passphrase in its arguments or one of the five variables in its environment; the passphrases in no screen copy, not below pezate's directories, not in the journal. After resume the plan is `done`; a rollback by hand with a new key without a passphrase, in no `signers.d`, is refused with `unknown_signer` alone, before the passphrase check (the refusal of a listed key without a passphrase is shown above by `rollback` and by `approve --dangerous` at `awaiting_second`), and with the approver's key the passphrase is asked for (Enter alone: `ssh_keygen_failed`, still `done`). The executor's log has no `request_refused` |

### The approval key step with places it must not use (k47)

k47 runs the setup through the stand-in as in k46 (start the runner
through `lib/standin_run.sh`), as a test user `pzt-key` through `sudo`,
once per key place: each round prepares `~/.config/pezate` with
synthetic key pairs made in the VM by `ssh-keygen` as that user (with a
synthetic passphrase made for the round when the round must get past
the setup's refusal of an existing pair without one,
`approval_key_no_passphrase`, exit 36), and
checks that the place (kind, mode, owner, inode, mtime, link target and
SHA-256 of everything below `~/.config` and the spare keys),
`/etc/pezate` (`signers.d` included), `/etc/polkit-1/rules.d` and the
`pezate-admin` line of `/etc/group` are unchanged, that no setup or
`ssh-keygen` process is left and that the terminal is as before.
`/usr/bin/ssh-keygen` is moved aside for one round only (put back right
after it, and by the EXIT trap). The markers are listed at the top of
`lib/setup_key_guest.sh`.

| case | expected now |
|---|---|
| `k46-ub24-setup-through` | B, U, C and K end with the launcher's lines `pezate did not change anything in /etc/pezate: ...` and `To configure pezate by hand instead, see pezate help.`, and R with the same lines from `pezate-config-apply` after its decline (exit 14, before its first write); A (everything written) does not, and B, U, C, R and K have no key line (no key made: R runs as root, so no key step runs and its frame names no approver; or K's pair replaced). B, U and C as the person, through `sudo`: B, the stand-in refuses with `setup_ai_ask_refused`: the code and the fixed sentence, exit 29 with the launcher's last line `setup stopped: the AI service gave no usable proposal (setup_ai_ask_refused).` and the generic sentence, nothing written, no key made. U, as the person, the stand-in refuses with `ai_unauthorized status=401` (what the AI part sends when the service answers HTTP 401): exit 29 with the launcher's sentence word for word, `The AI service refused the API key (HTTP 401). ... Nothing was written. Check the key, then start the setup again.`, and it is true: everything below `/etc/pezate` and `/etc/polkit-1/rules.d` (kind, mode, owner, size and SHA-256) and everything below the person's home the same before and after the round, no key place made. C, a frame whose length is over the limit: `The AI part ended without an answer`, exit 29 `setup stopped: ai_failed`, nothing written, no key made. R, as root, a valid proposal of three changes without a mark (`snapshot.retain_days` 7, raised from the case's 3, `healthcheck.settle` 120, `healthcheck.second_check_after` 600), Enter for each, then pezate's own change after them, `Change 4 of 4: [WIDEN] allow.packages_all_security` with no `AI> ` line and its own question (known by that heading and the `[Y/n]` after it, not by its words), Enter: the root screen without `[APPROVER]` or `[GROUP]` but with the line on doing both by hand; `n` at its first question (the `[WIDEN]` line of `allow.packages_all_security`): `Nothing was written.`, exit 14. K, as the person, the same proposal: the key step makes a pair and, while `ssh-keygen -y` asks for the passphrase, both files are replaced by another matching pair: exit 27 `approval_key_mismatch` with the line that the private key was replaced while the setup was checking it (not the mismatch line), no root screen, nothing written, `signers.d` and `pezate-admin` unchanged, the other pair left at the key place. A, as the person, the same proposal: the proposal screen with the AI's texts in their frames, Enter for each change and for pezate's own change, the hand-off; the screen kept (the launcher's reset without a clear) from the end of the proposal through the key step and cleared right before the root screen; the key step shows the pause `KEY_READY_PROMPT` (`lib/fixed_texts.py`) once (answered with Enter; K too, B, U, C and R never reach it), then makes `~/.config/pezate/approval_ed25519` with `ssh-keygen -t ed25519` as the person (two passphrase questions, typed with echo off, never shown) and checks it with `ssh-keygen -y` (one more); the root screen with the key line, the `[WIDEN]` line of `allow.packages_all_security` (asked first), the two `[DESTINATION]` lines, `[APPROVER]` with the file `signers.d/<user>.pub`, the user and the key's fingerprint and the note that the fingerprint is that of the key `ssh-keygen -y` printed (if it is not the one `ssh-keygen` printed when it made the key, type n) and the note that the key has a passphrase, typed at every approval, and `[GROUP]`; `y` for each of the five and for the whole change: exit 0, `wrote` the key file, `signers.d/<user>.pub`, `pezate.toml` and the rest, the final screen with the key registered and the user added to `pezate-admin`; `pezate.toml` holds the three values, `allow.packages_all_security = true`, the endpoint and the model, and the rest as before; `pezate.toml.before-setup` is the file before; the key file `root:root 0600` holds the key; the done mark; one `setup_applied` record in the journal; `~/.config` and `~/.config/pezate` `0700`, the private key `0600` and the `.pub` `0644`, all the person's, comment `pezate-approval`; `signers.d/<user>.pub` `root:root 0644` holds the type and key of the `.pub` and nothing else, the only file with that key (besides it, the scenario's own key placed by prepare); no other name ever seen in `signers.d` during the run; the fingerprint on the root screen and on the final screen that of the `.pub`; the person in `pezate-admin`. `pezate approve pp-1` as the person, no `--key`: `approval_key_missing` before, after A the key passes and the executor answers `unknown plan`. Then `pezate setup` exits 6 with its line. Every round: the stand-in mounted during the round and unmounted after it, `dpkg --verify` with no changed packaged file, the packaged AI part's hash unchanged, no packet from `pezate-setup`, no internet socket of a setup part, no setup process left, the terminal as before with echo on; no key or passphrase in this boot's journal, the audit logs, `/etc` (but the key file of A), `/tmp`, `/var/tmp`, `/var/lib/pzt-standin`, `/home` or the results |
| `k47-ub24-setup-approval-key` | Before any child starts (no inspector, front or AI part), exit 27 and the fixed line: only the private key, only the `.pub`, the private key a symbolic link, the private key a FIFO (nothing waits), the `.pub` a character device: `approval_key_unusable`; `/usr/bin/ssh-keygen` moved aside: `approval_key_no_ssh_keygen`; a pair with a passphrase whose private key is mode `0660`: `approval_key_unusable` with the line that the private key has a permission bit for the group or others (the launcher's own look, before `ssh-keygen` is run). After the proposal (Enter for each change, pezate's own change of `allow.packages_all_security` among them), the key step, the private key with a passphrase (typed once at `ssh-keygen -y`, echo off, never shown): the `.pub` of another pair, exit 27 `approval_key_mismatch`; the `.pub` owned by another user, or mode `0664`, exit 27 `approval_key_unusable`; no root screen in these. `~/.config` mode `0770`, or the home in `/etc/passwd` a symbolic link to the real one: no key step, the root screen with the line on doing both by hand, `n`: `Nothing was written.`; then `pezate approve pp-1` refuses with `approval_key_dir_untrusted` or `approval_key_link`. A matching pair with a passphrase: checked with `ssh-keygen -y` (the passphrase typed once), not made again, no pause before `ssh-keygen` (it comes only before a new key; in no round of k47), the root screen with `[APPROVER]` (its fingerprint) and `[GROUP]`, `y` for the `[WIDEN]` line of `allow.packages_all_security`, the two `[DESTINATION]` lines and `[APPROVER]`, `n` at `[GROUP]`: nothing written. Each round declined on the root screen ends with `pezate-config-apply`'s lines `pezate did not change anything in /etc/pezate: ...` and `To configure pezate by hand instead, see pezate help.`, and the matching pair's round also with `Your approval key stays in ~/.config/pezate; ...` (its key step ran). A second `/etc/passwd` line `pztdupuid` with the uid and gid of `pezate-setup`, added at the end for one round (`key-dup-uid`, a matching pair): exit 26 `setup_user_invalid` before any child starts, with `pezate-setup-root: line <n> of /etc/passwd repeats the name or the id of the system user or group pezate-setup; ...` where `<n>` is that line's number, and `pztdupuid` nowhere in the transcript; `/etc/passwd` put back byte for byte after the round. Last, a user whose name starts with `-` (`useradd` refuses it, `useradd --badname` makes it): on Ubuntu 24.04 the `/etc/passwd` and `/etc/group` lines it writes have uid and gid fields that are not numbers (recorded by line number and field count, no names), and `userdel` cannot find the user; `pezate` as root with the `SUDO_UID`, `SUDO_GID` and `SUDO_USER` taken from that line exits 23 `sudo_env_mismatch` (the ids are not numbers, so this round does not reach the name rule); a full round as `pzt-key` right after `useradd` and again after `userdel` exits 26 `setup_user_invalid` (a line without the passwd(5) or group(5) form stops the setup) with `pezate-setup-root: line <n> of /etc/passwd does not have the passwd(5) or group(5) form ...`, `<n>` the number of the first such line, and the name nowhere in the transcript, so this block comes last. Every round: the key place, `/etc/pezate`, `/etc/polkit-1/rules.d` and the `pezate-admin` group unchanged, no setup or `ssh-keygen` process left, the terminal as before, the stand-in unmounted, no changed packaged file, no key anywhere looked at in k46 (the passphrases of the pairs are given to `ssh-keygen -N` to make them, so they are not looked for); in no round `approval_key_no_passphrase` or its line |

### The approval key's passphrase in the setup (k60, k61)

k60 and k61 run the setup through the stand-in as in k46 (start the
runner through `lib/standin_run.sh`), as a test user through `sudo`.
The driver types Enter alone at both of `ssh-keygen`'s questions for
the first new keys (`--passphrase-empty`) and records, each time
`ssh-keygen` asks for a new key, whether a key file is at the key place.
For two rounds of k60, `/usr/bin/ssh-keygen` is replaced (a bind mount,
removed after the round) by the test-only `lib/ssh_keygen_standin.sh`,
which records its arguments and its ids and never reads a key. k61 goes
on from the setup to a plan, `pezate pause` and the approval in a new
login of the person (`runuser -l --session-command`, which keeps the
controlling terminal that `ssh-keygen` reads the passphrase from), with
the default key and the
passphrase typed on a pseudo-terminal (`lib/sign_tty.py`). Keys and
passphrases are synthetic and made in the VM. The markers are listed at
the top of `lib/setup_pass_guest.sh`.

| case | expected now |
|---|---|
| `k60-ub24-setup-key-passphrase` | No key: the launcher's pause before `ssh-keygen` (`KEY_READY_PROMPT` (`lib/fixed_texts.py`), once, after the two key lines; typed-ahead input dropped before it) answered with Enter; then Enter alone at both questions for the first new key; the screen is not cleared after the proposal or after `ssh-keygen` (the launcher's reset that keeps the screen); the key is deleted, the line `... (try 2 of 3): type a passphrase that is not empty. Nothing appears while you type.`, and `ssh-keygen` asks again with no key file at the key place; the passphrase typed then (and at `ssh-keygen -y`): the root screen with `[APPROVER]`, the note on the fingerprint and the note that the key has a passphrase; `y` for the `[WIDEN]` line of `allow.packages_all_security` and the two `[DESTINATION]` lines, `n` at `[APPROVER]`: exit 14, nothing written, the key made does not open with the empty passphrase. Enter alone for three new keys (each typed the same way): the lines for tries 2 and 3, `the key you just made still has no passphrase after 3 tries`, exit 36 `approval_key_no_passphrase`, no key file left, no root screen. A matching pair without a passphrase already there: the line `... Add a passphrase with: ssh-keygen -p -f ~/.config/pezate/approval_ed25519 ...`, exit 36, before the AI key question and before any setup part, the key untouched. A pair with a passphrase, renamed over by a pair without one right before the first answer to a proposed change: the same line and exit 36 at the key step, no passphrase asked, no root screen. A pair with a passphrase whose `.pub` says `sk-ssh-ed25519@openssh.com`: exit 37 `approval_key_kind_not_supported` with its line, before the AI key question. `ssh-keygen` replaced by the stand-in: its one run has the arguments `-y -P '' -f <key>`, all uids and gids of the person, no supplementary group, `NoNewPrivs` 1, no capability, no terminal; waiting 30 seconds, the setup stops after 10 with exit 28 `approval_key_failed` and `ssh-keygen did not finish`; killed by a signal, the same; `ssh-keygen` as before after each. Every round ends with the lines `pezate did not change anything in /etc/pezate: ...` and `To configure pezate by hand instead, see pezate help.`: from the launcher, or, for the first (declined on the root screen, exit 14), from `pezate-config-apply`, followed there by the line that the approval key stays. Every round: `/etc/pezate`, `/etc/polkit-1/rules.d` and `pezate-admin` unchanged, no setup or `ssh-keygen` process left, the stand-in unmounted, no changed packaged file, no key or passphrase anywhere looked at in k46 |
| `k61-ub24-setup-passphrase-approve` | Round A of k46 as `pzt-pass`, with the launcher's pause before `ssh-keygen` answered with Enter (as in k60), then Enter alone at both questions for the first new key: the line for try 2 of 3, then the passphrase, the root screen with `[APPROVER]` and both notes, `y` to everything: exit 0, everything k46 checks after A (the key registered, the person in `pezate-admin`, the executor restarted), and the key made does not open with the empty passphrase. Then the plan for the synthetic update, pending, paused. In a new login of the person, `pezate approve <plan>` without `--key`: the passphrase asked for once on the terminal, typed: `Approved (stage 1)`, `awaiting_second` (the upgrade is marked: `SYNTH_FROM=other-repo`); `pezate approve --dangerous <plan>`: asked once, typed: `Approved (stage 2).`, `approved`; no refusal. The passphrase not in this boot's journal, the audit logs, `/etc`, `/tmp`, `/var/tmp`, `/home` or the results |

### The setup in Japanese (k65)

k65 runs round A of k46 with 6 (Japanese) chosen at the language
question. Start the runner through `lib/standin_run.sh`, as for k46.
Besides the stand-in it copies `crates/pezate-i18n/ja.txt` to
`lib/i18n-ja.txt` for the run and removes it after, because the runner
copies only `ci/scenarios/` into the VM. The driver
(`lib/setup_entry_drive.py --lang-table`) reads the texts from that
table at run time, so no translated text is written in `ci/`. It
recognises the questions in Japanese and marks each key whose text is
on the screen; a `{name}` in a text matches any text on its line. The
contents of the translations are not judged, only that each key's text
is shown. With `--ai-text-file` (the proposal the stand-in answers) it
checks that the AI's summary and each reason are, word for word, one
run of lines starting with `AI> `. The markers are listed above
`phase_setup_ja` in `lib/setup_through_guest.sh`.

| case | expected now |
|---|---|
| `k65-ub24-setup-japanese` | As the person through `sudo`, `6` at the language question: `sudo` runs `pezate-setup-root ja` once. The stand-in answers k46's proposal of three changes without a mark; `y` for each change (`[Y/n]`, asked 3 times in Japanese and never in English), Enter for pezate's own change of `allow.packages_all_security` (its question known by its heading), the approval key made with a synthetic passphrase after the launcher's pause, `y` for the five marked lines of the root screen, for the executor's restart and for the whole change: exit 0, everything written as in k46's round A (`pezate.toml` holds the proposal, `allow.packages_all_security = true` and what was typed, the key file `root:root 0600` holds the key, the done mark, one `setup_applied` record with the executor restarted). The screen shows the texts of `ja.txt` for the notice, the front's title, menu and questions, the consent screen, the asking line, the note on `AI> ` lines and the line below it, each change's heading, now and proposed labels and question, the result header and the hand-off, the key step's lines, the root screen's header, key line and questions, the `wrote` lines, the restart, the registration, the group and both final lines; not the English note on `AI> ` lines or the line below it, not the English root screen header, no `Fixed texts are shown in English` line, no decline or nothing-saved line. Every line of the AI's summary and of each reason starts with `AI> ` (all four texts found whole), every run of `AI> ` lines is one of those texts, and no line with a text of the table starts with `AI>`. As in k46: no packet from a setup part, the stand-in mounted only for the round, no changed packaged file, no setup process left, the terminal as before, no key or passphrase anywhere looked at but the key file |

### The setup's last screen on a full screen (k73)

k73 runs k46's proposal as root, through `lib/standin_run.sh` as for
k46. The front is answered in line form (the terminal reports no size
until its last answer); then the driver gives the terminal 80x24, so the
launcher hands the draw-only role over (crate `pezate-setup-root`,
`draw.rs`: at least 80 columns and 24 rows; a narrower terminal stays in
line form). The role shows the review read only (`Review and save`,
`Line {n} of {m}. Down, PgDn or Space: read to the end. ...`); the
driver types `G` to its end, then Tab and Enter for `Continue to the
final check`. Root prints its last check and asks once. The markers are
listed in `lib/setup_through_guest.sh` (`phase_setup_full`) and
`lib/setup_entry_drive.py` (`final_marks`, `page_marks`).

| case | expected now |
|---|---|
| `k73-ub24-setup-full-screen` | `pezate-setup-draw` installed (`pkg:part-present:draw`; without it the launcher keeps the line form). Nine rounds as root. Each: the role's review and its choices `Do not write` and `Continue to the final check`; root's `== Final check (printed by pezate's root part) ==`, its four lines (`Approval key:`, `AI destination:`, `Protection level:`, `Files to write:`), the numbered list under `Changes that need your approval: {total}`, then `Write all of this? Type y to write; Enter alone writes nothing [y/N]: ` once, after the last line of the check; no marked line asked on its own. Every page of the check fits the 80x24 terminal: from where the role gave the terminal back (or the page line answered before it) to the page line or the question, counting wrapped lines and wide characters, at most 24 rows, so the first line of the page is still on the screen when the question is. When root asks, the terminal is in line mode: `icanon`, `echo`, `isig` and `icrnl` on, `iuclc` off. `full-N`: Enter alone, exit 14, nothing written. `full-resized` and the `env-` rounds use k46's proposal with five more installed packages that widen what is allowed (`lib/setup_through_guest.sh` `ST_PROPOSAL_LONG`), so that the check needs two pages on 80x24. `full-resized`: the test makes the terminal 132x60 (TIOCSWINSZ) while the role's page is shown; the check is still paged for 80x24; `Y` writes nothing (exit 14). `full-ja`: as `full-N`, in Japanese (`apply.final_prompt`, `apply.final_more` and the `draw.` lines of `ja.txt`). `env-big`, `env-sudo`, `env-abc`, `env-0x0`, `env-99999x99999`: as `full-N` with `PEZATE_SETUP_DRAW_SIZE` (the size the launcher reads before the role starts and passes to `pezate-config-apply`) set by the person to `200x80` through the entry, to `200x80` through `sudo` to the launcher, and to the malformed `abc`, `0x0`, `99999x99999` in root's own environment of the launcher: the launcher makes the child's environment itself, so none of them reaches root's check, which is still paged for 80x24 and asks once (through `sudo` the launcher is on sudo's own terminal, which reports no size when it starts: the line form, declined at its first marked line, nothing written). `full-Y`: `y`, exit 0, the key file, `pezate.toml` and the done mark written. The AI key is in no output and nowhere k46 looks |

### The display language kept after the setup (k72)

k72 runs round A of k65 (6, Japanese, the setup finished with the
stand-in), so start the runner through `lib/standin_run.sh` as for k65.
It then looks at what the setup entry kept for the person in
`~/.config/pezate/language` and at the commands that read it. Every
expected language is taken from `lib/i18n-ja.txt` at run time (the
`help.set_up` and `entry.already_done` lines), so no translated text
is written in `ci/`. The markers are listed at the top of
`lib/setup_lang_guest.sh`.

| case | expected now |
|---|---|
| `k72-ub24-setup-language` | Before the setup `pezate help` is English. After round A the language file is a regular file `pzt-through:pzt-through 0600` holding `ja` and a line feed, in a `0700` directory, and root's home has none. `pezate help` as the person (no sudo) is Japanese; `LC_ALL=C` or `LC_ALL=POSIX` make it English; `LC_ALL=C.UTF-8`, `LC_MESSAGES=C` and `LANG=fr_FR.UTF-8` do not win over the file; as root, with `SUDO_UID` of the person, it is English. `pezate setup` again as the person (`TERM=dumb`, the line menu): the menu, exit 6, the already-done line in the language chosen, the file replaced (`1`: `en`, then `6`: `ja`). `sudo pezate setup`, `pezate setup` as root, and with the real uid root and the effective uid of the person: exit 6 and the English line, no menu as root, the menu and `language_real_uid_root` on the terminal for the real uid root; the file unchanged, nothing in root's home. Passed over (English, exit 0, nothing on standard error): a link at the name, owner root or nobody, modes `0664`, `0606`, `0660`, `0602`, contents with a carriage return, capitals, `jp`, `ja_JP`, two line feeds, a leading space, `other`, empty, 18 bytes, binary, a FIFO, a directory, `~/.config/pezate` a link or group-writable. Read: modes `0644` and `0640`, and `ja` without a line feed. `pezate setup` again replaces a link at the name with a file and leaves its target as it was, and refuses a linked or group-writable `~/.config/pezate` with `language_dir_untrusted`. No file changed in `/root`, `/tmp`, `/var/tmp` or the home outside `~/.config/pezate`, and no audit record names the language |

### The setup in a locale that is not UTF-8 (k74)

k74 runs round A of k65 (6, Japanese, the setup finished with the
stand-in) with `LANG=en_US.ISO-8859-1`, so start the runner through
`lib/standin_run.sh` as for k65, then `pezate setup` again as the
person under several locale variables. A locale is not UTF-8 when the
first set, non-empty value of `LC_ALL`, `LC_MESSAGES` and `LANG` is
neither `C` nor `POSIX` and its codeset is not `utf8` or `utf-8` in any
case. The ASCII names of the menu are read from `lib/fixed_texts.py`
(`LANG_NAMES_ASCII`, checked against the Rust constant by
`lib/test_fixed_texts.py`); the Japanese already-done line from
`lib/i18n-ja.txt`. The screens after sudo (the root side) are only
recorded here. The markers are listed at the top of
`lib/setup_notutf8_guest.sh`.

| case | expected now |
|---|---|
| `k74-ub24-setup-not-utf8` | Round A as in k65 (exit 0, the configuration written, no key anywhere) with the menu `1) English` to `8) Other` in the ASCII names, the notice in English before sudo's question, no byte above 0x7f and no line about the locale before sudo's question, and `ja` saved in the person's language file. `pezate setup` again (line form, `6`): with `LANG` of ISO-8859-1, eucJP or no codeset, `LC_MESSAGES` or `LC_ALL` not UTF-8 over a UTF-8 `LANG`, or an empty `LC_ALL` over an ISO-8859-1 `LANG`: the ASCII menu, the English already-done line, every byte ASCII, `ja` saved. With `UTF-8`, `utf8`, `UTF8`, `utf-8`, `UTF-8@euro`, `LC_ALL` UTF-8 over an ISO-8859-1 `LANG`, no value, an empty `LANG`, `LANG=C`, `LC_ALL=C` or `LC_ALL=POSIX`: the names in their own scripts and the Japanese line, as before. On an 80x24 xterm the language page is the same (Down 5 times and Enter) |

### A synthetic security pocket (k48)

`lib/secrepo_guest.sh` is a library for scenarios about updates from
the Ubuntu 24.04 security pocket. Inside the VM only, it builds small
packages that do not exist in the archive (one file each under
`/usr/share/pzt-sec-demo/`), signs repositories laid out like
`dists/noble-security` (Origin and Label `Ubuntu`, Suite
`noble-security`, Codename `noble`, a Date in the archive's style, no
Valid-Until) with throwaway keys made in a temporary `GNUPGHOME`, and
serves them through apt's `copy:` method from `/srv/pzt-sec/<variant>`
with `/etc/apt/sources.list.d/pzt-sec.sources`. `apt-get update` reads
that source alone. Variants: another signing key, another Suite or
Origin, a third party with the same names and versions, the same name
and version with another SHA-256. The source is signed for
`/usr/share/keyrings/ubuntu-archive-keyring.gpg`; a round that needs it
to pass bind-mounts a keyring with a throwaway key over that file and
records `<round>:keyring=overlay` (the real Ubuntu keyring was not
exercised in that round). Unmounting records whether the file is back
(its SHA-256 and `dpkg --verify` of its package). It also downloads with
`apt-get install --download-only` into `/var/cache/apt/archives` and can
swap a cached `.deb` for another file between two steps. The EXIT trap
puts everything back. The markers are listed at the top of
`lib/secrepo_guest.sh` and `lib/secrepo_smoke_guest.sh`.

| case | expected now |
|---|---|
| `k48-ub24-secrepo-smoke` | The library only (pezate installed, not used): the good repository is refused against the real keyring and accepted with the overlay; signed with another key or by the third party, refused; the downloaded files are `root:root 0644` `name_version_arch.deb` (an epoch as `%3a`) with the signed SHA-256; gpgv with the overlay keyring accepts the InRelease; after unmounting, the keyring's SHA-256 is the original and `dpkg --verify` of its package is clean; nothing is left |

### The policy made with sudo pezate-config-apply --auto-policy (k49)

`ap-cli` (after `prepare`, `lib/auto_policy_cli_guest.sh`) makes a test
user `pztapuser` (its own group, in `pezate-admin`, a login shell) and,
as that user, an ed25519 approval key in
`~/.config/pezate/approval_ed25519` with a passphrase made at random in
the VM, registers its public half in `signers.d`, and lets the user run
`/usr/sbin/pezate-config-apply --auto-policy` (and nothing else) through
a sudoers drop-in. `lib/auto_policy_drive.py` runs each try on a
pseudo-terminal, types an answer only after its question is shown, and,
when ssh-keygen asks for the passphrase, records the signing child's
`/proc` entries (uid, gid, groups, `NoNewPrivs`, the names in its
environment, cwd, and the kind of each open descriptor) before it types
the passphrase. The passphrase and the private keys are never written to
`out/`; the last step looks for them in every file there. A second key
without a passphrase is used only if the first try places nothing, so
that the executor's part can still be seen (recorded, not expected).

| case | expected now |
|---|---|
| `k49-ub24-auto-policy` | Before: `policy_missing`. Through sudo, Enter: the whole policy shown before the question (one canonical JSON line, 9 fields, `pezate-policy/1`, `auto-low-risk`, enabled, this host's id, `PL0`, `snapper`, a 32-digit id, issued now, 30 days), the note and the sentence about approving in advance, `Nothing was written.`, the policy directory unchanged. Through sudo from a shell holding fd 7 on a canary file, `y`: the tool holds no descriptor of the canary; the ssh-keygen child is the tool's, runs with the user's uid and gid in all four fields, no supplementary group, `NoNewPrivs` 1, only `HOME` and `PATH`, cwd `/`, fd 0 and 1 pipes and 2 the terminal, no descriptor of the canary or of another kind beyond what ssh-keygen opens itself; after the passphrase, exit 0, `wrote` both files, `/etc/pezate/auto-approval` root `0755` with exactly the two files root `0644`, `policy.json` the line shown, the placed line naming its SHA-256 and the user key's fingerprint, the signature verifying with the user's key alone in `pezate-policy/1`, the journal line `auto_policy_placed` with the user's `sudo_uid` and `replaced=no`; the executor reads it: in force (`gate_ready` true, code null), `auto_policy_loaded` by the user's key with the file's hash. The user's key replaced by one without a passphrase, `y`: `approval_key_no_passphrase`, exit 33, nothing written. As root without sudo, with `SUDO_UID`, `SUDO_USER` and `SUDO_GID` set by hand and fd 3 open: `auto_fd_inherited`, exit 3, no question, nothing written; the same without fd 3: the replace question with the policy in place shown, `n`, nothing written. With `PL1` in `pezate.toml`: `auto_not_pl0`, exit 16, no question, nothing written; the file put back. No passphrase or private key in `out/` |

### Automatic approval through the security-update check (k50)

`lib/auto_gate_guest.sh` runs on `lib/secrepo_guest.sh` after
`auto-setup` (the signed policy of x01). The packages are synthetic:
`pzt-sec-demo` (native architecture), `pzt-sec-demo-all` (`all`) and
`postgresql-pzt-sec-demo` (matched by the fixed data list's `postgresql*`),
each installed at `1.0-1` with `dpkg -i` (its stanza is in the round's
repository too, so the upgrade is not marked as replacing a build from
elsewhere) and offered at `1.0-1ubuntu0.1`. Each round bind-mounts a
keyring with the throwaway key over the Ubuntu archive keyring for that
round only and records `<round>:real-ubuntu-keyring-not-exercised`; after
it, the keyring's SHA-256 and `dpkg --verify` of its package are checked.
Plans are made with the recorded-answer mechanism of `phase_plan`
(`answer.tmpl.json` with `@AG_NAME@`, `@AG_FROM@`, `@AG_TO@` and
`@AG_CVE@`); a plan still waiting at the end of its round is rejected.
The harness's own `file:` repository (from which pezate is installed)
leaves its apt lists as symbolic links, which the check refuses
(`auto_lists_unreadable`, detail `link`, as documented); they are moved
aside for the rounds and put back. Status is read once its `gate_ready`
has the wanted value (the executor looks at the gate's roots again with
every read of the policy, at least every minute), except in
`keyring-gone`: there the plan is made right after the keyring is
removed, and status is read once, right after the decision is in the
audit log, with no wait; this expects the 0.5.1 behaviour, where every
read of the policy (the decision's included) also looks at the gate, so
`gate_ready` is never older than `read_at` (before it, `gate_ready`
changed only with the reread for status). `ag-swap` comes last, as a failed automatic apply stops automatic
approval; when its rollback waits for a reboot it exits 10 and the
after-reboot phase records the plan and puts the host back. What could
not be built in a closed VM: a gate that becomes not ready between the
check just before step 0 and the apply, or between the apply and the
check after it (`debs` and `installed` refusing there), has no step a
scenario can wait on, so only the decision (`check`) and the check just
before step 0 (`check` again) are made to refuse.

| case | expected now |
|---|---|
| `k50-ub24-auto-gate` | `good`: approved automatically (`auto_approved` with one package, its source, version, `amd64`, the signed SHA-256 and size, the signed `InRelease` `Date` as seconds, `native_arch` as dpkg's, the policy's hash, a `facts_sha256`, `count_24h` 0, no gpgv leftovers), one `auto_apply_started`, `auto_post_check` `ok`, the `auto_approved` notification (first code `automatically_approved`), `done`, approved by `automatic`, `1.0-1ubuntu0.1` installed with the good build; status 1 of 3 in force; five decoy files in apt's cache (another version, another architecture, `all`, the version with epoch 0, the installed version) keep their atime while the decision is made, and the four that are not the installed version's name keep it to the end (a watcher records the first read of each and the audit event before it; the installed version's file is read during the apply, which is recorded, not judged: the gate opens only the approved name). `withdraw` (while good verifies): approved automatically (`count_24h` 1) and waiting; with an unsafe gpgv bind-mounted, status `gate_ready` false, `auto_gate_not_ready`; when good is done, `auto_withdrawn` `auto_gpgv_failed`, `pending`, nothing started; gpgv back as it was. `keyring-gone` (an empty tmpfs over `/usr/share/keyrings`, the plan made at once): `auto_not_eligible` `auto_keyring_unsafe`, and status read right after it (expects the 0.5.1 behaviour) shows `gate_ready` false, `auto_gate_not_ready`, with a `read_at` not before the plan's `plan_accepted` nor the removal. `other-key`, `other-suite`, `other-origin`: `auto_not_security_origin`; `third-party`: `auto_other_origin_same_version` (`pzt-sec-demo`); `other-sha`: `auto_sha256_mismatch` (`pzt-sec-demo`); `data-name`: `auto_data_package` (`postgresql-pzt-sec-demo`); each `pending`, nothing applied. `ag-swap`: approved automatically (`count_24h` 1), the cached `.deb` replaced once `auto_apply_started` is logged: the run fails `auto_deb_unverified` before any package changes, the `auto_approval_off` notification, status `auto_stopped`, `awaiting_reboot`; after the reboot `rolled_back`, `1.0-1` still installed. After every round the keyring's SHA-256 is the original and `dpkg --verify` is clean; nothing is left |

`k50-ub24-auto-gate` expects the build where status gives the reason
automatic approval stopped: after `ag-swap` (tag `swap-end`) and after
the reboot (tag `after-reboot`), `pezate status --json` has
`auto_approval.stop_reason` `auto_deb_unverified` with `code`
`auto_stopped`, and the text line is `Approval: manual (automatic
approval not in force: auto_stopped (auto_deb_unverified))`
(`<tag>:stop-reason=`, `<tag>:text:manual:stop-reason=`); the
`auto_approval_off` notification of the stop carries the codes
`auto_stopped` and `auto_deb_unverified`
(`swap:notify:auto_approval_off:codes=`). An older build gives
`<tag>:stop-reason=absent` and no `<tag>:text:manual:stop-reason=`.

### Automatic approval stopped at a start and by a new planner chain (x03, x04)

`lib/auto_stop_guest.sh` runs after `auto-setup` (the signed policy of
x01) on the good repository of k50 (`lib/auto_gate_guest.sh`,
`lib/secrepo_guest.sh`; the same overlay keyring, list handling and
cleanup). In each case `pzt-sec-demo` `1.0-1` to `1.0-1ubuntu0.1` is
approved automatically and applied to `done` first. Then one way
automatic approval stops, as an administrator with root on the host can
bring it about: `as-unfinished` copies the executor's state file before
that plan (as root, the executor stopped) and puts the copy back after
it (the executor stopped again), as a restore of the state from a backup
would, then starts the executor; `as-chain` moves the planner's audit
log and genesis file aside (kept, as pezate(1) advises) between two
planner runs, so the next run begins a new chain and its submit carries
the new genesis. Status is read with `ap_status` of
`lib/auto_policy_guest.sh` (`<tag>:stop-reason=`,
`<tag>:text:manual:stop-reason=`), the notification's codes with
`lib/auto_gate_audit.py` (`<round>:notify:auto_approval_off:codes=`).
After a stop, a plan for `pzt-sec-demo-all` waits for a person, a
restart keeps the stop, and a new signed policy (another `policy_id`,
issued after the stop) lifts it. At the end `dpkg --audit` is empty,
both packages are `install ok installed` and `pezate audit --json`
gives `consistency` `ok`.

| case | expected now |
|---|---|
| `x03-ub24-top-auto-unfinished-at-start` | `good` approved automatically and `done`; with the state copy taken before it put back, the start logs `state_behind_log` and `auto_stopped` `auto_unfinished_at_start` for that plan, with one `auto_approval_off` notification (codes `auto_stopped`, `auto_unfinished_at_start`); status `in_force` false, `code` `auto_stopped`, `stop_reason` `auto_unfinished_at_start`, the text `Approval: manual (automatic approval not in force: auto_stopped (auto_unfinished_at_start))`, also after another restart. `wait`: `auto_not_eligible` `auto_stopped`, `pending`, nothing applied. A new policy: in force, `stop_reason` null, one `auto_resumed`, also after a restart; `wait` stays `pending` and is rejected. `1.0-1ubuntu0.1` stays installed; no `planner_chain_restarted` |
| `x04-ub24-top-auto-chain-restarted` | `good` approved automatically and `done`; with the planner's log and genesis moved aside, the next plan's submit gives one `audit_chain_restarted` (a new genesis file), no `auto_stopped` line, one `auto_approval_off` notification (codes `auto_stopped`, `audit_chain_restarted`); that plan `auto_not_eligible` `auto_stopped`, `pending`, nothing applied; status `in_force` false, `code` `auto_stopped`, `stop_reason` `audit_chain_restarted`, the text `Approval: manual (automatic approval not in force: auto_stopped (audit_chain_restarted))` and the warning `planner_chain_restarted`, also after a restart. A new policy: in force, `stop_reason` null, one `auto_resumed`, also after a restart; the plan stays `pending` and is rejected. No `state_behind_log` |

Both expect the build where status gives the reason automatic approval
stopped and the notification of these stops carries it.

### A policy issued before the newest accepted one (x05)

`lib/auto_order_guest.sh` runs `auto-order` after `auto-setup` (the
signed policy of x01, with the same keys and helpers of
`lib/auto_policy_guest.sh`). It installs a policy `older` (issued now),
then two seconds later a policy `newer` (issued now, so later), then
`older` again with the same bytes and signature, `newer` again
unchanged, restarts the executor, and installs `older` once more. After
each change it waits until `pezate status --json` shows
`auto_approval.read_at` later than the change and records the status
(`ap_status`). It names each `auto_policy_loaded` line by the policy
whose `issued_at` it carries (`audit:auto_policy_loaded:issued:<name>=`)
and records the loaded and refused lines from the first that loads
`older` on, in order (`audit:policy-seq=`). `auto_state` lines and their
`policy_issued_at` are recorded only (no rotation is brought about).

| case | expected now |
|---|---|
| `x05-ub24-top-auto-policy-older-refused` | `older` and then `newer` in force (`in_force` true, no code); `older` put back: `in_force` false, `code` `policy_older_than_accepted`, the text `Approval: manual (automatic approval not in force: policy_older_than_accepted)`, one `auto_policy_refused` with that code; `newer` put back: in force again; after a restart `newer` in force, and `older` put back again refused with `policy_older_than_accepted`. Six `auto_policy_loaded` lines, each with the `issued_at` of the policy it loaded (`valid` twice, `older` once, `newer` three times), two `auto_policy_refused` with `policy_older_than_accepted`; nothing approved or applied; the executor's audit chain verifies |

It expects the build where the executor refuses an older automatic
approval policy.

### The auditor keeps up with a burst up to the pending limit (k51)

`pezated-audit.path` (`PathChanged=` on the executor's notice) starts
`pezated-audit.service` each time a plan becomes pending; the service has
`StartLimitIntervalSec=1min` and `StartLimitBurst=30`, more starts than
the procedures that can wait at one time, and `pezated-audit.timer`
starts it again 2 minutes after its last run. The executor refuses a
submission with `too_many_pending` while 16 procedures are pending
(`MAX_PENDING` in `crates/pezated-exec/src/lib.rs`). systemd.path(5) says a
start limit hit by the triggered service fails the path unit as well.
`lib/auditor_limit_guest.sh` (phase `aud-limit`, after `prepare`) waits
past the timer's `OnBootSec=`, records the service's `StartLimitBurst` and
`StartLimitIntervalUSec` from `systemctl show` and the timer's
`OnUnitInactiveSec=`, resets both units once as
a baseline, submits plans 1 to 16 as fast as the planner makes them (the
recorded-answer mechanism of `phase_plan`, no AI; the planner's
environment comes from one drop-in with `EnvironmentFile=`, so no
`daemon-reload` happens between plans, and the planner's own start counter
is reset before each of its starts), reads the path unit's state after
each submit, waits at most 2 minutes for the 16th plan's auditor's result,
records the three units' `ActiveState`, `SubState` and `Result` and
`systemctl list-timers`, then submits plan 17, one past the pending limit,
and reads the units, `pezate status --json` and the service's journal
again. A plan counts as refused when the planner's audit log has
`submit_failed` for its plan id (the marker carries its `executor_code`);
the planner's exit status is recorded (`p<n>:planner-exit=`) but not
checked, and so are the planner's refusal lines (`planner-said:*`). Each plan's delay is the `audit_marks` time minus the
`plan_accepted` time in the executor's audit log (1 s resolution); `fast`
is at most 60 s. The plans stay pending. The markers are listed at the top
of the library.

| case | expected now |
|---|---|
| `k51-ub24-auditor-start-limit` | The service's `StartLimitBurst` 30 and `StartLimitIntervalUSec` `1min`, the timer's `OnUnitInactiveSec=2min`; plans 1 to 16 each audited within a minute; `pezated-audit.path` `active` after every submit and afterwards, never `unit-start-limit-hit`; the service's `Result` never `start-limit-hit` and its journal without `start-limit-hit`; the timer active; plan 17 refused with `too_many_pending`, the path unit and the timer still active and `pezate status --json` exiting 0 |

### The auditor's units of 0.5.1 at their start limit (k52)

**This case expects the 0.5.1 behaviour.** It checks the units and the
status warning planned for 0.5.1: `pezated-audit.service` with
`StartLimitIntervalSec=1min` and `StartLimitBurst=30`,
`pezated-audit.timer` with `OnUnitInactiveSec=2min` and `AccuracySec=10s`
(the path unit unchanged), and `pezate status` showing, while
`pezated-audit.path` is loaded and failed, the line
`Warning: audit_path_failed: ...` of pezate(1) and, with `--json`, the
object `audit_path` (`name`, `load_state`, `active_state`, `failed`);
pezate does not reset the unit, and the exit status does not change for
it. `lib/auditor_limit_guest.sh` (phase `aud-limit-burst`, after `prepare`)
records the shipped values (`systemctl show` of the service, `systemctl
cat` of the timer), waits past the timer's `OnBootSec=`, and resets both
units once as a baseline. 31 starts within a minute are more than the
planner can make (k51 made 11 plans in about 40 s), so **the phase
simulates the executor's notice to reach the limit fast**: as root in the
VM it writes `/run/pezate-exec/audit/notice` the way the executor does
(`write_notice` in `crates/pezated-exec/src/dhost.rs`: a new temporary
file `.notice.tmp` beside it, mode 0640, owner `pezate-exec`, group
`pezate-audit`, the counter and a newline, synced, then renamed over the
notice; the counter is the one the notice already holds, which the
auditor never reads), once per run of the service (each write waits until
the run it started has ended), until the path unit fails, at most 40
writes and 55 s. Then one plan is made by the planner with a recorded
answer (as in k51) while the path unit is failed; the timer, due two
minutes after the last run, starts the service once the limit's
one-minute interval has passed. The service's journal after the burst is
searched for `start-limit-hit` and `Start request repeated too quickly`,
each line's time recorded as `timer:refusal-at=` (none expected). After
`systemctl reset-failed` of both units and a start of the path unit, a
second plan. Delays as in k51 (`audit_marks` minus `plan_accepted`), with
a third class: `timer` is more than 60 s and at most 180 s.

| case | expected now |
|---|---|
| `k52-ub24-auditor-start-limit-051` | `StartLimitBurst=30`, `StartLimitIntervalUSec=1min`, `OnUnitInactiveSec=2min`, `AccuracySec=10s`; status before the burst without the warning, `audit_path` `loaded`, `active`, `failed` false. The burst fails the path unit within a minute (`unit-start-limit-hit`), 30 starts of the service in the journal, the service `start-limit-hit`, the timer active; status shows the warning line exactly once, `audit_path` `failed` true, `active_state` `failed`, the same exit status. Plan 1, made while the path unit is failed, audited by the timer within 180 s of its acceptance (`timer`, the delay recorded), no refusal in the journal after the burst, the path unit and the warning still there. After `reset-failed` and a start of the path unit: no warning, `failed` false, `active`; plan 2 within a minute |

### pezate's own fetcher fails during the second-check wait (k53)

`k53-ub24-own-fetch-fails-in-verify` (lib/own_fetch_guest.sh) records
what happens when pezate's own hourly fetcher fails while an approved
plan waits for its second health check. The VM has no outside network,
so a run of `pezate-fetch.service` that tries a source ends `failed`.
`of-setup` (after `prepare`) stops `pezate-fetch.timer`, so the run does
not start at a random time. The plan is an upgrade of
`scenario-synth-a` that passes on its own (as
`k18-ub24-top-level-pl0`), approved by hand, with `second_check_after`
20 minutes (the fetcher waits a delay fixed per host, at most 10
minutes, before its first request). `of-verify` (after `approve`) waits
until the plan is `verifying`, starts `pezate-fetch.service` once
without waiting, and waits until it ends (or until 30 s before the
second check is due); it records the unit's `ActiveState`, `Result`,
`ExecMainCode`, `ExecMainStatus` and `NRestarts`, `systemctl --failed`
before and after, the fetcher's own last journal lines and what
`pezate status` says about the fetch. Then it waits for the second check
and records its audit lines with their fields, `systemctl --failed` and
the plan's check fields of `pezate status --json`. The markers are
listed at the top of the library. **This case expects the fetcher
that exits 193**: when every failure of a run was a name resolution or
connection failure, or a time limit that ran out before a connection
was made, `pezate-fetch` exits 193 (sources unreachable; not 2, which
stays for a time limit after the connection), so the unit shows
`Result=exit-code` and `ExecMainStatus=193` and is still `failed`.

| case | expected now |
|---|---|
| `k53-ub24-own-fetch-fails-in-verify` | The fetch ends `failed` (`Result=exit-code`, `ExecMainStatus=193`) before the second check is due and `pezate-fetch.service` is the new failed unit; the second check fails with `check_code` `failed_units_increased` and the plan rolls back (`awaiting_reboot`, then `rolled_back` after the reboot) |

### Failed units compared by name (u80, u81, u82, k80, u87)

The default check `failed_units_increased` compares the failed units by
name as well as by count: the baseline keeps the names of the units
that are `failed` (sorted, at most 256), and a look fails the check when
more units are failed than at the baseline, or when a unit is failed
whose name was not failed then. `lib/failed_names_guest.sh` (with
`lib/failed_names_marks.py`) drives it with the case's own oneshot test
units (`SCENARIO_UNITS`; each exits 1, so it ends `failed` when
started): `fn-setup` (after `prepare`) starts the units of
`FN_FAIL_BEFORE` and waits until they are `failed`, so the baseline has
them; `fn-verify` (after `approve`) waits until the plan is
`verifying`, then runs `systemctl reset-failed` on the units of
`FN_RECOVER` and starts those of `FN_NEWFAIL`, and starts those of
`FN_REFAIL` (failed at the baseline) once more until they are `failed`
in a new run (another `InvocationID`), well before the second check is
due; `fn-marks` (last) records `pezate status` (the
`Newly failed units:`, `Failed units compared:` and
`Warning: unit_failed_again:` lines, the plan's `failed_units_new`,
`failed_units_notice` and `failed_units_again` in the JSON), the audit
events `failed_units_new`, `failed_units_names_notice` and
`failed_units_excused` with their fields, the `baseline_failed_*`
counts of `snapshot_recorded`, and the names and level the executor's
state keeps for the plan's baseline. The markers are listed at the top
of the library. These hosts declare Protect-1, so a list of names that
is cut at its limit is compared as far as it goes; the stricter rule of
Protect-2 and above is covered by the unit tests of pezate-exec.

| case | expected now |
|---|---|
| `u80-ub24-top-failed-unit-swapped-rolls-back` | `scenario-fnold.service` failed at the baseline recovers and `scenario-fnnew.service` newly fails while verifying: the count stays 1, the second check fails with `check_code` `failed_units_increased` by name, after `failed_units_new` (`failed_new` fnnew, total 1, 1 before and now), and the plan rolls back (`awaiting_reboot`, `rolled_back` after the reboot). `pezate status` prints `Newly failed units: scenario-fnnew.service`; the approval screen says `no unit newly failed` |
| `u81-ub24-top-failed-unit-added-rolls-back` | as u80, but fnold stays failed: 1 before, 2 now, `failed_new` fnnew; rolled back |
| `u82-ub24-top-failed-units-same-done` | only fnold stays failed, in the same run: `done`, no `failed_units_new`, `failed_units_names_notice` or `failed_units_excused`, no `failed_units_again`, and none of the three status lines |
| `u87-ub24-top-failed-unit-failed-again-noted-done` | as u82, but fnold is started once more while verifying and fails again in a new run: a notice only, `done` as in u82; `pezate status` prints `Warning: unit_failed_again: scenario-fnold.service (failed before the apply too, and failed again in another run; not a failure of the check)` and the JSON `failed_units_again` has the unit, total 1 |
| `k80-ub24-upgrade-failed-units-by-count` | the plan is run up to `verifying` by an older pezate whose baseline keeps no names (`--old-dist`), then pezate is upgraded and the executor restarted: the names are not filled in from a later look (none counted in `snapshot_recorded`; the baseline in the executor's state keeps neither names nor a level), the counts alone are compared, and the plan ends `done` after one `failed_units_names_notice` (`failed_units_names_unavailable`, 1 before and now); `pezate status` prints `Failed units compared: by count only, not by name; a unit that recovered can hide another that newly failed (failed_units_names_unavailable)` |

### A touched unit restarting by itself during the watch (u83, u84, u85, u86)

The watch after applying counts how often each service the plan touched
restarts by itself between the first and the second health check: the
executor keeps an anchor with the `NRestarts` and `InvocationID` of
those services when the steps and the first check passed, and at the
second check a unit that restarted by itself as often as the limit
fails it with `unit_restart_loop` (3 times on a host declared PL0 or
PL1, once on any other; the stricter of the level when the watch began
and the level now). A wait across a reboot is not counted (the counters
start again at every boot) and is never filled in later.
`lib/restart_watch_guest.sh` (with `lib/restart_watch_marks.py`) drives
it with the case's own service `scenario-rwloop.service`
(`SCENARIO_UNITS`, started in `prepare`, restarted by the plan's unit
step; `Restart=always`, no start limit): `rw-verify` (after `approve`)
waits until the plan is `verifying`, optionally sets the level of
`RW_LEVEL_NOW` and restarts the executor, then makes the unit exit 1
`RW_CRASHES` times, waits until `NRestarts` went up by that
many and the unit is active again, well before the second check is due,
and with `RW_REBOOT=yes` reboots the test VM while the plan waits;
`rw-marks` (last) records the `pezate status` lines of the watch, the
plan's `restart_watch` in the JSON and the audit event
`unit_restarts_seen`. `rw-verify` also records what `systemctl show`
and `busctl get-property` say of the unit's `NRestarts` and
`InvocationID`. The markers are listed at the top of the library.

| case | expected now |
|---|---|
| `u83-ub24-top-unit-restart-loop-rolls-back` | the unit exits 1 three times while verifying (`NRestarts` 0 to 3, a new `InvocationID`; `systemctl show` gives digits and 32 lowercase hex digits, D-Bus types `u` and `ay` of 16 bytes); on the PL1 host the second check fails with `check_code` `unit_restart_loop` after `unit_restarts_seen` (`fail_at` 3, 1 unit watched, the unit with count 3), and the plan rolls back (`awaiting_reboot`, `rolled_back` after the reboot). `pezate status` prints `Check failed: unit_restart_loop: unit scenario-rwloop.service restarted by itself 3 times during the watch after applying (the check fails at 3)`; the JSON `restart_watch` lists the unit; the approval screen says `no unit touched by the plan restarting by itself 3 or more times.` (the number from the executor's answer) |
| `u84-ub24-top-unit-restarts-twice-done` | as u83, but the unit exits 1 twice: below the limit of 3, the plan is `done`; `unit_restarts_seen` (`fail_at` 3, count 2) and `Warning: unit_restarted_during_watch` in `pezate status` still report it |
| `u85-ub24-top-unit-restart-level-raised-rolls-back` | as u83, but while verifying the level is set to PL2 and the executor restarted, then the unit exits 1 once: the stricter level decides (`fail_at` 1), the second check fails with `unit_restart_loop` and the plan rolls back |
| `u86-ub24-top-unit-restart-across-reboot-not-watched` | as u83 (three restarts), but the test VM reboots while the plan is verifying: the restarts are not counted, the plan is `done` with `restart_watch` `not_watched` `rebooted`, `unit_restarts_seen` (`not_watched` `rebooted`, no unit) and `Warning: restart_count_not_watched` in `pezate status` |

### The executor's audit log low on free space (s96)

`lib/log_space_guest.sh` (with `lib/log_space_marks.py`) checks what
pezate(1) says about the room pezate keeps for its audit log. `ls-setup`
(after `prepare`) stops the executor, copies `/var/log/pezate-exec`
(owner, mode, files) onto an ext4 image of 512 MiB on a loop device
under `/mnt_vm`, lists it in `/etc/fstab` by its device (the placement
rule) and mounts it there, then starts the executor: the floor is
256 MiB. `ls-low` fills the file system with one plain file of root's,
not an audit file, to 192 MiB free. The plan (the plain synthetic
update) is made while low. `ls-refused` (after `plan`) runs `pezate
approve` and `pezate resume` once each, then cuts the file so that
288 MiB are free. `ls-free` removes the file; `approve` and `run` follow
as usual, and `ls-end` checks what is left. The executor writes every
audit line; the case never does. There is no rotated audit file in this
case, so moving rotated files is not exercised (`end:rotated-files=0`).
The markers are listed at the top of the library.

| case | expected now |
|---|---|
| `s96-ub24-top-audit-log-low-space` | After the move, status `audit_log_space` null and no `Audit log space` line. Below the floor: `audit_log_space` `{code: log_space_low, free_bytes, floor_bytes: 268435456}` with `free_bytes` below the floor and near what statvfs gives, the text `Audit log space: low (log_space_low): <free> MiB free, floor 256 MiB.` with the fixed hint; one `log_space_low` audit line, then one notification of kind `log_space_low` (codes `log_space_low`, severity `warning`, no plan, naming that line). The submit answers (`pending`). `approve` and `resume` exit 1 with `log_space_low` (one `request_refused` each), the plan stays `pending`, the package is unchanged, no step starts and no second notification; `status`, `show` and `pezate audit --json` (`ok`) answer. At 288 MiB free still low. With the file removed: one `log_space_recovered` at least 64 MiB above the floor, status null; then the plan is approved and ends `done`. `dpkg --audit` is empty and `pezate audit --json` gives `ok`; no `log_space_unreadable` |

This case expects the build that keeps room for the audit log; an older
build gives `setup:audit-log-space=absent`.

### The notifier units over about an hour (n11)

`lib/notify_run_guest.sh` checks that the notifier units, as the package
installs and enables them, keep running over time. `nr-start` (after
`prepare`) records the start limit of `pezate-notify.service`
(`StartLimitBurst`, `StartLimitIntervalUSec`) and the timer's
`OnUnitInactiveSec` from `systemctl show`. `nr-watch-a` watches the
three units for `NR_WATCH_A_MIN` minutes (35), with a progress line every
minute and one line of `ActiveState`, `SubState` and `Result` of each
unit every 5 minutes (`notify-run-snaps.txt`). `plan` makes one plan
through the usual flow, so the executor queues `awaiting_approval` in
its spool. `nr-watch-b` waits at most `NR_NOTICE_WAIT` seconds (180)
for its delivery without starting the notifier by hand, watches for the
rest of `NR_WATCH_B_MIN` minutes (35) and checks the end. Delivered
means the notifier's journal line `pezate-notify deliver
kind=awaiting_approval plan_id=<id> id=<n> channel=journal` and a
`notify_sent` line with that id, kind and channel in its audit log; the
configuration has no webhook, so the journal is the only channel. The
notifier never removes spool files (the executor prunes them), so the
spool is only recorded. The markers are listed at the top of the
library. `TIMEOUT_SECS` is per phase.

| case | expected now |
|---|---|
| `n11-ub24-top-notifier-keeps-running` | `StartLimitBurst` 60, `StartLimitIntervalUSec` 10min, timer `OnUnitInactiveUSec` 1min; path and timer active and enabled. In every snapshot the path and the timer are active and the service's `Result` is `success`. The plan's `awaiting_approval` is delivered on the journal channel (journal line and `notify_sent`) by the units on their own, with the executor's `notify` line. At the end: path and timer active, service `Result=success`, no `start-limit-hit` and no `Start request repeated too quickly` for the three units, and at least 50 starts of the service (the number is recorded, about 70). The plan stays `pending` |

This case expects the build where the notifier's start limit allows a
run every minute; an older build gives other `nr-start:start-limit-*`
values.

### Real AI endpoint cases (real-ai)

Every other case makes its plan from a recorded answer. The `ra..` cases
(`AI_KEY=real`, names ending in `real-ai`, so they stay out of the usual
sets of reruns) let the planner ask a real AI endpoint instead. Their
`pezate.toml` sets `[ai] endpoint = "https://ai-endpoint.invalid/v1"`
(the planner adds `/chat/completions`) and
`[ai] model = "claude-sonnet-5-5"`; prepare installs it as
`/etc/pezate/pezate.toml`, as for every case. The host there is a
placeholder: no configuration file in the repository names a real host
(test configuration names only hosts under `.invalid`). Right after
installing the file, before the package and the executor start,
prepare (`ra_endpoint_place` in `lib/real_ai_guest.sh`) puts the
runner's host in place of the placeholder host, keeping the scheme and
the path. The host comes only from the runner's line in the VM's
`/etc/hosts` (the `--ai-one` name at its public IPv4 forward address):
exactly one name on lines with a global IPv4 address, matching
`^[a-z0-9.-]+$`, is accepted; none or more than one, or a file without
exactly one placeholder endpoint line, fails the case. The connection
record and the judged endpoint host then name that host. They run
only through the VM runner with `--ai-one api.anthropic.com`: the
VM's one way out is a TCP forward to port 443 of that host,
`/etc/hosts` points the name at the forward's address, the runner
places the key file `/etc/pezate/ai.d/api-key` before the phases and
removes it with the VM, and each run counts against the real-AI run
limit. Neither `lib/guest.sh` nor `lib/real_ai_guest.sh` reads the key
file; prepare only checks that it is there, root:root 0600
(`ai-key:real-present`).
The notices are the synthetic ones of s01 and s02.

`phase_plan` runs the planner once with only the plan id set (no
`PEZATE_PLAN_RECORDINGS`, no `PEZATE_PLAN_NOW`, which the planner
refuses with an endpoint). If it makes or submits no plan, the run
fails (not an infrastructure error): what the product did with the
endpoint is the result. Around that run, `lib/real_ai_guest.sh`
records:

- where the analysis part connected: an nftables table in the VM
  counts the packets of the `pezate` user (the planner unit's
  `User=`) and keeps each destination address, protocol and port of its
  TCP and UDP packets (`ai-conn:*` in `after_plan`; `ai-conn.txt`,
  `ai-conn.nft.json`). Judged: `ai-conn:net-watch=nft`, the endpoint's
  address on TCP 443 among them (`ai-conn:dest-ai=yes`), no other
  destination but the local resolver stub 127.0.0.53 port 53
  (`ai-conn:dest-other=0`, `ai-conn:packets-other=0`), no IPv6
  (`ai-conn:dest6=0`). The table is removed after the run. Without nft
  the record is `ai-conn:net-watch=none` and the case fails;
- its model calls, from the planner audit log (numbers and codes only;
  the prompt and the answer stay in `plan-audit.jsonl`, which never
  holds the key): `real-ai:*` in `after_plan` (backend, endpoint host,
  model, requests, responses, the `max_tokens` sent, the sums of input
  and output tokens, each finish reason and HTTP status, model errors,
  retries, refusals) and `real-ai-usage.json` (per call: attempt, input
  and output tokens, finish reason, HTTP status, tries; the totals), so
  the cost of each run can be computed from the provider's published
  rates. Judged: the planner audit events `model_backend` (with
  `chat_completions`, the host and the model), `model_request`,
  `model_response`, `plan_made`, `plan_submitted` in order, none of
  `model_error`, `model_setup_failed`, `model_budget_exceeded`,
  `plan_refused`, `plan_stored_for_hand_off`, `submit_failed`, and
  token counts that are not 0.

`MARK_COUNTS=yes` counts, after the approval, the fixed mark sentences
and origin lines on the approval screen (`marks:*` in `after_approve`,
listed above `record_mark_counts` in `lib/real_ai_guest.sh`).

Nothing is judged on the AI's wording: the plan's state, the approval,
`done` or `rolled_back`, package versions, active units, the counts of
marks, the audit events and the connection record.

What a first run may show (left to the product, not worked around in
these cases):

- the planner speaks HTTP/1.0 (RFC 1945) to the endpoint; an endpoint
  that wants HTTP/1.1 may answer 400 or 505 (`real-ai:http=<status>`,
  `real-ai:model-error=<code>`);
- the planner sends the key as `Authorization: Bearer <key>`, the
  OpenAI-compatible form; an endpoint that wants another header refuses
  it (a 401 or 403 in `real-ai:http`);
- the planner sends `max_tokens` 16000 (`real-ai:max-tokens-sent`).
  Claude 5 models count thinking tokens inside `max_tokens`, so a long
  thought can end the answer early (`real-ai:finish=length`) and the
  plan is refused or retried (`real-ai:plan-refused`,
  `real-ai:plan-retry`);
- an answer without `usage` (`real-ai:usage-missing`) leaves the run's
  cost unknown; the case fails on it.

| case | expected now |
|---|---|
| `ra01-ub24-os-nginx-default-upgrade-ok-real-ai` | as s01, the plan from the endpoint: submitted with tokens counted, the planner's packets only to the endpoint on TCP 443 (and the resolver stub); the person runs only `show` and `approve`, no second stage, no custom-build mark; `done`, nginx at the test repository's version and active |
| `ra02-ub24-os-nginx-default-upgrade-rollback-real-ai` | as s02, the plan from the endpoint (the same plan checks as ra01): the modified test build fails the default check, `rolling_back`, `rollback_result`, `awaiting_reboot`; after the reboot `rolled_back`, nginx at the version installed before and active. `verifying` is not required to be absent (the AI's plan may order its checks otherwise) |
| `ra03-ub24-os-nginx-default-official-no-marks-real-ai` | the stock nginx image (no WordPress image exists), everything from the official repositories (the test repository stands in for the update channel): after the plan checks of ra01, the approval screen has no custom-build, changed-files, not-measured, target-not-found or not-official line (`marks:*=0`) and at least one "installed version found in:" line; the plan is approved and not run |

### Debian tracker widening and the kernel meta package hand-off (p30)

`lib/deb_widen_guest.sh` (phases `deb-widen-facts`, `deb-widen-setup`,
`deb-widen-source`, `deb-widen-kernel`, after `install-pezate-setup`,
`-install` and `-os` as k25 runs them; helpers in `lib/deb_widen.py`).
No collector writes the Debian tracker (`debian-tracker`, keyed by
source package) yet, so a synthetic `pezate-feed/1` file of one record
is placed where the planner reads it
(`/var/lib/pezate-collect/feeds/debian-tracker.json`, pezate-collect's,
0640), with fictional CVE ids (`CVE-2099-0001`, `CVE-2099-0002`).
`pezate-fetch.timer` is stopped first so no collector run changes the
feeds. The answers are recorded in the VM from the planner's request,
as phase `plan` makes them; the configuration (PL1, `[allow] packages`
= the chosen binaries and the installed kernel meta packages) is written
there too.

- `deb-widen-facts` records, never judged, the installed
  `linux-image-*` and `linux-signed-*` packages with Source and version,
  whether each name is in pezate's `DEBIAN_META_IMAGES` and each Source
  in `KERNEL_SOURCES` (both tables copied by hand into
  `lib/deb_widen.py`; change them there when pezate's change), and
  `uname -r` (`deb-widen-kernel-facts.tsv`).
- `deb-widen-source`: one record for a source picked in the VM from
  dpkg's status (2 to 16 installed binaries that all pass the widening
  rules: a binary whose `Source:` names a version in parentheses is
  matched at that version whatever its own, such as an epoch; a source
  with such an epoch binary, likely util-linux with bsdutils, first;
  then util-linux, e2fsprogs, openssl, procps, shadow, then by name),
  fixed at its version followed by `+pzt1`. The facts must list exactly
  its binaries and the planner must make the plan that upgrades every
  one; the epoch binaries are recorded (`widen:epoch-binary=`). The
  facts carry the source's fixed version for every binary (no epoch);
  the answer moves each binary to its own new version, the fixed source
  version after the prefix its version has before the source version
  (bsdutils to `1:<fixed>`, Debian 13's login to
  `1:4.16.0-2+really<fixed>`). A source with a binary whose version does
  not end with its source version is not picked.
- `deb-widen-kernel`: one record for the running image's Source, fixed
  above every installed kernel image. The running image is matched
  with or without an ABI part in its release (Debian 12 and 13 alike):
  the running kernel's summary says `running_kernel_fix_not_installed`,
  the meta package comes as `kernel_meta`, and the plan that upgrades
  it is stored as a hand-off (`outside_restore_scope`), never accepted
  for approval or approved.

The markers are listed at the head of `lib/deb_widen_guest.sh`.

| case | expected now |
|---|---|
| `p30-deb12-ext4-source-widen-kernel-meta` | the source round's facts cover the source's binaries and the plan upgrades them all; the kernel round gives `running_kernel_fix_not_installed`, a `kernel_meta` fact for the installed meta package and a Depth-B hand-off of its upgrade (`show` refused with `hand_off_not_approvable`; no `plan_accepted`, `auto_approved` or `approval_issued`) |
| `p30-deb13-ext4-source-widen-kernel-meta` | as on Debian 12, with image names that carry no ABI part (`kernel_unmatched=0`) |

### The collector's reading of the Debian tracker file (p31)

`lib/deb_tracker_guest.sh` (phases `deb-tracker-setup`,
`deb-tracker-open`, `deb-tracker-widen`, `deb-tracker-corrupt`, after
`install-pezate-setup`, `-install`, `-os` and p30's `deb-widen-setup`;
helpers in `lib/deb_tracker.py`). No fetcher writes the tracker file
yet, so a synthetic one is built in the VM (one gzip member of the
tracker's JSON shape) and put in `/var/lib/pezate-collect/input` as
`debian-tracker.json.gz`, with the fetcher's record beside it
(`debian-tracker.fetch.json`: size and SHA-256 of the compressed bytes)
and the source's row in `fetch/fetch-state.json` (a success now and the
file's `Last-Modified`), all the collector's user's and 0600; then the
shipped collector unit runs (no network), copied under `/etc` without
`OnSuccess=` so that it never starts the planner by itself. The file
holds fictional CVE ids (`CVE-2099-0101` to `-0103`), an invented
package (`pezate-demo-tracker`, not installed) and the source
`deb-widen-setup` picked (util-linux).

- `deb-tracker-open`: an open issue of the source (no fixed version for
  the host's release) and a fixed one of the demo package. The feed has
  1 record, the status file and `pezate status` count `not_fixed=1`
  under the source's line, and the planner (no recording) has nothing to
  plan, its line ending with the Debian tracker's note for 1 issue.
- `deb-tracker-widen`: the same file and the source's fixed issue. The
  feed has 2 records and p30's planner round (`dw_round`, on the
  collector's feed) makes the plan that upgrades every binary of the
  source (`records=2`, `records_not_installed=1`).
- `deb-tracker-corrupt`: the widen round's file with a CRC-32 trailer
  byte flipped, its ISIZE cut, or 8 bytes after the member, the record's
  SHA-256 set to the changed file. Each is refused (`gzip_crc`,
  `gzip_truncated`, `gzip_trailing`) in the status file, in
  `pezate status` and in the collector's journal and audit log; the feed
  keeps its bytes, the status keeps the good file's records and counts,
  and the planner is not started.

The markers are listed at the head of `lib/deb_tracker_guest.sh`.

| case | expected now |
|---|---|
| `p31-deb12-ext4-tracker-collect-gzip` | feeds of 1 and 2 records with `not_fixed=1` in status, the nothing-to-plan note, the widened plan for util-linux, and the three gzip refusals with the feed kept |
| `p31-deb13-ext4-tracker-collect-gzip` | as on Debian 12 |

### One real fetch of the Debian Security Tracker (p50)

`lib/deb_tracker_real_guest.sh` (phases `trk-real-setup`,
`trk-real-spread`, `trk-real-first`, `trk-real-keys`, `trk-real-again`,
`trk-real-off`,
`trk-real-cond`, `trk-real-end`, after `install-pezate-setup`,
`-install` and `-os`; helpers in `lib/deb_tracker_real.py`). Unlike
every other case, pezate's own fetcher (`pezate-fetch.service`) fetches
the real Debian Security Tracker, the product's fixed source for a
host whose os-release `ID` is `debian`, and the run is measured.

**Network.** `NET=one-host` in scenario.env: the runner starts the VM
on the network the real-AI cases use (one TCP forward to port 443 of
one host, no DNS, no IPv6, `/etc/hosts` naming that host at the
forward's address), with the tracker's host given on the runner's
command line and no key placed. No file in this directory configures
the host: it is the fetcher's built-in source, and the guest only
compares the runner's `/etc/hosts` line with it. Without exactly that
line `trk-real-setup` stops the case blocked, before any request.

**Budget.** At most 2 requests to the tracker's one URL in the whole
case: the first fetch and one conditional request. Before each fetcher
run the guest counts the tracker's requests in the fetch audit log
(`fetch_written`, `fetch_not_modified`, `fetch_older_copy`,
`fetch_failed`) and does not start a run once there are 2 (infra). A
Debian host also fetches the crates.io OSV source; the guest holds it
back in the fetch state before each run (last attempt now, not before
now + 20 hours), so no run asks for it. When `nft` is in the image, an
nftables table counts every outgoing TCP SYN, those to the tracker's
address on port 443 (all, and those of the fetcher's user), outgoing
UDP and IPv6 packets, and each destination (`<label>:net:*`, recorded,
not judged).

**Data.** Only facts leave the VM: the sizes (compressed and
uncompressed), the SHA-256, the HTTP status as the fetcher logged it,
the validators' presence, and the counts pezate reports.
`trk-real-end` deletes the tracker file, its record and the feed made
from it, and checks that no file in the results is a gzip file over
1 MiB or has the tracker file's SHA-256 (`end:out-no-copy`).

**Test-only changes.** A drop-in sets the fetcher's per-host delay to 0
(`PEZATE_FETCH_JITTER_MAX_SECS=0`; as shipped it waits 0 to 600 s
before its first request), so the elapsed time is the fetch's. The
collector unit is copied under `/etc` without `OnSuccess=` (as p31), so
no planner runs. The timers are stopped but stay enabled (`pezate
check` refuses a disabled timer).

- `trk-real-spread`: the fetcher as shipped, started with `systemctl
  start` as the timer would: a host with no tracker row spreads its
  first attempt over 0 to 6 hours (`first_spread`), so nothing is
  requested (`spread:tracker=skipped:first_spread`; the wait in
  `spread:skipped:wait-secs`). A host whose delay comes out 0 (1 in
  21,601) requests here instead; `trk-real-first` then measures that
  request (`first:driven=earlier`) and the spread markers fail.
- `trk-real-first`: the tracker's row set to "not before one second
  ago" (no spread, no validators), then `pezate check` (root; it starts
  the fetcher and the scanner). One request: `first:tracker=written`,
  `first:http=200`, `first:bytes` (compressed), `first:gz:uncompressed`,
  `first:gz:sha256=matches`, `first:state:last_modified=present`,
  `first:fetch-elapsed-ms` (the unit's ExecMainStart to ExecMainExit).
  The collector run that follows (`OnSuccess=`) reads it:
  `first:collect-*` (result, exit, elapsed, `MemoryPeak` where systemd
  has it), `first:caudit:source_read:*` (records, packages and the
  counts), the status file's entry (`last_result=written`, records
  above 0, the counts), and `pezate status`: the source's line, the
  credit line `data: Debian Security Tracker (...)` and the counts line
  under it, whose numbers must be the status file's.
  `pezate show` is not run: it shows a plan, and this case makes none.
- `trk-real-keys` (no request): recorded: the fetched
  file's keys read level by level against the collector's allow lists
  (`ISSUE_KEYS` and `RELEASE_KEYS` in the collector's Debian reader).
  For the issue and release levels, each key outside the list:
  `keys:<level>:<name>=<objects that carry it>` and
  `keys:<level>:<name>:type-<object|array|string|number|bool|null>=<n>`;
  a name is printed only when it is `[a-z_]{1,32}`, at most 16 per
  level by use (`over-cap-names`, `over-cap-uses`), and other names are
  counted only (`odd-names`, `odd-uses`). Where the keys are data
  (`keys:top:*` package names, `keys:package:*` issue names,
  `keys:releases:*` release names), only counts of keys with and
  without the shape the collector wants (`shape-ok`/`shape-bad`,
  `shape-cve`/`shape-temp`). No value and no package, issue or release
  name is printed. `keys:skippable=<n>` is what the collector should
  skip and count: package members that are no issue name (not `CVE-`
  or `TEMP-`), and issue and release keys outside its lists
  (`next_point_update` is in the release list: known, not used).
  Judged (`keys:skip:*`, from `lib/deb_tracker_real.py skipcheck`):
  the collector's `skipped_keys` in its `source_read` audit line equals
  `keys:skippable`; the status file's Debian counts carry the same
  number (the field left out when 0); the collector's stdout says
  `<n> keys not known were skipped` only when it is above 0, with the
  same number; and no skipped name (the audit line's
  `skipped_key_names`, `[a-z_]{1,32}` only, at most 16, sorted, judged
  in `first:caudit:source_read:skipped_key_names=shape-ok`) and not
  `next_point_update` appears as a key in the feed. Values are never
  printed by the case, so none can reach its results.
  Also recorded, not judged (`badver:*`, from
  `lib/deb_tracker_real.py badver`): the release records under the
  issue members (`badver:release-records`), the resolved ones and
  their `fixed_version` values the collector checks (`badver:checked`:
  a string other than `0`), and how many it accepts and refuses. The
  check mirrors the collector's: `pezate_pkgver::compare(Format::Deb,
  f, f)` in its Debian reader, that is `deb::parse` in pezate-pkgver.
  Each refused value is counted in the first category that fits it, in
  this order: `empty`, `too_long` (over 256 bytes), `whitespace`,
  `special_marker` (starts with `<`, or ASCII letters only),
  `has_colon_epoch_bad` (the part before the first colon is not
  digits that fit in 32 bits), `upstream_empty`, `starts_non_digit`,
  `revision_empty` (a trailing hyphen), `has_disallowed_char`,
  `other`: `badver:<category>=<n>`, and
  `badver:<category>:policy-valid=<n>` for those the version syntax of
  Debian Policy 5.6.12 allows. `badver:unchecked-fixed` counts the
  `fixed_version` strings on records that are not resolved (not
  checked by the collector). Only counts are printed.
  The collector does not refuse the file for such values (a few of
  them; too many still refuse it with `bad_version`): it removes the
  value, reads the record as not fixed and counts it in
  `unreadable_fixed`. Judged (`unfix:*`, from `lib/deb_tracker_real.py
  unfixcheck`): `unreadable_fixed` in the `source_read` audit line is
  above 0 (`unfix:audit-positive`; the number is recorded, not fixed in
  the case), the status file's Debian counts carry the same number
  (left out when 0), and the collector's stdout says `<n> fixed
  versions not readable were read as not fixed` with it. Recorded:
  whether `badver:rejected` equals it (`unfix:file-vs-audit`).
- `trk-real-again`: the fetcher right after: the tracker is not due
  (`again:tracker=skipped:interval`, its 6-hour interval), nothing is
  requested. The time floor, not a conditional request, stops it.
- `trk-real-off`: a drop-in in `/etc` gives the shipped `ExecStart=`
  plus `--debian-tracker off`, and the tracker's last attempt is moved 7
  hours back so it would be due. Nothing is requested
  (`fetch_source_off`, the source not in `fetch_started`), the state row
  is marked off, the collector refuses with `source_off`, and `pezate
  status` shows `result=source_off`, the credit line and "the Debian
  Security Tracker source is turned off (pezate-fetch --debian-tracker
  off): pezate has no vulnerability data from it, which does not mean
  that nothing is vulnerable", and no other line saying "no
  vulnerabilities", "not vulnerable" or "nothing is vulnerable". It runs
  before `trk-real-cond`, so a fetcher that ignored the switch would use
  the second request and `trk-real-cond` would not run.
- `trk-real-cond`: the drop-in removed (the source on again) and the
  last attempt moved 7 hours back again: one conditional request
  (`If-Modified-Since` from the Last-Modified the first fetch kept, and
  `If-None-Match` when it kept an ETag). `cond:tracker=not-modified`
  (`cond:http=304`) is the expected answer; a 200 whose Last-Modified is
  newer (the tracker changed in between) also passes
  (`cond:result=written-newer`); a 200 with the same Last-Modified
  (`cond:result=written-same`, the body taken again) fails. The row's
  off mark is cleared.
- `trk-real-end`: `end:tracker-requests=2` over the whole fetch audit
  log, `end:case-other-source-requests=0` from `trk-real-setup` on.
  Before the tracker's data is deleted, `lib/deb_tracker_real.py
  unfixscan` finds the records whose fixed version the collector cannot
  read (kept in memory, never printed) and judges, by counts: no feed
  record has one's release, package and issue id
  (`end:unfix:feed-records=0`) and no feed text has one's value; the
  status file and the collector's audit log hold none of the values,
  ids or package names; no file in the results holds a value or an id,
  and none of the fetcher's and collector's own files there (journals,
  audit and status copies) a package name (other results files, where
  the host's own packages may be named, are counted only:
  `end:unfix:out-other-package-files`). Then the tracker's data is
  deleted and no copy is in the results.

Markers are listed at the head of `lib/deb_tracker_real_guest.sh` and
`lib/deb_tracker_real.py`.

| case | expected now |
|---|---|
| `p50-deb12-ext4-tracker-real-fetch` | no request on a new host's first run (spread); `pezate check` fetches the tracker once (200, gzip, Last-Modified), the collector reads it (no refusal: the few fixed versions it cannot read are read as not fixed and counted, `unreadable_fixed` above 0 in the status file and the audit line, none of them in the feed, status, audit or results; records above 0, the counts in the status file and in `pezate status`); not due right after; with `--debian-tracker off` nothing fetched and status says the source is off; 7 hours later one conditional request answered 304 (or newer data); 2 requests in all, none to another host |
| `p50-deb13-ext4-tracker-real-fetch` | as on Debian 12 |

### Gate 1's release table on the Ubuntu 24.04 image (g40)

`lib/boot_release_guest.sh` (phase `boot-release`, after `prepare`).
Limit: os-release rewritten on an Ubuntu 24.04 btrfs image; not the real
Ubuntu 26.04 / Debian systems (also the marker `limit:...` and
`boot-release-limit.txt`). Each round puts a regular root:root 0644
`/etc/os-release` with one release's values in place of the shipped
link (the gate reads `/etc/os-release` when it is a regular file),
restarts the executor, and reads `pezate status`: the executor runs
gate 1 once at its start, and status gives the answer as `boot_check`
and as the `Rollback:` line. A pass shows as `boot_check` null and
`Rollback: not checked` while `SHOW_ELIGIBLE` is off; since status
gives `boot_check` null also when the executor is down, a round counts
only with `Executor: running`. The unit allows five starts in ten
minutes, so each round clears its start counter (`systemctl
reset-failed`) before the restart. The boot files,
efivars and mounts stay the Ubuntu 24.04 image's, so Debian's rounds
stop at the first value Debian's row has not measured that this image
reaches: `LoaderInfo` (GRUB 2.12 sets it here), before `grubenv` and
`/etc/grub.d`. The facts that decide it are recorded. After the rounds
the shipped link is put back and compared (type, target, bytes), and
the executor read once more.

| case | expected now |
|---|---|
| `g40-ub24-top-boot-gate-release-table` | as shipped (24.04): `boot_check` null, `Rollback: not checked`; Ubuntu 26.04: `rollback_boot_config_unknown` `release_not_measured`, no plan, no `auto_approved`; Debian 12 and 13: `rollback_boot_config_unknown` `loader_info_not_measured` (LoaderInfo present with a GRUB value, grubenv present); restored: identical to the original, back to null |

### Snapshots a failed rollback switch may leave (s97, s98)

`lib/left_behind_guest.sh` (phases `lbx-arm` between `plan` and
`approve`, `lbx-after` after `run`; markers in
`lib/left_behind_marks.py`). A real rollback on form A after the
synthetic 1.1 service fails its second health check. In s97 a test-only
drop-in binds `lib/snapper_left_behind_standin.sh` over
`/usr/bin/snapper` in the rollback helper's unit only: every call but
`rollback` goes to a copy of the real program, and `rollback <N>` asks
the real snapperd for the two snapshots snapper rollback makes before it
sets the default (u12: "rollback backup", read-only, cleanup `number`,
`important=yes`; "writable copy of #N", read-write), then exits 1
without setting the default. The helper then answers `snapper_failed`
and lists the snapshots once more over D-Bus; the numbers newer than its
list before the switch go to `left_behind` (result version 2). apt's
pre and post snapshots of the apply and step 0's snapshot are older than
that list and must not be in it. In the timeout run a watcher outside
the sandbox (`lib/snapperd_stall_watch.sh`) stops snapperd with SIGSTOP
for 25 seconds once the writable copy is there, so the helper's one
10-second list gets no answer, which it records as `timeout`.
s98 takes `/.snapshots` out of the unit's `ReadWritePaths=` instead: the
helper refuses at gate 3 before snapper (`boot_compare_failed`
`snapshot_not_n`), and nothing of the list after a switch is written.
After the run, `pezate status` (text and `--json`) is read, then
snapper's list again after status and after a restart of the executor:
pezate deletes nothing.

| case | expected now |
|---|---|
| `s97-ub24-top-rollback-snapper-failed-left-behind` | `needs_attention` `rollback_outcome_unknown`, helper `snapper_failed` (exit 35); result `v` 2, `left_behind` = exactly the two new snapshots (not apt's pre/post, not step 0's), no `left_behind_unread`; journal `left_behind=2`; audit `rollback_result` with the same numbers; status and status <plan>: `Snapshots newer than before the rollback: <a> <b>` and the fixed sentence that pezate deletes none of them; `--json` the same numbers; default subvolume unchanged; list unchanged after status and an executor restart |
| `s97-ub24-top-rollback-snapper-failed-list-timeout` | as above but no numbers: `left_behind_unread` `timeout`, status `unknown (timeout)` and the sentence that whether any was left is not known; the pair still there |
| `s98-ub24-top-rollback-refused-before-snapper` | `needs_attention` `boot_compare_failed` (exit 51); result `v` 1 with neither key; status and `--json` with none (null); no rollback snapshots; default unchanged |

## expect.json

```json
{
  "schema": "pezate-scenario-expect/1",
  "phases": {
    "after_run": {"state": "awaiting_reboot"},
    "after_reboot": {"state": "rolled_back", "packages": {"nginx": "@FROM"},
                     "units_active": ["nginx.service"]}
  },
  "audit_in_order": ["plan_accepted", "state_changed[to=approved]", "snapshot_recorded",
                     "state_changed[to=rolling_back]", "rollback_result"],
  "audit_absent": ["state_changed[to=needs_attention]"],
  "approve_screen_contains": ["What will change (facts computed by pezate)"]
}
```

- `state_in` accepts any of several states, `reason_in` any of several
  reasons (the plan's `reason` in `pezate status`).
- `paths_absent` lists shell patterns (`fnmatch`) no recorded path or
  marker of that phase may match.
- `outcomes` lists complete expectations, each with a `label`; the run
  passes when any one matches (for probes whose answer may be either of
  a few known facts, `h06`).
- `state` is the executor's plan state (`done`, `rolled_back`,
  `awaiting_reboot`, `needs_attention`, ...).
- `@FROM` is the version installed before the scenario, `@TO` the newer one
  offered by the scenario's test repository; the guest records both.
- `audit_in_order` must appear in the audit log in this order, other events
  may come between. `audit_absent` must not appear. An entry is an event kind
  (`pezated_exec::event_kind`) or `kind[key=value,...]`, which also matches
  fields of the event's `data`, such as `state_changed[to=approved]`.
- `paths_present` must exist (an entry with `*`, `?` or `[` is an `fnmatch` pattern that some recorded path must match); `readable_by` and `unreadable_by` map a user to
  paths that user must, or must not, be able to read.
- `collect_audit_in_order` and `collect_audit_absent` are the same checks
  against the collector's own audit log (`collect-audit.jsonl`).
- `status_warnings_contain` must all be in `warnings` of `pezate status --json`,
  which the `settle` phase saves as `status.json`.
- `approve_screen_contains` and `approve_screen_absent` are checked against the
  approval screen the guest captured. Use the fixed headings from
  `pezate_render::heading`, so a reworded screen does not pass by accident.
  An entry `@fixed_texts.<NAME>` stands for the text `NAME` of
  `lib/fixed_texts.py` (the English fixed texts several tools look for,
  checked against their Rust constants by `lib/test_fixed_texts.py`).

## Test data

- Notices and model answers are synthetic and made for these tests. CVE
  identifiers in them are placeholders, not real issues.
- The model answer is a template because the recorded answer is keyed by a
  hash of the request, which includes facts read from the VM's own package
  database. The guest fills it in inside the VM.
- A scenario that needs a broken package builds it **inside the VM** while
  the image is made, by repacking the distribution's package with a small
  stand-in program of our own and a `+pezatetest1` version suffix. Such
  packages, and VM images that contain them, are never committed, uploaded
  as CI artifacts or caches, or published. Logs and names call them modified
  test builds, never the distribution's package.
- The test repositories are declared official in each scenario's
  `pezate.toml`, so an upgrade from them is treated like one from the
  distribution. Scenarios about locally rebuilt packages leave them out.
- Packages are installed only from a signed test repository inside the VM;
  signature checks are never turned off.

## Not ready yet

The scenarios are written but stop as **blocked** until pezate ships
`.deb` packages with `pezate-config-apply`. The scenarios do not install
pezate by hand: a hand-written polkit rule would not test the real
permissions.

## How the model answer is made

The planner runs twice through its shipped unit, with arguments passed as
`PEZATE_PLAN_*` variables in a runtime drop-in. First with
`PEZATE_PLAN_WRITE_REQUEST`, which writes the request and its key without
calling a model; the guest fills `answer.tmpl.json` in under that key. Then
with `PEZATE_PLAN_RECORDINGS` and the request's `created_at` and plan id, so
the planner finds the recording and submits the plan. The request file
holds the VM's host id and package list; it stays in the VM's results and
is never committed.

## Running the verdict tests

```
python3 -I -m unittest discover -s ci/scenarios/lib
```
