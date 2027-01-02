# pezate

*pronounced "peh-ZAH-teh", from Italian* pezza, *a patch of cloth*

**pezate watches security advisories for your Linux server and uses an AI model to work out how to fix what affects it. It prepares a step-by-step procedure with a rollback plan and a risk report. Once a person has reviewed the procedure and signed it with their own SSH key, pezate carries it out, and rolls it back if a step or a health check fails. By default, it applies only what a person has read and signed; automatic approval works only on machines you have explicitly marked as disposable (ones you can rebuild from scratch), under a policy you signed yourself.**

This is a preview release for test, development and personal machines. Read [This is a preview](#this-is-a-preview) before you install it.

## Terms used in this README

- **Procedure** (also called a plan; its ID, such as `pp-20261121-030000-4f9a2c1e`, is the `plan_id`): the steps pezate proposes for a fix, each with a way back.
- **Planner**: the part of pezate that asks the AI model to investigate and write procedures. It runs as an unprivileged system user, not as root.
- **Executor**: the part of pezate that checks your signature and carries out approved procedures. It uses no AI and has no network access; package downloads are done by PackageKit.
- **Approval**: you sign a procedure with your own SSH key (your approval key). Automatic approval is the one exception: it works only on machines you have explicitly marked as disposable, under a policy you signed in advance (see [Automatic approval](#automatic-approval-protect-0-only)).
- **Restore point**: what pezate takes before it changes anything, so that a change can be rolled back: a btrfs snapshot with snapper, or, on machines declared Protect-0, a diff backup (experimental) that saves only what a procedure changes and cannot fully roll back a change.
- **Protection levels** (Protect-0 to Protect-3): how much could be lost if something goes wrong on a machine, declared by a person, not by pezate or the AI. Protect-0 is for machines you have marked as disposable (ones you can rebuild from scratch); Protect-3 is for critical or regulated systems. See [Protection levels](#protection-levels).
- **Level-A steps**: steps from a fixed set of standard operations, such as updating a package or restarting a service. v0.5 writes only these; script steps (Level-B) are *planned*.
- **Prepared for you to run** (a hand-off): a procedure pezate writes but does not run; you read it and run it yourself, outside pezate's checks (see [What pezate can fix](#what-pezate-can-fix)).

## The problem, and how pezate solves it

Patching a server is rarely just "install the new package". Someone has to find out what is actually installed and running, how it was installed, which services depend on it, what needs a restart, and how to undo the change if it goes wrong. pezate uses an AI model to do that legwork:

1. it investigates how the server is set up,
2. proposes a strategy for each vulnerability that affects it,
3. writes the procedure, each step paired with a way back,
4. writes a risk assessment.

Then the decision is yours. pezate does not apply anything on its own judgement: only after you have reviewed the procedure and signed it does the executor (the part of pezate that applies changes; it uses no AI and has no network access; package downloads are done by PackageKit) carry it out, and it rolls the change back if a step or a health check fails. The one exception is automatic approval, which you can turn on only for machines you have explicitly marked as disposable (ones you can rebuild from scratch), with a policy you sign (see [Automatic approval](#automatic-approval-protect-0-only)).

AI models can be wrong, and they can be misled by text an attacker controls. pezate is built on the assumption that this will happen: before you sign, it shows facts it worked out without the AI; the parts that use AI hold no root privileges; and every change it applies is paired with a way back, which on hosts without snapshots is partial. See [Risks of using AI for security work, and how pezate counters them](#risks-of-using-ai-for-security-work-and-how-pezate-counters-them).

## What this README covers

- [Terms used in this README](#terms-used-in-this-readme): short explanations of pezate's own terms.
- [This is a preview](#this-is-a-preview): what this release is for, what is not developed yet, its limits and its known issues.
- [Install and first steps](#install-and-first-steps): installing pezate, running `pezate` for the first-time setup, then a first procedure from review to result.
- [Detailed usage](#detailed-usage): protection levels, supported systems, configuration, approving, what pezate can fix, rollback, notifications, what is sent to the AI and the commands.
- [Planned for future releases](#planned-for-future-releases): what is planned for 1.0, 1.1 and later.
- [How pezate works inside](#how-pezate-works-inside): the components, how privileges are separated, and the flow of one procedure.
- [Risks of using AI for security work, and how pezate counters them](#risks-of-using-ai-for-security-work-and-how-pezate-counters-them): prompt injection, and pezate's safeguards.
- [Appendix: notes kept from the earlier layout](#appendix-notes-kept-from-the-earlier-layout): where the earlier sections are now, and notes from the earlier layout that are not repeated above.
- [Your decision, your responsibility](#your-decision-your-responsibility), [More](#more) (contributing, security reports, trademarks) and [License](#license).

## This is a preview

> [!WARNING]
> **Preview release: for test, development and personal machines (protection levels Protect-0 and Protect-1) only. Do not use pezate, or the procedures it writes, on business or production systems (Protect-2 and above).**
> It runs only on Ubuntu 24.04 LTS. The recommended layout is `/` on btrfs with snapper, prepared as described in [Preparing Ubuntu Server for pezate](docs/prepare-btrfs-ubuntu.md). On hosts declared Protect-0 (disposable machines you can rebuild from scratch) whose `/` is on ext4 or another file system where pezate cannot take a snapshot, it can use diff backup (experimental), which saves only what a procedure changes and cannot fully roll back a change (see [Diff backup (experimental)](#diff-backup-experimental)). In this preview, pezate applies changes only on hosts whose configuration declares protection level Protect-0 or Protect-1 (see [Declare the protection level](docs/getting-started.md#declare-the-protection-level)). On any other host, including one with no declaration, it collects advisories but does not apply changes. Back up anything you want to keep before letting pezate change a machine. The preview is maintained on a best-effort basis. Commands, file names, options and stored data may change before version 1.0. pezate is provided "AS IS", without warranties of any kind, under the [Apache License 2.0](LICENSE); see sections 7 and 8.

This is preview v0.5, for test, development and personal machines (Protect-0 and Protect-1). The first release is tagged `v0.5.1` (Debian package version `0.5.1-1~ubuntu24.04.1`); no v0.5.0 was published. The current release is `v0.5.2` (`0.5.2-1~ubuntu24.04.1`). Later fixes come in later releases. It covers package updates from your distribution, approval signed with your key, and rollback when a step or health check fails, on Ubuntu 24.04 LTS with btrfs and snapper, or, on hosts declared Protect-0 (disposable machines) without snapshots, with diff backup (experimental). The planner (the part of pezate that asks the AI model to write procedures; it holds no root privileges) asks the model you configure, over the OpenAI-compatible chat completions API (see [AI model](#ai-model)).

Some features are not developed yet. For example, v0.5 has no script steps (Level-B steps, which run a shell script; the planner does not write them, and the executor refuses any procedure that has one, with `level_b_unsupported`), approval is manual by default (automatic approval is available only on machines you have explicitly marked as disposable (ones you can rebuild from scratch), under a policy you sign; see [Automatic approval](#automatic-approval-protect-0-only)), and pezate applies no changes on business or critical machines (Protect-2 or Protect-3). In this README, "this version" means v0.5, and a feature that v0.5 does not have is marked *planned*. What is planned, and for which release, is gathered in [Planned for future releases](#planned-for-future-releases).

### Limits in this preview

- On a host that rolls back with snapshots, pezate does not apply updates where dracut is installed or configured; it stops and shows the reason. Reading the dracut configuration is *planned for 1.0*.
- Package scripts run as root and are not tried out first. Changes they make under `/etc/systemd/system` and `/etc/systemd/user` are recorded in the audit log but not warned about; other changes, such as users, keys and cron entries they add, are not recorded. A snapshot rollback removes them if they are inside the snapshot.
- `[ai] endpoint` must not contain a query string or a fragment (`?` or `#`, for example `?key=...`). Every pezate service refuses such a `pezate.toml` when it reads it, so a file that earlier test builds accepted may stop working after the upgrade. Put the API key in `/etc/pezate/ai.d/api-key` instead. See [3. Configure](docs/getting-started.md#3-configure).

### Known issues

These notes refer to parts of pezate described in [How pezate works inside](#how-pezate-works-inside).

- With automatic approval turned on, if pezate's own hourly fetch fails (for example, the sources cannot be reached) while an automatic update is being checked after it was applied, the health check counts the failed fetch service (`pezate-fetch.service`) as a failure, rolls the update back and turns automatic approval off, although the update did not cause the failure. `pezate status` names the newly failed units on its `Newly failed units:` line (and the audit log in `failed_units_new`); when it says `unknown`, check `systemctl --failed`. Only if `pezate-fetch.service` is the only newly failed unit and `journalctl -u pezate-fetch` shows that the sources could not be reached, approve the update yourself or turn automatic approval on again. Otherwise the update may have broken something; look into it first.
- pezate may make a new plan for the same updates again, about every two hours, and the planner asks the AI model each time, which adds to the cost of your AI service: the request changes slightly between imports of advisories, so the rule that skips an unchanged request does not apply. The older plans are marked superseded (replaced by the newer plan), and plans past their expiry are marked expired; both are hidden from `pezate list` and `pezate status` by default.
- The language you choose in `pezate setup` applies to the setup screens only. `pezate check`, `pezate status`, `pezate show` and the other commands still show English.

## Install and first steps

> These steps work on Ubuntu 24.04 LTS (amd64) on a machine prepared as described in [Preparing Ubuntu Server for pezate](docs/prepare-btrfs-ubuntu.md). Try them on a throwaway virtual machine first. To build one on your own computer, [contrib/try-vm/](contrib/try-vm/README.md) has a script that makes a local virtual machine laid out this way from Canonical's Ubuntu 24.04 cloud image, which it downloads and checks on your machine; read its README first.

### Install

```sh
curl --proto '=https' --tlsv1.2 -fsSL https://github.com/pezate/pezate/releases/download/v0.5.2/install_pezate.sh | bash
```

See [SECURITY.md](SECURITY.md) to check the signing key.

Other ways to install, and how the install script works: [INSTALL.md](INSTALL.md).

### First steps

Run `pezate`:

```sh
pezate
```

After the install, run `pezate`. Give the AI model's key, endpoint and model, choose the protection level (if `/etc/pezate/pezate.toml` does not set one), and approve the changes on the setup's last screen (it runs as root); then log out and log in again. The setup creates your approval key (the SSH key you sign approvals with) and registers it, adds you to the `pezate-admin` group, sets up snapper and restarts the executor, so you type no configuration commands unless the setup says it left a step to you.

Until a configuration has been applied, `pezate` with no arguments, run in a terminal, starts the guided setup (as `pezate setup` does). When `/etc/pezate/pezate.toml` declares a protection level, the setup keeps it; when it declares none, the setup asks you to choose one (see [Protection levels](#protection-levels)). The AI model does not choose the level. Do not run `sudo pezate-config-apply` before the setup: once a configuration has been applied, the setup no longer starts.

You choose a language from a menu of eight (Enter picks English) for the text the AI writes. The setup shows its fixed texts in the language you choose, and the install script in the language of your locale. These translations have not been checked by a person; the English text is the reference, so if a translation is unclear or seems to say something different, run pezate again and choose 1 (English). Enter and Other give English. Right after that, it runs `sudo` once, which may ask for your password (pezate tells sudo not to reuse a password it remembers), to start the parts that need root; you do not type `sudo` yourself. Run as root, it starts them without sudo. The parts that look at the system, show the screens and talk to the AI model run as an unprivileged system user, not as root. If the setup cannot start (standard input or output is not a terminal, no language was chosen in three answers, or sudo or the setup's root launcher is missing or fails its file checks), pezate says so, points you to configuring by hand, and exits with status 5 (`setup_needed`).

It then asks which AI service you use: 1 OpenAI, 2 Anthropic (Claude), or 3 another service with an OpenAI-compatible Chat Completions API. It asks for your API key for that service, which is not shown on screen: one `*` appears for each character you type or paste (Enter alone stops the setup, and nothing is sent). For 1 and 2 it sets the endpoint itself (`https://api.openai.com/v1` or `https://api.anthropic.com/v1`) and says so; for 3 it asks for the endpoint (the `https://` base URL of the API). Then it asks for the model name: for Anthropic, Enter alone takes the suggested name shown in brackets; otherwise there is no default. When no protection level is declared, it then asks you to type the number of one; Protect-1 is offered only where `/` is btrfs and snapper is installed, and the level is not sent to the AI model. pezate keeps the key in `/etc/pezate/ai.d/api-key`, readable only by root, not in `pezate.toml`. Before anything is sent, a consent screen shows where the facts go (the endpoint, its host name and the model) and lists the facts its code will send to the AI model: a closed list of short facts about this machine, such as the OS release, installed package names and versions, enabled unit names and listening port numbers. No README, configuration file or log text is sent. Type `v` to see the exact bytes that would be sent; Enter alone or `y` sends, `n` sends nothing, and any other answer asks again.

The AI model returns one proposed configuration. pezate checks the proposal for its form, not for whether it suits this machine: you decide. Every line the model wrote (its summary and the reason for each change) starts with `AI> `, as the screen's first line says (`Information from the AI is shown with "AI>" at the start of each line.`), and the line below it says `pezate checks only the form of these lines, not whether they are right.` Read that text as a reference only. pezate marks each change itself, from the values before and after, not from the AI's words: `[WIDEN]` (it widens what pezate may do, such as the allowlist, the packages and units you allow pezate to change), `[NARROW]` (it turns off a capability that protects), `[LOWER]` (it lowers a protection: rollback, snapshots, health checks or watching), or `[REMOVE]` (it takes out an entry). Every change, marked or not, is asked on its own, and Enter alone or `y` includes it while `n` leaves it out. A last screen, which runs as root, shows the change to `/etc/pezate/pezate.toml` again, asks you to approve each marked change and then the whole change, and writes the configuration and the key only after your final yes (Enter alone or `y`); `n` writes nothing. On every question of the setup, Enter alone or `y` is yes, `n` is no, any other answer (`Y` and `yes` included) asks again, and the end of input stops the setup; input typed before a question is shown is dropped, so it never answers it. The AI cannot change the endpoint, model or key you chose. The endpoint and model are shown as `[DESTINATION]` lines (they set where data is sent), and the root screen asks you about each of them, one line at a time, as for any marked change; the key itself is not shown, only a line that says whether it will be placed or replace the one placed now. If the proposal cannot be used, the setup says why and points you to [Configure by hand](INSTALL.md#configure-by-hand). When the AI service gives no proposal, the setup's last line names the code, the HTTP status (its three digits only) when there is one, and what to check: DNS and the network, a firewall, the API key, the service's rate limit, a later try, or the endpoint and model name (see [The proposal](docs/getting-started.md#the-proposal)); like every stop before the root screen (and a `no` on the root screen), it then ends with `pezate did not change anything in /etc/pezate during this setup, so there is nothing to remove or undo. Run pezate again to start over.` and `To configure pezate by hand instead, see pezate help.` Before the root screen, once every part that talked to the AI model has stopped, the setup creates your approval key `~/.config/pezate/approval_ed25519` as you (not as root) with `ssh-keygen`, which asks you to choose a passphrase, and then checks it with `ssh-keygen -y`. The passphrase is required: the setup deletes a new key without one and asks again, up to 3 times, and refuses a key already there without one (`approval_key_no_passphrase`); before `ssh-keygen` makes a new key, the setup drops anything typed ahead and waits for Enter (`Press Enter to start ssh-keygen > `), so a key pressed while the proposal was on the screen does not become an empty passphrase; if both files of a key are already there, it checks that pair instead and does not replace it. pezate does not read the private key; `ssh-keygen` does. The root screen then shows the key's fingerprint, with a note that for a key the setup has just created it should be the same as the one `ssh-keygen` printed when it created the key (if the two differ, answer `n`; the key step starts on a cleared screen under the heading `pezate setup: approval key step`, and when the root screen starts it scrolls the earlier lines up, so scroll back to see the one `ssh-keygen` printed), and asks you to approve registering its public key in `/etc/pezate/signers.d/` (`[APPROVER]`) and for adding you to the `pezate-admin` group (`[GROUP]`); the group takes effect only after you log out and log in again. If your key cannot be created or checked, the setup writes nothing to `/etc/pezate` (a key it made with a passphrase stays in `~/.config/pezate`, and the next run checks it) and exits with status 27 (for example when only one of the two files is there, or the `.pub` file does not hold the public key of the private key, or the private key was replaced by another file while the setup was checking it) or 28 (`ssh-keygen` did not finish, for example after a wrong passphrase). When there is no user to make a key for (for example when you run the setup as root without `sudo`), the setup says so, and you do both steps by hand as in [2. Allow yourself to approve](docs/getting-started.md#2-allow-yourself-to-approve).

The root screen also asks about the system changes the configuration needs, one line at a time, and makes them only after your yes (Enter alone or `y`) to each line and to the whole change: the protection level, when the setup asked you for one, on a line that says it was chosen by you in this setup and that pezate cannot tell how important this server is (compare it with the level you chose); on a host at Protect-0 or Protect-1 with snapper, where `/` is btrfs, creating the snapper configuration `root` for `/` when there is none (with timeline snapshots off) and adding the executor's user `pezate-exec` to its `ALLOW_USERS` (`[SNAPPER]`), which lets that user create, delete, undo changes of and roll back snapshots of `/` with that configuration; and restarting the executor (`[RESTART]`), so that it uses the new configuration. When the setup cannot do the snapper step, the root screen says why and you do it by hand (the `snapper` commands in [3. Configure](docs/getting-started.md#3-configure)); when the restart fails, the setup keeps what it wrote, says so and exits with status 32 (`executor_restart_failed`). The setup asks nothing about automatic approval and signs no policy; at its end it prints one line about it (see [Automatic approval](#automatic-approval-protect-0-only)). Log out and log in again before you use the `pezate` commands that need the group; until then they stop with `permission denied`. Every step of the setup, and what to do if it stops, is in [Run the guided setup](docs/getting-started.md#run-the-guided-setup). Once a configuration has been applied (by the setup, or by hand with `sudo pezate-config-apply`), `pezate setup` says so and stops with exit status 6 (`setup_already_done`), and `pezate` alone prints the usage text; to change the configuration, edit `/etc/pezate/pezate.toml` and run `sudo pezate-config-apply`. What the setup sends to the AI model is in [What the guided setup sends](docs/ai-inputs.md#what-the-guided-setup-sends); what pezate sends to the AI model in general is in [What is sent to the AI model](#what-is-sent-to-the-ai-model).

If you have no AI API key, or prefer to configure pezate yourself, see [Configure by hand](INSTALL.md#configure-by-hand).

### Your first procedure

```sh
pezate check                                    # look for updates now (otherwise this runs on its own)
pezate status                                   # is pezate running, and are there warnings?
pezate list                                     # the procedures written so far
pezate show pp-20261121-030000-4f9a2c1e         # review one
pezate approve pp-20261121-030000-4f9a2c1e      # approve and apply it
pezate rollback pp-20261121-030000-4f9a2c1e     # roll it back, if you want to
```

**Look for updates now.** `pezate check` runs, once and right away, what pezate otherwise runs on its own: it fetches the latest advisories, checks which ones affect this server and lets the AI write a procedure, and it runs the discovery scanner (see [Software outside the package manager](#software-outside-the-package-manager)). It applies nothing, and you do not type `sudo`. Only members of the `pezate-admin` group can ask for this, and the executor records in its audit log who asked. Because an AI model does the investigation, this can take a while. On a new host, the first import of advisories usually takes 2 to 3 hours (about 2.5 hours in our tests) (see [When procedures are written](#when-procedures-are-written)). Most of this time is spent downloading data; pezate asks the AI only when there is something to plan from, and a plan made before the first fill ends is marked because it may miss fixes. `pezate check` only asks systemd to start the work and returns within seconds; it does not wait for the result, so use `pezate status` to see it. It is refused when a check by anyone was accepted in the last 10 minutes (`check_rate_limited`), or when `pezate-fetch.timer` or `pezate-scan.timer` is not enabled (`check_timer_disabled`). If systemd does not start the work (`check_unit_failed_to_start`), `pezate check` says so and suggests `journalctl -u <unit>`.

**Check and list.** `pezate status` shows whether the executor is running or paused and its warnings, and when the last fetch and the last scan ran and how they ended (`Last fetch:`, `Last scan:`), so you can see when they have stopped running; `pezate list` shows the procedures and their state.

**Review a procedure before you approve it.** `pezate show` is how you see what applying it would do: the packages and files that change, the services that restart, and what rollback does not cover, all checked by pezate itself:

The screen below is abridged (`...` marks left-out lines). The package versions and the CVE ID are made-up examples.

```console
$ pezate show pp-20261121-030000-4f9a2c1e
Protection level: Protect-1
Procedure pp-20261121-030000-4f9a2c1e for host <host_id>
Valid until 2026-11-22T03:00:00Z

== What will change (facts computed by pezate) ==
Packages, after resolving dependencies:
  upgrade nginx 1.24.0-2ubuntu7.90 -> 1.24.0-2ubuntu7.91 [amd64]
    installed version found in: ... (official)
    target version from: ...
    package files: as shipped
Units restarted:
  nginx.service
Default checks (always run): units still active, listening ports still listening, no unit newly failed, no unit touched by the plan restarting by itself 3 or more times.
Cannot be rolled back:
  Manual changes made on the host after apply, and updates installed automatically since the snapshot (for example by unattended-upgrades), are lost when the snapshot is restored.
  ...
  Paths outside the snapshot (measured by pezate):
    /var/lib/postgresql
Steps:
   0. take a snapshot to roll back to
   1. upgrade package nginx from 1.24.0-2ubuntu7.90 to 1.24.0-2ubuntu7.91 (planner says it fixes CVE-2026-00000)
   2. restart unit nginx.service
   3. check that unit nginx.service is active
   4. check that local port 80 accepts connections
No step needs second-stage approval.
This is the auditor's assessment, with pezate's own marks; it is not a guarantee. Read every step before you approve.
If any step fails, pezate starts a rollback to the snapshot taken first. If a check before or during the rollback fails, pezate stops and a person needs to look.
...

== Claims from the planner (checked by the planner only) ==
CVEs the plan says it fixes (checked by the planner, not by the host):
  CVE-2026-00000

== Reference: the planner's explanation (written by AI, not checked by pezate) ==
Information from the AI is shown with "AI>" at the start of each line.
pezate checks only the form of these lines, not whether they are right.
AI> ...

plan_hash ...
```

The auditor is the part of pezate that reviews a procedure; its AI model is *planned for 1.0* (see [Components](#components)). Read the facts checked by pezate before the AI's explanation. What else the screen can show, such as affected packages that the procedure leaves out, is in [Reviewing and approving a procedure](#reviewing-and-approving-a-procedure).

**Approve it.** pezate shows the procedure once more, asks you to confirm (`y/N`, default no) and signs it with your default approval key, `~/.config/pezate/approval_ed25519` (the one the setup created). Before it shows or signs anything, pezate checks the owner and permissions of the key files and of your home directory, `~/.config` and `~/.config/pezate`, and that the public key is in `/etc/pezate/signers.d/` (the default; `[approval] signers` can name another directory under `/etc/pezate/`); if a check fails, it signs nothing, tries no other key and stops with one of the `approval_key_` codes (exit status 1; see [The default approval key](docs/getting-started.md#the-default-approval-key)). To sign with another key, add `--key <path>`. Only members of the `pezate-admin` group whose public key is in `/etc/pezate/signers.d/` can approve (see [Approvers and signing keys](#approvers-and-signing-keys)). The executor starts right away. If pezate has marked a step as risky in the facts it shows, it also asks for a second approval with `pezate approve --dangerous` (see [Reviewing and approving a procedure](#reviewing-and-approving-a-procedure)).

**Check the result.** `pezate status` shows each procedure with its state, including rollbacks waiting for a reboot, and pezate writes each result to the system journal unless `[notify] journal = false` (see [Notifications](#notifications)). If a step or a health check fails, pezate rolls back by default. A procedure that stops a service, and checks under the same unit name that it is stopped, is not rolled back when that service ends in the failed state as it stops; instead `pezate status` warns about it (`unit_stopped_failed`). A newly failed service that the procedure did not stop still means a rollback. With snapshots, a rollback takes effect on the next reboot, and pezate does not reboot on its own (see [Rollback](#rollback)); a diff backup restore takes effect at once.

**Roll back by hand**, if you want to, with `pezate rollback`; add `--key <path>` to sign with a key other than your default approval key. The executor accepts at most 3 manual rollbacks in 24 hours (`rollback_limit_reached`).

How pezate runs on its own, and how to stop or remove it, is in [Stopping and uninstalling](#stopping-and-uninstalling).

## Detailed usage

### Protection levels

pezate sorts machines into four protection levels by the worst that could be lost if something goes wrong.

| Level | What it means | Examples | What pezate does |
|---|---|---|---|
| Protect-0 Disposable | Rebuilding the machine puts everything back | a fresh installation, a test virtual machine | Applies the changes you approve, or security updates under an automatic-approval policy you sign (from v0.5) |
| Protect-1 Personal or development | Any loss stays with the owner, who can bear it | your development machine, a home server, a hobby VPS | Applies the changes you approve (from v0.5) |
| Protect-2 Business | Other people (for example customers) can be affected, but the loss has a limit you can put a figure on | production systems for customers, internal business servers | In v0.5, collects advisories but does not apply changes. Tests, then applies the changes you approve *(planned for 1.0)* |
| Protect-3 Critical or regulated | The loss has no limit you can put a figure on, or the machine is regulated | finance, payments, healthcare, critical infrastructure, and machines that can reach them | In v0.5, does not apply changes on hosts declared Protect-3 (pezate cannot tell how important this server is; it uses the level you declared); it collects advisories only. Investigating, writing plans and reporting, for people or your organisation's change process to apply, is *planned* |

Do not use pezate to apply changes to critical or regulated systems (Protect-3), or to machines that can reach them. pezate does not provide the assurance, audits or certifications that such systems need.

- **A person decides.** The owner of the machine declares its level in `[host] protection_level` (see [Configuration](#configuration)), or chooses it in the guided setup when none is declared. The AI does not set it.
- **The highest factor counts.** The data the machine holds, the credentials on it and what they reach, effects outside the machine that cannot be undone, the impact of an outage, how easily it can be restored, and regulation or contracts. A machine also takes the level of anything its keys or network access can reach.
- **Unknown means higher.** A machine with no declaration, or with a value pezate cannot read, is treated as Protect-2. In v0.5, pezate uses only the level you declared.

Protection levels change how heavy the safeguards for a machine are. They do not relax how pezate keeps untrusted text away from the AI, at any level: the AI holds no privileges, instructions are kept apart from data, and the checks pezate makes without AI apply on every machine, with your signed approval of each procedure or, on Protect-0 only, an automatic-approval policy you signed in advance.

### Supported systems and restore points

**pezate applies changes only where it can take a restore point first.** The way pezate takes and restores that point is a separate part that can be replaced. There are two kinds. A snapshot method returns the whole file system to the snapshot taken before the change, including changes made by hand since then. Diff backup saves only what a procedure changes and puts that back. This version supports one of each, on Ubuntu 24.04 LTS: **btrfs with snapper** on the root file system, a snapshot method and the recommended one, and **diff backup (experimental)**, for Protect-0 hosts whose `/` is on ext4 or another file system where pezate cannot take a snapshot, or where you choose it with `[snapshot] backend = "diff-backup"` although snapper is available. Diff backup cannot fully roll back a change (see [Diff backup (experimental)](#diff-backup-experimental)). Most Debian and Ubuntu installations use ext4 for `/`. On such a host that is not declared Protect-0, pezate still investigates and writes procedures, and `pezate status` and `pezate integrity` (see [Commands](#commands)) work, but it does not apply the changes and says what is missing; the procedures are prepared for you to run. When the executor finds, as a procedure arrives, that it cannot make a restore point that takes effect, it keeps the procedure as one prepared for you to run (see [What pezate can fix](#what-pezate-can-fix)). The restore method is set by `[snapshot] backend` (see [Configuration](#configuration)). Applying changes without a restore point (`backend = "none"`) is not accepted in this version: the configuration loads, but the executor refuses every procedure before its first step *(planned)*. To prepare a new Ubuntu Server installation for pezate, see [Preparing Ubuntu Server for pezate](docs/prepare-btrfs-ubuntu.md).

### Supported boot configurations

This section is about btrfs with snapper; for hosts without snapshots, see [Diff backup (experimental)](#diff-backup-experimental). **In this version, pezate rolls back with snapshots on one boot layout only:** Ubuntu on x86_64 (amd64; the boot check also accepts aarch64, but this preview is packaged for amd64 only), booted with UEFI and GRUB, with `/` on the top-level subvolume of a btrfs file system and `/boot` on that same file system. On any other host, pezate does not apply plans: a plan that arrives is kept as a procedure for you to run yourself (a hand-off; pezate does not run it; see [What pezate can fix](#what-pezate-can-fix)), and a plan already waiting is refused before anything changes. See [Rollback](#rollback). On Ubuntu 24.04 Server installed on btrfs with the installer's defaults, the swap file `/swap.img` is in use on the same subvolume as `/`, and btrfs cannot take a snapshot of a subvolume that holds an active swap file, so pezate cannot take the snapshot it needs before a change on such a host. pezate also keeps the executor's state and audit log out of the snapshot, so that a rollback does not rewind its own record: `/var/lib/pezate-exec` and `/var/log/pezate-exec` must be on a subvolume other than the one holding `/` (or on another local file system), mounted by its own line in `/etc/fstab` (for btrfs with `subvol=` or `subvolid=`, and without `noauto` or `x-systemd.automount`, so that it is mounted at every boot). A subvolume that is only nested under `/` is not enough: after a rollback it shows up as an empty directory, and the executor's record of the rollback is lost. Only these two directories need this. pezate's other data stays in `/` and is rolled back with it: the advisories the collector fetched are fetched again, but the collector's and the planner's logs go back to what they were at the snapshot. To look into what happened after a rollback, read the executor's audit log in `/var/log/pezate-exec` (`pezate audit` checks its hash chain). Otherwise the executor does not start (exit status 7), and `pezate status` shows `Executor: not running` with the reason and the fix (the exact code is in `journalctl -u pezated-exec.service -b`); or, if this is found while it runs, it approves and runs nothing (`state_inside_snapshot` or `state_location_unknown`) until they are fixed and the executor is restarted, and `pezate status` shows the code. See [Getting started](docs/getting-started.md#the-executors-state-and-audit-log) for what pezate checks.

### Configuration

All settings live in `/etc/pezate/pezate.toml`, owned by root; edit it with `sudoedit /etc/pezate/pezate.toml`. pezate's own processes can only read it, so neither the planner nor an AI model can widen the allowlist. **After every change, run `sudo pezate-config-apply`.** On a terminal, when no procedure is running, it offers to restart the executor; otherwise, or if you answer no, restart it yourself (`sudo systemctl restart pezated-exec.service`) when no procedure is running (see [3. Configure](docs/getting-started.md#3-configure)). The executor reads the configuration only when it starts; until it is restarted, `pezate status` warns `executor_config_stale`, and plans made from the new configuration are refused. Until you run `pezate-config-apply`, pezate will not start new changes, and `pezate status` will remind you. If you *narrow* the allowlist, the polkit rules for units stay as wide as before until you run it (polkit does not limit package updates at all). Level-A steps (standard steps) can never write to certain locations, even if you list them: places where code runs as root (such as cron and service units), permission and authentication settings (sudoers, PAM, SSH configuration and keys), kernel parameters, package trust (repository settings, signing keys, CA certificates) and pezate's own files: everything under `/etc/pezate*`, `/var/lib/pezate*` and `/var/log/pezate*`. Changes there are planned to need a Level-B step and the second approval, in which you explicitly open that location *(planned for 1.0: v0.5 does not write or run Level-B steps)*.

```toml
[host]
protection_level = "PL1"   # "PL1" is Protect-1; "PL0" (Protect-0) and "PL1" are the only levels this version applies changes on

[approval]
mode = "manual"            # manual (default) or auto-low-risk (Protect-0 only, with a signed policy)
signers = "/etc/pezate/signers.d/"   # SSH public keys of approvers
second_signer = "same"     # same / other: who may give the second approval

[allow]
packages = ["openssl", "openssh-server", "nginx", "libc6"]
units = ["nginx.service", "ssh.service"]
file_paths = []            # directories under which Level-A steps may write files (empty
                           # by default); list only places that hold data, not code;
                           # in this version a file step is prepared for you to run

[level_b]                  # Level-B (script steps)
enabled = true             # no effect in v0.5: it does not write Level-B steps and refuses any procedure with one (level_b_unsupported); planned for 1.0
sources = "/etc/pezate/sources.d/"   # sources you trust for downloads

[rollback]
mode = "auto"              # auto (default) / manual: pezate notifies you; you roll back with a signed pezate rollback

[snapshot]
backend = "snapper"         # restore method: snapper (default), "diff-backup" (experimental, Protect-0 only); "none" is not accepted yet, see below
config = "root"
retain_days = 7            # 1 to 7; not used to delete snapshots yet (planned)

[ai]
provider = "openai"        # the only protocol: OpenAI-compatible chat completions over https
endpoint = "https://ai.example.com/v1"   # https on port 443, a host name (no IP address), no user information, "?" or "#"
model = "your-model"
auditor_model = ""         # model name of the auditor; empty = the same model
timeout_sec = 180          # one request, 10 to 300 seconds (default 180)
retries = 2                # 0 to 3 (default 2); only for requests that never left the host
language = "en"            # of the explanation: en (default), zh, fr, de, es, ja, ko, other (needs language_name)

[notify]
journal = true             # write each result to the system journal (default)
spool = true               # queue results locally for pezate's notifier (default)
webhook = false            # also send each result to a webhook (off by default)
webhook_url_file = "/etc/pezate/notify.d/webhook.url"   # the URL, kept out of this file
webhook_key_file = "/etc/pezate/notify.d/webhook.key"   # signing key, hex (openssl rand -hex 32)
allowed_hosts = ["hooks.example.com"]   # the webhook URL must name one of these hosts
allow_private = false      # allow private addresses; loopback and link-local are always refused
format = "pezate"          # "pezate" or "slack"; both are signed, but Slack does not check it
include = []               # add "packages" and/or "cves" to the payload; empty by default
timeout_sec = 10
retries = 3
max_per_hour = 30
```

`[approval] mode` accepts `"manual"` (the default) and `"auto-low-risk"` in this version; the automatic-approval policy is made with `sudo pezate-config-apply --auto-policy`. `auto-low-risk` takes effect only on a host declared Protect-0 with a signed automatic-approval policy in place; otherwise procedures wait for a person's approval, as with `manual`, and `pezate status` says why (see [Automatic approval](#automatic-approval-protect-0-only)). `auto-low-risk` is refused together with `[snapshot] backend = "none"` (`auto_approval_needs_restore_point`) or `[rollback] mode = "manual"` (`auto_approval_needs_auto_rollback`). With `backend = "diff-backup"` it is not refused but not used: every procedure waits for a person, as with `"manual"`, also on a host where a snapshot method is available, and `pezate status` warns `auto_restore_partial`. A configuration that sets `mode = "dry-run"` or `maintenance_window` is refused as a whole (`not_supported`), and the executor does not start; both are *planned*. The automatic mode `auto-kev` is refused too (`auto_approval_not_available`). Other refusals of the whole file: a secret in it, such as a non-empty `notify.slack_webhook` (`secret_in_config`), and a file that group or others cannot read (`config_not_world_readable`; `pezate.toml` is read by several pezate users, so keep it `root:root` mode `0644`). Every key, with its default and limits, is in [packaging/pezate.toml.example](packaging/pezate.toml.example).

`[host] protection_level` declares how much the host matters. In this version, pezate applies changes only on hosts whose configuration declares protection level Protect-0 (a test machine where a problem affects nobody) or Protect-1 (your own machine, where a problem affects only you). Protect-2 is for business systems that other people depend on, and Protect-3 for critical or regulated systems. The configuration values for Protect-0 to Protect-3 are `"PL0"` to `"PL3"`. Write the value exactly as `"PL0"`, `"PL1"`, `"PL2"` or `"PL3"`. A missing line counts as not declared and any other value as invalid; both are treated as Protect-2. The example configuration the package installs declares no level, so a new installation applies nothing until you declare one. On a host that is not declared Protect-0 or Protect-1, including one with no declaration, pezate still collects advisories, but the planner makes no procedure there and does not ask the AI, so nothing is sent to the endpoint and no procedure is kept there to show or approve (the executor would also refuse one, `protection_level_not_preview`); handing such procedures over for you to run yourself is *planned*. A procedure approved while the host was declared Protect-0 or Protect-1 is refused the same way before its snapshot. `pezate status` warns, and `pezate status`, `pezate show` and `pezate approve` print the line `Protection level:` with the declared value; rollback still works. The declaration limits where pezate applies changes; it is not a protection against someone with root, who can change it. See [Getting started](docs/getting-started.md#declare-the-protection-level).

**Units pezate does not stop.** Even when `[allow] units` lists them, pezate refuses a procedure that stops one of these units (`stop_of_protected_unit`): remote access (`ssh`, `sshd`, their sockets and per-connection instances, the console logins `getty@`, `serial-getty@`, `autovt@` and `console-getty`, and the VPN units `wg-quick@`, `tailscaled` and `openvpn` with its instances and its `openvpn-client@` and `openvpn-server@` units); the network (`systemd-networkd`, `NetworkManager`, `networking`, `systemd-resolved`, `ifup@`, `network`, `wpa_supplicant`, `dhcpcd`, `iwd`); firewalls (`nftables`, `ufw`, `firewalld`, `netfilter-persistent`, `iptables`, `ip6tables`, `ebtables`, `ipset`); cloud agents (Google, AWS SSM, Azure); pezate's own units; and `polkit`, `dbus` and `dbus.socket`, `dbus-broker`, `systemd-journald` and `systemd-journald.socket`, `auditd`, `rsyslog`, `syslog.socket`, `chrony` and `chronyd`. The exact list is in `pezate(1)`. Names are compared without regard to case, a name without a type is taken as a `.service`, and an entry for a template such as `getty@` matches every instance of it. Some of them cannot be listed in `[allow] units` at all (`unit_refused`), such as `polkit`, `dbus`, `systemd-journald` and every unit whose name, without its type and instance, starts with `systemd-`, `pezate` or `dbus-org.`. The others can be restarted or reloaded when they are listed; other allowed units can be stopped. Stopping a unit that is not on this list can also stop protected units that depend on it, and a restart can stop units that conflict with it. A protected unit that pezate restarts stays stopped if it does not come back up. pezate does not check these dependencies in this version *(planned; no release set)*.

`[snapshot] backend` chooses the restore method. `"snapper"` is the default, also when the key or the whole file is missing. `"none"` takes no restore point, so changes made with it cannot be rolled back. It is not recommended, it must be set explicitly, and it cannot be combined with an automatic approval mode (the configuration is refused). This version does not accept `"none"` yet: the configuration loads, but the executor refuses every procedure before its first step (`backend_none_not_ready`), and `pezate status` warns. An approval covers the restore method: when the executor starts with a different method than at its previous start, procedures approved under the previous one become invalid (`restore_backend_changed_since_approval`), and approving or running a procedure whose record names another method is refused. Show and approve them again. This version also has the restore method for file systems without snapshots, diff backup (experimental), for Protect-0 hosts whose `/` is not on btrfs with snapper. pezate does not pick it by itself where snapper is available; if you set `backend = "diff-backup"` there, pezate follows that choice and shows the diff backup text below on the approval screen, in `pezate status` and in notifications. See [Diff backup (experimental)](#diff-backup-experimental).

The older key `[snapshot] allow_without_snapshot` has been replaced by `backend`. If `pezate.toml` still has that line, whatever its value, the executor does not start, and the planner, the discovery scanner and `pezate-config-apply` refuse the configuration (`replaced_key`). The rollback helper and the notifier ignore the key and log that they did, so it does not stop a rollback. Delete the line and run `sudo pezate-config-apply`. The default restore method is unchanged.

Level-B steps are not run in this version, whatever `[level_b] enabled` says. The table `[level_b]` was called `[l3]` before. A configuration that still has an `[l3]` table is refused in the same way (`config_section_renamed`), and pezate reads nothing in that table; the rollback helper and the notifier skip it and log that they did. Change the line `[l3]` to `[level_b]` and run `sudo pezate-config-apply`.

Keep secrets out of `pezate.toml`. Each secret goes in its own file. The model endpoint's API key is `/etc/pezate/ai.d/api-key` (`root:root`, mode `0600`), which systemd copies for each planner run. Other secrets are readable only by root and the one pezate component that needs it (for the webhook: `root:pezate-notify`, mode `0640`, under `/etc/pezate/notify.d/`).

### Approvers and signing keys

Only members of the `pezate-admin` group can approve, and approvals are signed with an SSH key. The guided setup creates or checks your approval key and, after your `y` on its root screen, registers its public key and adds you to the group (see [First steps](#first-steps)). Do it by hand when you configure without the setup, when the setup could not do it and printed how to do it by hand, or to add another approver later; the steps are in [2. Allow yourself to approve](docs/getting-started.md#2-allow-yourself-to-approve). Add the person to the group with `sudo usermod -aG pezate-admin <user>`, which takes effect after they log in again. pezate packages do not create `/etc/pezate/signers.d/`, so create it yourself, owned by root (`sudo install -d -o root -g root -m 0755 /etc/pezate/signers.d`), and register the public key you will sign with by placing it there as a file of its own (for example `sudo install -o root -g root -m 0644 ~/.config/pezate/approval_ed25519.pub /etc/pezate/signers.d/alice.pub`). Each file must be a regular file owned by root and not writable by group or others, with a name made only of `A-Z a-z 0-9 . _ -`; a link, a subdirectory or any other entry makes every signature fail. If the directory exists but fails these checks when the executor starts, the executor does not start (`signers_invalid`, exit status 5). Until a key is there, nobody can approve.

Without `--key`, `pezate approve`, `pezate rollback` and `pezate keep` sign with the default approval key `~/.config/pezate/approval_ed25519` and its `.pub`, below the home directory of your entry in `/etc/passwd` (not `$HOME`). pezate refuses them, signs nothing and tries no other key (one of the `approval_key_` codes in `pezate(1)`, exit status 1) unless that home directory is not itself a link (links above it, such as a linked `/home`, are followed) and there is no link below it on the way to the files; the home directory, `~/.config` and `~/.config/pezate` are directories owned by you or root and not writable by group or others (`approval_key_dir_untrusted` otherwise; `chmod go-w ~ ~/.config ~/.config/pezate` fixes the mode); both files are regular files owned by you; the private key has no permissions for group or others; the `.pub` is not writable by group or others and holds one `ssh-ed25519` or `sk-ssh-ed25519@openssh.com` key (an `sk-ssh-ed25519@openssh.com` key, from a security key, passes this form check but is then refused as an approval key: `approval_key_kind_not_supported`); and that key is in `signers.d` (a `signers.d` that does not exist holds none: `approval_key_not_in_signers`). pezate does not read the private key; `ssh-keygen` does when it signs. pezate does not check that the `.pub` is the half of the private key; the executor refuses a signature made by another private key. The details are in [The default approval key](docs/getting-started.md#the-default-approval-key). `--key` names a private key with a passphrase; keys held in `ssh-agent` are not used. The passphrase is required: the guided setup, `pezate approve`, `pezate rollback`, `pezate keep` and the signing of an automatic-approval policy refuse an approval key without one (`approval_key_no_passphrase`). You type it at your terminal each time you sign; pezate does not read or keep it, only `ssh-keygen` does. pezate checks only that the key does not open with an empty passphrase; it cannot see how strong the passphrase is. If you forget it, pezate cannot recover it: make a new key and register it again. A passphrase protects your approval key if the key file is copied. A passphrase makes it harder for programs that run as you, such as an AI agent, to approve on their own: they cannot sign without it. It does not stop a program that can watch your terminal or your keystrokes from capturing the passphrase when you type it. It does not protect you if someone has taken over your login. With automatic approval, you type the passphrase once, when you sign the policy; plans inside the policy are then approved without it, so the passphrase does not protect against a bad advisory feed. It protects a stolen approval key, not the judgment of what the policy allows. By default the same person may give both the first and the second approval; set `second_signer = "other"` to require someone else's key for the second (`second_signer_must_differ` otherwise).

To take someone's approvals away, remove their key file from `/etc/pezate/signers.d/`: from then on the commands that need a signature (`approve`, `rollback`, `keep`) fail for them. Removing them from the `pezate-admin` group is not enough on its own, because a process keeps the groups it started with: anything they started before you removed them (their login session, and programs left running in `tmux`, `screen` or with `nohup`) can still use the commands that need no signature, such as `status`, `list`, `show`, `check`, `reject`, `pause` and `resume`, until it ends. Logging out alone may not be enough. To cut them off at once, end all their processes as root (for example with `sudo loginctl terminate-user <name>`).

### AI model

**An AI model is required.** The planner asks one model endpoint, set by `[ai] endpoint`, over the OpenAI-compatible chat completions API: HTTPS on port 443, checked against the system's certificate store, with the API key from `/etc/pezate/ai.d/api-key`. In this version the planner can reach only public addresses: it refuses an endpoint whose name resolves to a loopback, private, link-local or cloud metadata address (`ai_address_refused`), and its service denies those addresses too. So the model must be an external API over HTTPS. The planner's own check of the addresses a name resolves to (`ai_address_refused`) does not depend on cgroup BPF; its service's address restrictions (`IPAddressDeny=`) are enforced by systemd through cgroup BPF, and where that is unavailable they do not apply. The planner can reach any public address and can leak data through DNS lookups; see [Limits we accept](docs/security-model.md#limits-we-accept). Using a model server on your own network, or a model on the same host, is *planned*.

The API key file holds the key on one line: printable ASCII without spaces, at most 4096 bytes, and one trailing newline is accepted. No pezate service user can open this file: systemd hands a copy to each planner run, and the planner holds that copy while it runs, so a planner that has been taken over can read the key and send it out (see [Limits we accept](docs/security-model.md#limits-we-accept)). Until the file is there, systemd skips each planner run, and `pezate status` warns `ai_key_not_placed`. Once it is in place, the next run picks it up, with no reload or restart. pezate does not write the key to any log. Until the endpoint and the model name are set, the planner calls no model; when there is something to plan, it stops and says why in the journal (see [If the planner cannot use the model](docs/getting-started.md#if-the-planner-cannot-use-the-model)).

The planner runs after each successful import of advisories (by the collector), so on a host declared Protect-0 or Protect-1 with `[ai]` and the key in place it starts asking the model on its own once the advisories are in; to stop it, run `sudo systemctl mask pezated-plan.service`. When there is nothing to plan, the planner calls no model. An update that is still waiting for approval is planned again each hour; when nothing changed since the last plan, the planner skips the call, as described below. Calls are limited by fixed numbers, not settings: at most 6 in one run and 48 in any 24 hours. Every request that is started counts, including retries. When a limit is reached, nothing is sent and the run stops (`ai_budget_run` or `ai_budget_day`). A request is sent again only when it never left the host (the name lookup or the connection failed), at most `[ai] retries` times. Any HTTP error, including 429 and server errors, ends the run without a retry, because the provider may already have done, and charged for, the work. When nothing changed since its last plan, the planner does not ask the model again. It skips the call only when all of these hold: the previous run's plan was accepted by the executor; the executor still shows that plan as waiting for approval (`pending`) when the planner asks it on its plan socket; the request it would send is the same, apart from the plan id and the times, which differ in every run (the facts, the backend, the model, the endpoint, the procedure and script formats, the planner's version and the whole configuration file are compared); and the call that made that plan was less than 23 hours ago. A skipped run logs `planning_unchanged`, writes no plan, counts no call and exits 0. In every other case the planner calls the model: when the executor shows the plan in another state (approved, awaiting a second approval, rejected, expired, applied or rolled back), when the executor cannot be asked (it cannot be reached, does not know the plan, or gives no answer within 5 seconds), when the request changed, once 23 hours have passed, and after any other end of the previous run (a failed call, a refused answer, a call limit, a failed submission or a plan stored for a person to run). The executor's answer is used only for this decision and is not sent to the model. While runs are skipped, no connection to the AI endpoint is made, so an endpoint that stopped answering or a TLS problem on the connection is not noticed for up to 23 hours (the key and the local settings are still read at every run). For this the planner keeps only the request's hash, how the last run ended, the time of the call, the plan's id and how many runs in a row were skipped, in `/var/lib/pezate/ai-last-request.json`; when that file is missing or cannot be used, the planner calls the model. What one request contains, and the limits on answers, are in [What the AI reads](docs/ai-inputs.md#what-one-model-request-contains).

If pezate cannot reach the model, it does not create procedures. It tells you so with an `ai_unavailable` notification when the AI step has failed three times in a row, or has kept failing with no success for 24 hours (at most once a day), and keeps collecting advisories. A missing endpoint, an unusable key and a refused answer count as failures. A missing key file stops the planner before it starts, so it is not counted. `pezate status` shows these problems as warnings (for example `ai_key_not_placed`, `ai_config_refused`, `ai_endpoint_not_set` or `ai_budget_exceeded`; see `pezate(1)`), and the planner's journal has the details (see [Getting started](docs/getting-started.md#if-the-planner-cannot-use-the-model)). On an isolated network pezate cannot reach a model in this version.

### When procedures are written

Every hour a timer starts `pezate-fetch.service`, which fetches the latest advisories; the collector and the planner follow the fetch on their own. pezate checks which advisories affect this server, lets the AI investigate and writes a procedure, without applying anything. pezate keeps checking on its own. If advisories have not been fetched successfully for too long, `pezate status` warns you, and procedures are still written but the warning is recorded with them. On a new host, the first import of advisories usually takes 2 to 3 hours (about 2.5 hours in our tests). Most of this time is spent downloading data; pezate asks the AI only when there is something to plan from, and a plan made before the first fill ends is marked because it may miss fixes. Until it ends, `pezate status` shows its progress, the planner makes no procedure while it has no data to plan from, and a procedure made during the import is marked so that `pezate show` and `pezate approve` warn about it (see [The first import of advisories](docs/getting-started.md#the-first-import-of-advisories)); later refreshes fetch only what changed.

### Reviewing and approving a procedure

`pezate show` prints the facts checked by pezate first, then the steps, then the explanation and risk assessment written by the AI, for reference only (see the example in [Your first procedure](#your-first-procedure)). `pezate approve` shows the procedure once more, asks you to confirm (`y/N`, default no) and signs it with your default approval key (`~/.config/pezate/approval_ed25519`), or with the key you name with `--key`. The executor starts right away.

When the procedure leaves out affected packages, `pezate show` and `pezate approve` also print, under "Claims from the planner (checked by the planner only)" and after the CVEs, the line "Affected packages not in this plan (computed by the planner, not checked by the host):". The planner lists there, from its facts and never from the AI's answer, the affected packages that the procedure does not update, so that you can see what stays vulnerable. The list is part of the signed procedure, so the AI cannot remove it. It is computed by the planner, not by the executor, so a compromised planner could write a false list (see [Limits we accept](docs/security-model.md#limits-we-accept)).

If the procedure touches a risky area (marked in the facts), pezate also asks for a second approval:

```sh
pezate approve --dangerous pp-20261121-030000-4f9a2c1e
```

This shows each marked step in full, one at a time, and asks you to confirm each one (`y/N`); after the last one, pezate signs the second approval once. A single "no" rejects the whole procedure, because the steps depend on each other. Who may give the second approval is set by `second_signer` (see [Approvers and signing keys](#approvers-and-signing-keys)).

An apt pin on packages by a pattern is not marked when it matches no repository, or only official ones (`[repositories] official` in `pezate.toml`, by default the sources the OS installed) with a priority from 500 to 999, so the stock ESM pins of Ubuntu 24.04 are not marked while their lists do not exist. On a machine attached to Ubuntu Pro, add the ESM list prefixes to `repositories.official`; otherwise those pins are counted once the lists exist. Setting the key replaces the default, so list the Ubuntu archive prefixes as well as the ESM ones, taking both from the file names in `/var/lib/apt/lists` (see [Getting started](docs/getting-started.md#6-approve)).

On a host that uses diff backup (experimental), the approval screen, `pezate status` and notifications show this text before you approve: "Diff backup (experimental): pezate saves the configuration files and the previous packages that this procedure changes. Other files changed by package scripts, data and other state are not saved, so a rollback may not put the system back completely." See [Diff backup (experimental)](#diff-backup-experimental).

To refuse a procedure, run `pezate reject <plan_id> --reason <text>`.

### Automatic approval (Protect-0 only)

Automatic approval is off by default. Use it only on a machine you can rebuild. It works only on a host whose configuration declares Protect-0 and whose `/` is on btrfs with snapper, with `[approval] mode = "auto-low-risk"` and `[rollback] mode = "auto"`, and only while a policy signed with an approver's SSH key (signing namespace `pezate-policy/1`) for this host is in place in `/etc/pezate/auto-approval/`. You make the policy with `sudo pezate-config-apply --auto-policy`: it builds the policy itself from fixed contents (nothing in it comes from the guided setup or an AI model), shows it, asks `y`, has `ssh-keygen` sign it as you with your approval key `~/.config/pezate/approval_ed25519` (root does not open your private key), checks the signature and places it. A policy lasts at most 30 days; to renew it, run the same command again. The guided setup does not turn automatic approval on or sign a policy: at its end it prints one line, which on a host whose configuration declares Protect-0 is `Automatic approval: to use it on this Protect-0 host, run: sudo pezate-config-apply --auto-policy`, and otherwise tells you to declare Protect-0 by hand first. Signing a policy is your approval, given in advance, of every procedure it covers; pezate does not ask you again before it applies them. With automatic approval, you type the passphrase once, when you sign the policy; plans inside the policy are then approved without it, so the passphrase does not protect against a bad advisory feed. It protects a stolen approval key, not the judgment of what the policy allows.

- **Which hosts.** Only hosts declared Protect-0 that use btrfs with snapper. A host with no declaration does not qualify, and automatic approval does not work with diff backup (experimental) in this version, also when you chose it on a host with snapper: on such a host, `auto-low-risk` acts as `manual`. A configuration that combines `auto-low-risk` with `[snapshot] backend = "none"` or with `[rollback] mode = "manual"` is refused as a whole, because what pezate applies by itself must be rolled back by itself when a check fails. Lowering the declared level, or declaring any level other than Protect-0, makes the policy invalid. The executor checks the level again just before it applies a procedure, and checks the policy's signature against the approvers' keys each time: removing the key from `/etc/pezate/signers.d/` stops automatic approval, as it stops that person's approvals.
- **What it applies.** Only upgrades of installed packages from your distribution's signed security archive, restarts of the `.service` units that the upgraded packages ship, and checks. The executor checks the archive itself, from files it reads, with no network, and does not trust what other parts of pezate or the package manager report about a package's origin. In this version this works only on Ubuntu 24.04: every package must be listed in a `Packages` list that an `InRelease` file of `noble-security`, verified with `gpgv` against Ubuntu's archive keyring, binds by size and SHA-256, and the same version must not be offered by any other repository. The `InRelease` file must not be past its `Valid-Until`. `gpgv` takes whether a key has expired or was revoked from the keyring file, so keep the `ubuntu-keyring` package up to date. Just before the first step, and again right before the packages are applied, each package's one `.deb` file in apt's cache, `<name>_<version>_<arch>.deb`, must be root's and have the SHA-256 and size of its signed entry (`auto_deb_unverified`); right after, the executor checks the installed versions and source packages. A procedure that adds or removes packages, holds a package, edits files, stops or enables a unit, has a Level-B step, touches a boot part or a package that holds data, or carries any risk mark is not approved automatically and waits for a person. pezate recognises packages that hold data from a fixed list of names kept in the executor (database, mail, directory and key, message queue, search and container servers), which neither the configuration nor the AI can change; a package that holds data but is not on that list can still be applied automatically on a Protect-0 host. CVEs reported by the AI, a risk rating, the CISA KEV list and the AI review are not used as reasons to apply; the AI review can only keep a procedure for a person.
- **Limits.** Fixed in pezate's code, not settings: at most 2 source packages and 32 binary packages per procedure, and at most 3 automatic applies in 24 hours. No policy or setting widens them.
- **When it fails.** If a step or a health check fails, pezate starts a rollback, stops automatic approval and notifies you (`auto_approval_off`). It also stops, with the same notification, when the planner's hash-chained audit log is restarted or when the executor finds at its start an automatic apply that has no end. `pezate status` then shows the reason, for example `Approval: manual (automatic approval not in force: auto_stopped (audit_chain_restarted))` (with `--json`, `auto_approval.stop_reason`). `pezate resume` does not lift that stop; only a newly signed policy does. A rollback itself can fail; see [Rollback](#rollback). Every automatic apply is recorded in the audit log.
- **What you see.** `pezate status` and notifications show which procedures were applied automatically. A procedure that does not qualify waits for a person, with the code of the first check it failed (for example `policy_missing`, `not_pl0`, `auto_too_many_packages`, `auto_data_package`, `auto_not_security_origin` or `auto_audit_overdue`). When `auto-low-risk` is set but automatic approval is not working (the host is not declared Protect-0, the host uses diff backup instead of btrfs with snapper, there is no valid policy, or the policy has expired), the configuration is still used, procedures wait for a person as with `manual`, and `pezate status` says that automatic approval is not active and why. When the system is not Ubuntu 24.04, or the keyring or `gpgv` is not in place as root's, `pezate status` shows `Approval: manual (auto_gate_not_ready): Automatic approval is configured, but no update qualifies yet: every procedure waits for a person.` The conditions and every code are in `pezate(1)`, section AUTOMATIC APPROVAL; the steps are in [Automatic approval on a test machine (Protect-0)](docs/getting-started.md#automatic-approval-on-a-test-machine-protect-0).

Automatic approval for vulnerabilities listed in CISA KEV (`auto-kev`) is *planned* for a later release.

### What pezate can fix

For each fix, pezate gives one of three things (not all of them are complete in this version):

- **Depth-A: Apply after approval**: pezate writes the procedure, and runs it once you sign it, after taking a restore point.
- **Depth-B: Prepared for you to run** (shown as "Depth-B: Prepared for you to run - outside pezate's checks"): pezate writes the procedure but does not run it, because it cannot roll the change back or make it itself: it cannot make a restore point that takes effect on the host, the change writes where a rollback does not restore, it changes a file (in this version the executor cannot write the files that file steps change, such as those under `/etc`, so such a step is prepared for you to run: `executor_cannot_write`), or it installs a package that pezate cannot check before it is installed. pezate never approves, runs or rolls back a hand-off; you run it yourself, outside pezate's checks. The executor keeps it until it expires or you reject it. To run it, write it out as files with `pezate hand-off <plan_id> --out <dir>`, check them with `sha256sum -c SHA256SUMS` (`sha256sum -c` shows only that the files match `SHA256SUMS` in the same folder; a program that runs as you could change both. Before you run `run.sh` as root, read it and compare its SHA-256 with the one pezate showed when it wrote the folder), read `run.sh` and the step files, and run `sudo bash ./run.sh` from that folder; apt-get asks you to confirm each package step: pezate does not pass `-y`, and it passes `-o APT::Get::Assume-Yes=false` so that apt's configuration does not answer yes either. The procedure has an expiry time, written in `run.sh`; after it, ask pezate to plan again. pezate is not told whether you ran it. In this version only package upgrade steps (written as `apt-get install --only-upgrade`, or as `apt-get install` for a package not installed yet), unit restart, reload and stop steps, check steps (as comments for you to check by hand; they run nothing) and file steps are written out; a procedure with any other step, such as a package hold or unhold step or a unit enable or disable step, is refused (`hand_off_template_missing`; see [Getting started](docs/getting-started.md#procedures-pezate-does-not-apply)). It was planned with the AI model you configured and may be wrong; read every line before you run it. For such a procedure, `pezate show`, `pezate approve` and `pezate approve --dangerous` exit with status 3 (`hand_off_not_approvable`), so that a script can tell it from an error.
- **Depth-C: Report only**: pezate reports what it found, without a procedure *(planned)*.

pezate decides this mostly from where a change would write, not from what kind of package it is (kernel, boot loader, firmware, microcode and initramfs packages are also recognised by name): if every place it writes is inside what the restore method can restore, it can apply the change; otherwise it prepares the procedure for you to run (Depth-B). On a stock Ubuntu installation, `/boot` and the boot loader are outside the snapshot, so kernel and boot loader updates are usually prepared for you to run, and so are packages that install firmware or change the initramfs. Recognising changes that reach beyond the machine, such as flashing firmware or replacing keys, is *planned*.

| What is affected | How pezate fixes it in v0.5 |
|---|---|
| Packages from your distribution or another official repository | Update the package, then restart the services still using the old version (Level-A steps) |
| The kernel | Prepared for you to run (`boot_outside_snapshot`): `/boot` is outside the snapshot, so pezate does not apply kernel updates; you run the procedure, and the reboot, yourself. A new kernel fixes nothing until the server has booted it. pezate judges kernel vulnerabilities by the kernel that is running: one stays open while the running kernel is older than the version that fixes it, even when the fixed kernel is already installed; the fix is then a reboot into the installed kernel, which no procedure does. When pezate cannot match the running kernel to an installed image package, it records `running_kernel_unknown` instead of treating the kernel as fixed. While a newer kernel than the running one is installed, `pezate status` and `pezate show` print the warning `running_kernel_older` |

In v0.5, pezate writes only Level-A steps. Fixes for settings that can block a vulnerability, software you built yourself, application dependencies, firmware and microcode, keys and certificates that may have leaked, and updates that migrate data are *planned* (see [Planned for future releases](#planned-for-future-releases)). For application dependencies (planned for 1.0), lock files and manifests are planned to be read for package names and versions only. pezate does not apply plans that change the kernel, the boot loader, firmware, microcode or the initramfs, because a rollback would not restore them (see [Rollback](#rollback)); a plan that arrives is kept as one prepared for you to run. In this version `pezate hand-off` writes out only package, check and file steps and unit restart, reload and stop steps (not enable or disable); apply updates that need other steps by hand at a time you choose.

Out of scope:

- **Upgrading to a new release of your operating system.** pezate fixes vulnerabilities with security updates within your current release (restarting services that still use old libraries, and leaving kernel reboots to you). When your release is close to the end of its support, pezate tells you.
- **Analysing server logs**, because anyone can write to them.
- **Sending usage data to its developers.** pezate does not send usage data or information about your servers to the pezate project. (Your package manager still contacts the pezate package repository to check for updates, as with any other repository.)

### Level-A (standard steps)

A procedure in v0.5 is made only of Level-A steps: a fixed set of generic operations. They update a package from your distribution, restart, reload or stop a service, apply a diff to a file, or run a check. In this version a procedure with a file step is prepared for you to run (`executor_cannot_write`), because the executor cannot write the files those steps change. Holding a package is not supported in this version (`hold_not_supported`).

- **How they are limited.** Each target must be on your allowlist and not on pezate's deny list. pezate shows every step and the packages it will change before you approve; what package scripts may change is described in [Limits in this preview](#limits-in-this-preview). The executor carries them out through PackageKit, snapper and systemd. polkit limits which units it may manage; pezate's planner checks package targets against the package allowlist, and the executor also checks each package step against the packages you list (`allow.packages`): it refuses a procedure with a package step that your configuration does not allow (`package_not_allowed`) and checks again just before it runs.
- **What you are trusting.** Your allowlist, and also the repositories you configured and their signing keys, the package scripts that run as root during an update, the updates and versions the AI model chose within your allowlist, and PackageKit and snapper. See [Risks of using AI for security work, and how pezate counters them](#risks-of-using-ai-for-security-work-and-how-pezate-counters-them) and [Security model](docs/security-model.md).

Level-B (script steps), for fixes that Level-A steps cannot express, are *planned for 1.0* (see [Planned for 1.0](#planned-for-10)).

### Rollback

This section describes rollback with btrfs and snapper, the recommended method. A rollback with diff backup (experimental) works differently and cannot always put the system back completely; see [Diff backup (experimental)](#diff-backup-experimental) below.

- With snapper, rollback restores the snapshot taken just before the procedure. pezate does not downgrade packages.
- By default it starts automatically when a step fails or a health check fails (right after the change, and again 5 minutes later by default, set with `[healthcheck] second_check_after`). It also rolls back when, after the steps, more units are failed than before anything changed, or a unit is failed whose name was not failed then (`failed_units_increased`; names are compared byte for byte, and a procedure saved by an older version compares the counts only). When not every name could be compared, `pezate status` says so on a `Failed units compared:` line. At the second check it also rolls back when a service the procedure touched restarted by itself 3 or more times since the first check passed (`unit_restart_loop`; once is enough on a host not declared Protect-0 or Protect-1). The services watched are the ones the procedure restarts or reloads, the running services of the packages it upgrades, and the services restarted by something else during the run, but not a unit in `[healthcheck] ignore_units`. `pezate status` shows what was counted; when nothing could be counted (for example because the server rebooted in between), it says so with `restart_count_not_watched`, and the restarts are then not checked. A unit that the procedure stops on purpose, and checks as stopped by the same name, is not counted; if stopping it ended in the failed state, `pezate status` shows `unit_stopped_failed` for it, except for a procedure that was rolled back or is on the way back. If the check of such a unit passed without its process list, because systemd no longer had the stopped unit loaded, `pezate status` prints `Processes not read (not_loaded): <unit> ...` (with `--json`, `processes_read` in the unit's `check_marks` entry); this is a notice only, printed in every state. With `[rollback] mode = "manual"`, pezate does not roll back on its own; it notifies you, and you roll back by running `pezate rollback <plan_id> [--key <path>]`, which you sign with your key just as you sign an approval. `[rollback] mode = "manual"` cannot be combined with automatic approval.
- Restoring the root file system with snapper takes effect **on the next reboot**. pezate does not reboot on its own. It pauses further changes, tells you that the server is still running the failed change, and waits. pezate makes the snapshot from before the change the default to boot from, so any reboot from then on, including an unplanned one, is set up to boot into that state. It does not take effect if your boot configuration names a fixed subvolume for `/` (for example `rootflags=subvol=` on the kernel command line, which GRUB adds when `/` is not the top-level subvolume); pezate checks for this and refuses such hosts (see below). After the reboot, check that the server is back in the state before the change. While a rollback waits for a reboot, changes made outside pezate are not part of it: if something else installs a new kernel in that time (for example unattended-upgrades), the next boot can start that kernel with the restored root file system, which may not have its modules; pezate looks at `/boot` every 10 minutes in that time and warns `boot_changed_while_awaiting_reboot` if it changed. Until you have rebooted, hold automatic kernel updates, or reboot soon. pezate does not cancel a pending rollback in this version: `pezate rollback --cancel <plan_id>` is refused with `rollback_cancel_not_supported` and sends nothing. pezate does not support cancelling a pending rollback by hand in this version; changing the default subvolume yourself can make the next boot use the wrong one.
- **pezate checks the boot configuration** when a plan arrives, when you show it, and again just before the first step. In this version it accepts one layout: Ubuntu on x86_64 (amd64; the boot check also accepts aarch64, but this preview is packaged for amd64 only), booted with UEFI and GRUB; `/` on the top-level subvolume of a btrfs file system; `/boot` on that same file system, with nothing mounted below it but the EFI system partition at `/boot/efi`; GRUB's stock scripts in `/etc/grub.d` and no `/boot/grub/custom.cfg`; no `GRUB_FORCE_PARTUUID` in `/etc/default/grub` or `/etc/default/grub.d/` (some Ubuntu cloud images set it; see [Getting started](docs/getting-started.md#grub-settings)); and no subvolume named in the kernel command line, `/etc/fstab`, `/etc/default/grub`, GRUB's environment block or the initramfs configuration. On any other host, or when pezate cannot read what it needs, it does not apply the plan: a plan that arrives is kept as one prepared for you to run (see [What pezate can fix](#what-pezate-can-fix)), and a plan already waiting is refused when you show it or just before it starts, before anything changes, with `rollback_boot_config_unknown` or `rollback_ineffective_subvol_pinned` and a detail code (for example `bios` or `separate_boot`). pezate does not roll back on such a host; a rollback there is yours to do by hand.
- **`/boot` is not rolled back.** On a host that passes the check, `/boot` is outside the snapshot. pezate does not apply plans that change the kernel, the boot loader, shim, microcode, firmware or the initramfs, including packages that make the initramfs be rebuilt (`boot_outside_snapshot`). It also applies only upgrades of packages that are already installed, because it cannot read a package's file list before the package is installed (`new_package_on_boot_eligible_host`). A plan of either kind that arrives is kept as one prepared for you to run (see [What pezate can fix](#what-pezate-can-fix)). When a plan arrives, pezate also works out from the host's own package data which packages the update pulls in, so a security update that pulls in a package that is not installed yet is kept as one prepared for you to run too, with that package and its version listed first. When you show a plan and just before it starts, pezate checks the packages the update actually changes again and refuses it with one of these codes, before anything changes; this also stops an update that pulls in a new package only after the plan arrived. Apart from the kernel, we expect that to be uncommon. To run such a procedure yourself, write it out with `pezate hand-off` (see [What pezate can fix](#what-pezate-can-fix)); otherwise apply kernel and boot updates, and updates that need a new package, by hand at a time you choose. The approval screen says: "On this host /boot is not rolled back. If this plan changes files under /boot (for example by rebuilding the initramfs), a rollback does not undo that change."
- **Just before it rolls back, pezate compares `/boot` with the snapshot's.** Because `/boot` is not rolled back, rolling back after `/boot` has changed could start the old system with the new boot files. If `/boot` has changed since the snapshot (`boot_changed_since_snapshot`, with what changed first: `kernel`, `grub_cfg`, `grubenv`, `grub_files`, `initrd` or `boot_other`) or pezate cannot compare the two (`boot_compare_failed`), it does not start the rollback and changes nothing, whether the rollback was automatic or one you signed. The procedure then needs attention with that code, and the host keeps running the new version; a reboot does not change that. Check `pezate status`, then fix the problem or install the old version yourself.
- **After one rollback, the host takes no more plans.** `/` then runs from a snapshot instead of the top-level subvolume, and pezate has not yet checked that a later rollback takes effect in that layout, so it applies no new plan there (`rollback_ineffective_subvol_pinned`, detail `next_update_pins`): a plan that arrives is kept as one prepared for you to run, and a plan approved before is refused before its first step. `pezate status` warns `host_rolled_back_not_applying`. Before pezate applies plans there again, a person must bring the system back to its normal layout (`/` on the top-level subvolume) or reinstall it; the guide describes reinstalling. See [A rolled-back host](docs/getting-started.md#a-rolled-back-host).
- **After the reboot,** pezate reports the rollback as done only when it can tell that the snapshot was started and the running kernel's modules are in the restored root file system. If the modules are missing, the procedure needs attention with `rollback_kernel_mismatch`, and some drivers may not load. If pezate cannot tell, the result is `rollback_unverified`.
- **The `Rollback:` line of `pezate status`** shows `not checked` when the executor has not reported a check. In this version it also shows `not checked` on a host that passed the check: a line saying that the host can be rolled back is not shown yet. On a host that failed the check, it shows `not eligible on this host (<code>: <detail>)`, and pezate does not apply plans there.
- A snapper rollback restores the whole root file system, so changes made in between by hand or by other tools are undone too. pezate tells you this before you approve and when it rolls back.
- **A rollback can take pezate itself back to an earlier version.** pezate's programs are in the root file system, but its state is kept apart from it. If pezate was updated while a procedure was being applied and that procedure is rolled back to its snapshot, pezate returns to the version in the snapshot. That older executor finds a state written by a newer pezate and approves and applies nothing: `pezate status` warns `state_from_newer_version`. An older version may instead refuse the saved state as `bad_state` and not start (the journal shows `restore_failed (bad_state)`). Update pezate again, then restart the executor (`sudo systemctl restart pezated-exec.service`) or reboot: an upgrade of the package does not restart a running executor. The newer version then shows the procedure's result.
- **Fixed limits.** In any 24 hours the executor starts at most 5 plans, and it starts no new plan once 3 rollbacks of any kind have started (`budget_exceeded_applies_per_day`, `budget_exceeded_rollbacks_per_day`); approved plans stay approved and start when the window reopens, which `pezate status` shows as `Limits reopen at:`. After 2 automatic rollbacks in a row with no plan done between them, the executor pauses itself (`consecutive_auto_rollbacks`) until you check the machine and run `pezate resume`; a restart or waiting does not clear this. These limits do not hold back a rollback. A rollback you sign by hand has its own limit: at most 3 in 24 hours (`rollback_limit_reached`). At most 16 procedures wait for approval at a time; a new one past that is refused (`too_many_pending`).
- **A procedure that needs attention** is shown in `pezate status` as `Needs attention: <plan_id> <class>: <sentence>`, with one of three classes: `recovery_required` (pezate did not switch the system back), `rollback_failed` (a rollback was tried and did not land where it was recorded, or was refused before any change) or `state_unknown` (pezate cannot tell). pezate applies nothing on the host until a person has acted; see [Recovery](#recovery).
- **Keeping a stopped procedure as it is.** When a procedure stopped for a person to act on (for example `rollback_manual_required` with `[rollback] mode = "manual"`, or a rollback that waited too long for the package manager), it holds the host and no other plan starts. Instead of a rollback, you can check the host yourself and run `pezate keep <plan_id> [--key <path>] --reason fixed_by_hand` (you repaired it by hand) or `--reason accepted_as_is` (you accept it as it is); no other text is taken. pezate shows the procedure, the reason it stopped for and your reason, asks you to confirm, and you sign a record that is valid for 600 seconds and used once. Nothing on the host changes. The procedure becomes `done` with the reason `kept_as_is`, `pezate status` shows `Kept as is by a person:` and `Last kept as is:`, a `kept_as_is` notification is sent, and the executor's audit log records `keep_issued`, `keep_refused`, `keep_first_signed` (the first of two signatures, when a second signer is required) and `keep_as_is`. A kept procedure counts as applied, never as rolled back, so an older procedure can no longer be rolled back by hand. Any other reason, such as `rollback_unverified`, is refused with `keep_state_not_allowed`.
- Data you exclude from snapshots is listed under "Cannot be rolled back:" (Paths outside the snapshot) on the approval screen before you approve, for the places pezate checks: `/home`, `/opt`, `/root`, `/srv`, `/usr/local`, `/var`, `/var/cache`, `/var/lib`, `/var/log`, `/var/log/journal`, `/var/spool` and `/var/tmp`. Data on a separate subvolume below those places (for example, a database directory under `/var/lib`) is not listed; check such data yourself before you approve.
- pezate does not delete its snapshots in this version: it creates them without a snapper cleanup algorithm, and `[snapshot] retain_days` does not delete anything yet. Remove old snapshots yourself with snapper. A manual rollback is refused for a snapshot older than 7 days (`snapshot_too_old`), and for a procedure whose snapshot is gone (`snapshot_missing`). This 7-day window is fixed: `[snapshot] retain_days` takes 1 to 7, and a value above 7, which earlier versions accepted, is read as 7 and `pezate status` warns `retain_days_rounded` (the executor still starts).

#### Diff backup (experimental)

Diff backup is for Protect-0 hosts whose `/` is on ext4 or another file system where pezate cannot take a snapshot. It is experimental, and it is not a full rollback. btrfs with snapper stays the recommended method.

> Diff backup (experimental): pezate saves the configuration files and the previous packages that this procedure changes. Other files changed by package scripts, data and other state are not saved, so a rollback may not put the system back completely.

This text is shown on the approval screen, in `pezate status` and in notifications, before you approve.

- **How it is chosen.** pezate uses diff backup only when the configuration says so (`[snapshot] backend = "diff-backup"`). On a host you declared as Protect-0 whose `/` is not btrfs (ext4, for example), the guided setup (`pezate-config-apply --from-setup`, see `pezate-config-apply(8)`) proposes that line, marked `[LOWER]`, together with the text above, and it is written only when you approve. If you write the configuration by hand, add the line yourself. On a host with btrfs and snapper, the setup does not propose it; use it there only if you choose it.
- **How it works.** Before it applies a procedure, pezate copies what the procedure will change to another place: the configuration files of the packages being changed, and the `.deb` packages of their previous versions. If a step or a health check fails, it puts them back by reinstalling the previous packages and restoring the copied files.
- **What a rollback puts back.** A rollback installs again the previous packages and configuration files that pezate saved before the procedure, and nothing else. It takes effect at once, without a reboot; it does not undo changes made by hand, and edits to configuration files made after the copy was saved are kept. A copy can be restored for 7 days. When pezate cannot tell that a restore would put the procedure's packages back as saved (its packages did not change as the copy covers, or a restore did not finish), it marks the procedure `restore_safety_lost` and does not roll it back by itself: `pezate status` warns `diff_manual_restore_needed` and shows the command to restore it by hand as root (see [Restore by hand](#restore-by-hand)).
- **Rules that do not apply.** With diff backup, the boot-layout rules (see [Supported boot configurations](#supported-boot-configurations)) and the rule for a rolled-back host do not apply, and a host whose `/` is not btrfs is not stopped by `root_not_btrfs`.
- **What the approval screen adds.** The approval screen shows what the copy holds and the fixed notice above; on a host where a snapshot method is available it adds that the administrator chose diff backup, and `pezate status` warns `diff_backup_chosen_over_snapshot`. The details are in `pezate(1)`.
- **What is copied is decided by pezate.** pezate works out which paths to copy from the packages the update resolves to, never from what the AI says.
- **Only checked packages are reinstalled.** A small component that runs as root reinstalls only `.deb` files whose hash matches pezate's record and the SHA256 in your distribution's signed package index. The previous `.deb` packages are checked against the signed package lists when the copy is saved, after you approve, and again before a restore reinstalls them (a restore refused this way keeps the copy). If a previous `.deb` matches no signed list when the copy is saved, or the signed lists cannot be checked, the procedure is not handed off: it stops at step 0, the restore-point step, before it changes any package, and becomes `invalid` with the reason `diff_previous_deb_missing`. When the signed lists could not be checked, the detail is in the save unit's journal (`journalctl -u pezate-diffbackup-save@<plan_id>.service`), on the line `pezate-diffbackup code=diff_previous_deb_missing detail=<code>:<word>`, such as `detail=gpgv_failed:drop_failed`; `pezate status` and `pezate show` do not show it (see `pezate(1)`, FILES).
- **What can be restored depends on the update.** Some changes are not undone, for example a package that changes the format of its data when it is upgraded. pezate applies with diff backup only updates of kinds it can put back this way; others are prepared for you to run (see [What pezate can fix](#what-pezate-can-fix)). It cannot recognise every case, so a rollback may still leave some changes in place.
- **Kernel and boot updates** (the kernel, kernel modules, the boot loader, shim, the initramfs, systemd-boot, firmware) are always prepared for you to run on such a host.
- **Core packages** (for example `openssh-server`, `sudo` and `systemd`): with diff backup, their updates are prepared for you to run.
- **Packages that hold data, packages whose installed version pezate has no usable record of, and updates that would install new packages or remove packages**: with diff backup, these are prepared for you to run, not applied (see [Procedures pezate does not apply](docs/getting-started.md#procedures-pezate-does-not-apply)).
- **The codes.** With diff backup, a procedure is prepared for you to run on a host not declared Protect-0 (`protection_level`, cause `diff_backup_not_pl0`), and when the copy would not hold the procedure (`outside_restore_scope`): a step other than a package upgrade, a unit action or a check, such as a file step (`diff_step_not_saved`), or a package change the copy does not cover (`diff_added_removed`, `diff_kernel_boot`, `diff_data_package`, `diff_core_package`, or `diff_previous_deb_missing` when the executor has no installed record it can use for a package). An update that pulls in a package that is not installed yet is also prepared for you to run (`new_package_unverified`, cause `new_package_on_diff_backup_host`), with that package and its version listed first in the written-out `run.sh`.
- **Automatic approval** does not work with diff backup in this version (see [Automatic approval](#automatic-approval-protect-0-only)).
- **Other protection levels.** On a host with such a file system that is not declared Protect-0, pezate does not apply changes; procedures are prepared for you to run.
- **Where the copies are kept.** The copies stay on the host. When there is not enough space for them, pezate refuses the procedure before anything changes. Diff backup copies of configuration files, which can contain secrets, stay readable only by root, also after you replace a key. A copy older than 7 days is deleted when the next save runs; the newest copy stays until a later save replaces it.

### Recovery

This section is about what to check by hand when `pezate status` shows a `Needs attention:` line for a procedure, when it says that pezate will not roll a procedure back by itself, or when a rollback or a restore did not finish. Until a person has acted, pezate applies nothing on that host: no other plan starts, even an approved one, and `pezate resume` is refused (`host_blocked`). pezate does not run dpkg repair commands by itself.

For each procedure in `needs_attention`, `pezate status` shows one line under the warnings:

```
Needs attention: <plan_id> <class>: <sentence>
```

`pezate status <plan_id>` shows `Needs attention: <class>: <sentence>` after the `Reason:` line, whose code says where the procedure stopped. The class comes from a fixed table of the reasons, and each class has one fixed sentence:

- `recovery_required`: "pezate did not switch the system back, and the system may be partly changed. Check it and decide; pezate applies nothing until then."
- `rollback_failed`: "A rollback was tried, but the system did not land where it was recorded, or the helper refused before changing anything. Check the system by hand; pezate applies nothing until then."
- `state_unknown`: "pezate cannot tell whether the system was switched or where it is now. Check it by hand (see Recovery in the README for the restore method in use); pezate applies nothing until then." A reason that the table does not hold is shown as `state_unknown` too.

The class is also a code of the `needs_attention` notification, the journal line of that notification ends with `class=<class> class_text="<sentence>"`, and the executor's audit log records it in the `state_changed` event (`restore_class` and `restore_class_text`). The class changes neither the procedure's state nor the hold on the host.

What to check depends on the restore method in use, `[snapshot] backend` in `/etc/pezate/pezate.toml`.

#### With snapper

1. Check which snapshot `/` runs from and which one is set to start at the next reboot: compare `findmnt /` (the subvolume `/` is mounted from) with `sudo btrfs subvolume get-default /`, and find both in `sudo snapper list`. Do not reboot before you have decided.
2. Read the `Rollback:` line and the lines of the procedure in `pezate status <plan_id>`, and the executor's journal: `sudo journalctl -u pezated-exec.service`.
3. Decide what the host should run, then end the procedure with one of these:
   - To go back to the state before the procedure, sign a rollback: `pezate rollback <plan_id> [--key <path>]`. pezate checks it again before it changes anything and may refuse it (for example `snapshot_too_old`, `snapshot_missing`, or `boot_changed_since_snapshot`); the code says why.
   - When the procedure stopped for a reason that needs a person (for example `rollback_manual_required`), you can repair the host by hand or accept it as it is, and sign that with `pezate keep <plan_id> [--key <path>] --reason fixed_by_hand` or `--reason accepted_as_is`. See "Keeping a stopped procedure as it is" in [Rollback](#rollback); the reasons it is allowed for are listed in [Getting started](docs/getting-started.md#try-a-rollback-on-a-test-machine), and other reasons are refused with `keep_state_not_allowed`.
   - When a switch is already set for the next reboot: pezate does not support cancelling a pending rollback by hand in this version; changing the default subvolume yourself can make the next boot use the wrong one. See [Rollback](#rollback).

##### Snapshots a failed rollback may have left

When a rollback ends in `rollback_outcome_unknown` because `snapper rollback` failed or its switch could not be checked, snapper may have left a read-only backup and a writable copy of the snapshot, and its cleanup may not remove them. pezate deletes none of them. `pezate status` lists the snapshots newer than every snapshot pezate saw just before the switch:

```
Snapshots newer than before the rollback: <numbers>
```

The list can also hold snapshots that someone else took in the meantime (a person, a snapper timer). `unknown (list_failed)` or `unknown (timeout)` means that pezate could not list them, not that there are none. `and more (too_many)` means there were more than 8; the lowest 8 are shown. No such line at all does not mean that none were left: pezate did not record a list for that rollback (for example, it was run by an older pezate). Look with `sudo snapper list`.

**Never delete the snapshot that is the default subvolume**: the next boot starts it. To clean up by hand, after you have decided what the host should run (step 3 above):

1. Find the default subvolume with `sudo btrfs subvolume get-default /`. Its path ends in `.snapshots/<number>/snapshot`: that number must not be deleted. Keep also the snapshot `/` runs from (`findmnt /`).
2. Look at each listed number in `sudo snapper list` (type, date, description) and decide whether you still need it.
3. Delete only a snapshot that is neither of the two in step 1, one at a time: `sudo snapper -c <config> delete <number>`, with the snapper config of `[snapshot] config` (`root` by default).
4. Run `sudo btrfs subvolume get-default /` and `sudo snapper list` again and check that the default did not change.

When neither a rollback nor a keep is possible, the host stays held and pezate starts no new plan on it. A plan that stopped because the checks after a rollback did not pass can only be closed by a signed rollback; if that is refused, root has to repair the state by hand. A way to reopen such plans is *planned for 1.0*. After a rollback, see also [A rolled-back host](docs/getting-started.md#a-rolled-back-host).

#### With diff backup

This applies to the diff backup (`[snapshot] backend = "diff-backup"`), which is experimental: when `pezate status` shows that pezate will not roll back a procedure by itself, or when a restore did not finish. How diff backup works is in [Diff backup (experimental)](#diff-backup-experimental). The details are in `pezate(1)`, section FILES, under `/usr/libexec/pezate/pezate-diffbackup`.

##### Restore by hand

For a procedure that pezate will not roll back by itself, `pezate status` shows these two lines:

```
Restore: diff_manual_restore_needed. pezate will not roll back this plan by itself. To restore from the diff backup by hand, run as root on a terminal:
sudo /usr/libexec/pezate/pezate-diffbackup restore --by-hand <plan_id>
```

1. Copy the second line exactly as `pezate status` prints it. Do not edit the plan id by hand, and do not run it with the id of another plan.
2. Run it as root on a terminal. It is refused inside a systemd unit, for a user other than root, and when standard input is not a terminal.
3. Read what it prints: the diff backup's notice, then one line `pezate-diffbackup code=<code>`, with ` detail=<detail>` for some codes (the same line goes to root's journal), then one closing line. After a restore, the closing line is:

   ```
   Rolled back to the previous versions: the updates still need to be applied again.
   ```

4. Run `pezate status` again and read the lines of the procedure.

A restore by hand works only on the copy of the most recent procedure that has one, and only for 7 days after it was saved, by root's clock (`pezate status` shows `can be restored until`). The exception is a copy whose restore started and did not finish: it is kept, and a restore by hand can take it after the 7 days too.

##### If the restore is refused

```
Nothing was changed. Read the Recovery section of the README for the manual steps.
```

This means only that this run changed nothing on the host. It does not mean that the procedure is rolled back or that the host is protected again.

1. Read the code on the `pezate-diffbackup code=<code>` line that the command printed. The same line is in root's journal: `sudo journalctl -t pezate-diffbackup`.
2. Look at the lines of `pezate status` again.
3. Some codes leave the copy as it is, so that the same command can be run again later (for example `busy`, while the package manager is in use). After others, the copy can no longer be restored, and putting the previous versions back is for a person to decide and do. The codes, and which of them keep the copy, are in `pezate(1)`, section FILES, under `/usr/libexec/pezate/pezate-diffbackup`.

When a restore that pezate started was refused before the helper changed anything, the procedure needs attention with the class `rollback_failed`, and pezate does not start that restore again. This applies to reasons such as `diff_restore_busy`, `diff_state_moved`, `diff_copy_mismatch`, `diff_previous_deb_missing` and `by_hand_refused`; the full list is in `pezate(1)`, under `pezate keep`. Put the previous versions back by hand, or decide to accept the system as it is, then close the procedure with `pezate keep <plan_id> [--key <path>] --reason fixed_by_hand` (you restored or repaired it by hand) or `--reason accepted_as_is` (you accept it as it is). See "Keeping a stopped procedure as it is" in [Rollback](#rollback).

When the copy does not match (`diff_copy_mismatch`), a stored file in `/var/lib/pezate-diffbackup/` no longer has the digest that the record gave it when the copy was saved, so the store may have been changed since then. Check the store before you restore by hand from it.

A restore after which the host may have been changed is not closed this way: `diff_restore_incomplete` and the executor's own codes for the helper's unit (for example `diff_timeout` or `diff_job_incomplete`). Nor are a refusal with a code that the snapper helper also uses (`clock_invalid`, `config_invalid`, `not_root` or `result_dir_invalid`) and a procedure marked `restore_safety_lost`, whatever its reason. `pezate keep` refuses these with `keep_state_not_allowed`, and a signed `pezate rollback` does not start the diff backup helper. The host stays held, and pezate starts no new plan on it.

If pezate itself is upgraded while a diff-backup restore is waiting to run, the restore refuses (`diff_state_moved`) and the plan needs attention; restore by hand, then close it with `pezate keep`.

##### If the package manager stopped part way

```
Restore: the package manager was stopped in the middle; "dpkg --audit" lists the packages. Read the Recovery section of the README before running apt.
```

`pezate status` shows this line for a procedure whose restore did not finish (`diff_restore_incomplete`). A restore by hand prints it when the system may have been changed (`diff_restore_incomplete`, `dpkg_failed` or `timeout`). Before you run apt:

1. Run `dpkg --audit`. It lists the packages that were left half-installed or half-configured.
2. Run the `restore --by-hand` line again, exactly as `pezate status` prints it. A restore by hand takes a copy whose earlier restore did not finish, and goes on from where it stopped.
3. Run `pezate status` again and read the lines of the procedure.

If the packages are still not right after that, a person reads the `dpkg --audit` list and decides what to do next, for example `dpkg --configure -a`. pezate does not run it.

##### The copies

- The copies are kept in `/var/lib/pezate-diffbackup/`, one directory per plan id. The directories are owned by root with mode 0700 and the files with mode 0600, so only root can read them.
- Do not delete, edit or add files there by hand (for example `.deb` files). pezate checks the owner and form of what is there before it uses it.
- A copy older than 7 days is deleted when the next save runs, and so is the copy of an earlier procedure. A copy whose restore started and did not finish is kept for the restore by hand. A save that cannot read the record of an old copy keeps that copy as well, and its journal line carries `notes=ledger_unreadable_kept`; a person looks at it.
- Removing the pezate package (`apt remove`) keeps the copies; purging it (`apt purge`) deletes `/var/lib/pezate-diffbackup/` with them, including the copies of configuration files, which may hold secrets. While pezate is restoring a procedure in its unit `pezate-diffbackup-restore@<plan_id>.service`, removing or purging the package is refused; wait until the restore ends (see `pezate status`) and try again; `PEZATE_FORCE_REMOVE=1` does not override this. When pezate cannot tell whether such a restore is running (`systemctl list-units` fails), removing or purging is refused as well; check with `systemctl list-units 'pezate-diffbackup-restore@*'` and try again. A restore by hand runs outside that unit, so the package cannot see it: do not remove pezate until `restore --by-hand` has ended. An upgrade of the package is not refused. If the package is removed or upgraded while pezate is still making the copy before a procedure (`pezate-diffbackup-save@<plan_id>.service`), the executor and that copy are stopped and the procedure is not applied; after an upgrade, start the executor again with `sudo systemctl start pezated-exec.service`.

### Notifications

pezate reports to the system journal and can send each result to a webhook, in pezate's own signed format or as a Slack incoming-webhook message. The webhook is off by default, is the only notification that leaves the host, may only reach the hosts you list (HTTPS on port 443), and carries fixed codes and numbers. Package names and CVE IDs are added only if you list them in `include`, and only to notifications about a procedure. The CVE IDs (field `cves_claimed`) are the ones the procedure says it fixes; they come from the AI step and pezate does not check them. The package names are those of the procedure's package steps: before it is approved (for example in `awaiting_approval`), that is the procedure the planner proposed in the AI step, and after approval, the procedure that was approved. Each list holds at most 32 entries, entries that are not a valid package name or CVE ID are left out and only counted, and if the lists would make the notification larger than 4 KiB they are dropped and the notification is marked as truncated. The component that changes the system has no network access, so it only writes each result to a local queue; a separate, unprivileged notifier reads that queue and does the sending. Results arrive within seconds of each change. Notifications describe what happened in a fixed format; the CVE IDs a procedure claims to fix are sent as `cves_claimed`, and the names of its package steps as `packages`. In v0.5 you approve with the CLI, not from a notification.

#### If names do not resolve

The notifier and the advisory fetcher may not reach loopback, link-local or cloud metadata addresses, and the fetcher may not reach private addresses either. The notifier, the fetcher and the planner also refuse every special-purpose address block listed by IANA, such as 198.18.0.0/15, 192.0.0.0/24, the documentation ranges, 2001::/23, 2002::/16 and 64:ff9b:1::/48, even with `allow_private`; a proxy that answers names with addresses from 198.18.0.0/15 therefore makes the connection fail (`webhook_address_refused`, `fetch_address_refused` or `ai_address_refused`). They can therefore resolve names only through a DNS server they are allowed to reach. Use systemd-resolved (the default on Ubuntu), whose local stub is allowed. Otherwise, allow exactly your one DNS server address with a systemd drop-in, never a whole range such as the metadata network. The steps, and what that drop-in gives up, are in the "Name resolution" section of [packaging/README](packaging/README). When names do not resolve, pezate records `webhook_resolve_failed` or `fetch_resolve_failed`, and for the fetcher `pezate status` warns `fetch_resolve_failing`.

#### Receiving pezate's webhook

Each delivery is an HTTPS `POST` with a JSON body and these headers, whatever the `format`:

- `X-Pezate-Timestamp`: the time of sending, in UNIX seconds
- `X-Pezate-Delivery`: the ID of this notification; a retry sends the same ID again
- `X-Pezate-Signature`: `v1=` followed by the lowercase hex HMAC-SHA256 of `<timestamp>.<body>`, keyed with the bytes encoded in your key file (the file holds hex; decode it first)

Your receiver should:

1. compute the HMAC over the **raw** request body, exactly as received, and compare it with the `v1=` value in constant time;
2. refuse the request if the timestamp is more than 5 minutes away from your clock;
3. answer with a `2xx` status but do nothing more if it has already seen this `X-Pezate-Delivery` ID;
4. treat a `kind` it does not know as a general notice, never as a request to approve something. New kinds may be added. The kinds in this version are `awaiting_approval`, `awaiting_second`, `done`, `failed`, `rolled_back`, `awaiting_reboot`, `needs_attention`, `second_check_failed`, `feed_stale`, `os_support_ending`, `notifications_lost`, `notifications_held_back` (a warning about the notifier, not a plan: the hourly limit `[notify] max_per_hour` held back notifications from the executor, which are not sent later; its codes are `hourly_limit` and `held_back_<n>`, how many were held back; sent at most once an hour), `ai_unavailable`, `audit_overdue` (the auditor has not answered for a procedure, so it cannot be approved yet), `kept_as_is` (a warning: a person signed that a stopped procedure stays as it is, and pezate did not roll it back), `paused` (a warning about the executor, not a plan: it carries no plan id, state or counts; its `codes` are `paused_by_person` for a person's `pezate pause`, or `paused_by_executor` followed by the reason, such as `consecutive_auto_rollbacks` or the code of the plan that made it pause; a pause while already paused sends none), `approved_plan_rejected` (a warning: a plan that was approved was rejected by a person before it ran), `auto_approved` (a plan was approved automatically; its first code is `automatically_approved`), `auto_approval_off` (a warning about the executor, not a plan: automatic approval is no longer in force; its `codes` are `auto_stopped` or `policy_inactive`, then the reason's code), `osv_records_skipped` (a warning: the last import of a source left some vulnerability notices out, so fixes for them may be missing from plans; sent at most once a day while that holds) and `log_space_low` (a warning about the executor, not a plan: the free space for its audit log went below what pezate keeps for it, so nothing new starts; its code is `log_space_low`; sent at most once an hour). The `codes` of `osv_records_skipped` are the skip codes of those sources (`record_too_large`, `too_many_cves`), then `skipped_<n>`, the total left out, and, when some of them are for the Linux kernel, `kernel_notices_skipped` and `kernel_<n>`. It carries only counts and codes, never a notice's ID or text; the IDs are in the collector's journal and audit log. Another `paused` notification is sent when the reason for the pause changes, for example when automatic rollbacks in a row make the executor pause itself.

Once the diff backup of a procedure has been saved, every notification about it carries `diff_backup_partial` among its `codes`: the plan uses the diff backup, so a restore puts back only what the procedure changed. When the procedure is marked `restore_safety_lost`, `diff_manual_restore_needed` follows: pezate will not roll it back by itself, so a person must restore it from the diff backup by hand. These two codes come last and are not dropped to make room. In the Slack format, such a message has one more line with pezate's fixed sentences about the diff backup and, for `diff_manual_restore_needed`, the command to run (see `pezate(1)`).

```python
import hashlib, hmac, time

def check(headers, body: bytes, key_hex: str, seen: set) -> str:
    ts = headers.get("X-Pezate-Timestamp", "")
    if not ts.isdigit() or abs(time.time() - int(ts)) > 300:
        return "refuse"
    mac = hmac.new(bytes.fromhex(key_hex), ts.encode() + b"." + body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(headers.get("X-Pezate-Signature", ""), "v1=" + mac):
        return "refuse"
    delivery = headers.get("X-Pezate-Delivery", "")
    if delivery in seen:
        return "duplicate"   # answer 2xx, do not act again
    seen.add(delivery)
    return "accept"
```

Treat the contents as data from your own server, not as instructions. A Slack-format delivery carries the same signature, but Slack itself does not check it. If you relay it through your own service first, check it there in the same way.

### Software outside the package manager

pezate's discovery scanner looks through the locations set in `[scan] paths` (such as `/usr/local/bin` and `/opt`) for programs and links. `pezate integrity` shows what its last run found, starting with programs that no package installed and that users other than root can write. For each one it shows the path, owner, mode, whether a package installed it, whether users other than root can write it or a directory above it, and the GNU build ID when there is one. `pezate status` shows only the counts. The scan also looks at `/home/*/.local/bin` and `/root/bin`, as far as it can read them. Paths are shown only to administrators (members of `pezate-admin`); the planner and the AI receive only counts and the names of installed packages whose files changed (that detection is *planned*), never paths. The scanner runs once a day from `pezate-scan.timer`, at a random time in the hour after midnight (`OnCalendar=daily`, `RandomizedDelaySec=1h`); when the server was off at that time, it runs soon after the timer starts again at the next boot (`Persistent=true`). Until its first run, both commands say `no scan result yet`. To run it now, use `sudo systemctl start pezate-scan.service`; to stop the daily runs, use `sudo systemctl disable --now pezate-scan.timer` (it stays off after upgrades); `pezate check` then refuses (`check_timer_disabled`) until the timer is enabled again.

The scanner reads files without running them. Package checks are a hint, not proof: root can change the package database. These findings are reported to you; they are not used as grounds for automatic action.

Rust programs built with cargo-auditable carry the list of crates they were built from. For such programs that no package installed, and for pezate's own files, the scanner looks those crates up in the crates.io advisories (RustSec, in OSV form) that pezate fetches; `pezate integrity` shows each matched program with its crates and advisory IDs (the full list is in `pezate integrity --json`), and says in one line when no program could be checked or none matched. A program whose crates include one listed as malicious by OpenSSF Malicious Packages is reported separately, with the listing's ID, for you to check; withdrawn listings are not shown. All of this is a report only: pezate does not plan or apply anything from a match. A program that is not matched has only not been found: the list is written by whoever built the program and can be incomplete or wrong, and other programs are not checked. If the advisory index is more than 7 days old, programs are reported as not checked (matches found in it are still listed). See `pezate(1)`.

### What is sent to the AI model

- **Sent:** for each affected package, its name, its installed version, the version that fixes it and its open CVE IDs (at most 8; the others are only counted); KEV/EPSS/CVSS values *(planned: pezate does not fetch them yet; each advisory carries a KEV flag that is always false for now)*; the package format (`deb` or `rpm`); the package names, unit names and paths in your allowlists, and the names in `[healthcheck] profiles`; the header the procedure must carry: its plan ID, this host's random ID, when it was made and when it expires, and a hash of the installed package list; the counts of the discovery scanner's last run (never paths) and the names of installed packages whose files differ from what they installed (always empty in this version; the check is planned); the release of the running kernel and, when it lacks fixes, its package, version and the number of open CVEs; fixed codes, and how many hours old the Ubuntu OSV index was if it had stopped moving; and, for the configuration files of the affected packages as listed by dpkg, their names, kinds and permission bits, whether the root user and group own them and who can write them, found without opening them (other configuration files are not looked at yet: *planned*). In this version, the contents of configuration files are not sent to any model; a test checks this. The text of official advisories is not given to the model that writes procedures; a separate reader model that answers only with fixed fields is *planned*.
- **Not sent:** the contents of configuration files, secrets (keys, passwords, tokens), the text of advisories, host names, IP addresses, user names, logs, or text from places that untrusted users can write. This describes what the planner's code sends; a compromised planner is not bound by it.
- Every request and response is recorded in the planner's audit log, `/var/lib/pezate/audit.jsonl`: each request in full, and each response in full when it is at most 32 KiB (a larger one by its SHA-256 and size only). `pezate audit --planner <plan_id>`, run as root, shows what it records for one plan, with every control, bidirectional, zero-width or non-ASCII character escaped. The responses are kept in the file as they were sent, so do not print it with `cat`; to read it without pezate, use `jq -a` (see the [Security model](docs/security-model.md#limits-we-accept)).
- **The guided setup** sends one request of its own (sent a second time, unchanged, only when the first did not leave the host or the answer was not in the form of a proposal; never more than two), after you type `y` on its consent screen: a closed list of facts about this server (the OS release, installed package names and versions, enabled unit names, listening port numbers and a few file system and tool facts), the model name and the language. That request is not kept in the planner's audit log. See [What the guided setup sends](docs/ai-inputs.md#what-the-guided-setup-sends).

### Commands

| Command | What it does |
|---|---|
| `pezate check [--json]` | Ask the executor to start the fetcher and the discovery scanner once now, instead of waiting for their timers; the collector and the planner follow on their own. Members of `pezate-admin` only. At most once in 10 minutes for all users together (`check_rate_limited`), and refused while either timer is not enabled (`check_timer_disabled`). It applies nothing |
| `pezate list [--state <state>] [--json]` | List the procedures and their state, one line each, with when each was made and a short summary of its package steps; with `--state`, only those in that state. Read only |
| `pezate status [<plan_id>] [--json]` | Whether the executor is running or paused, its warnings (for example `running_kernel_older` while a newer kernel than the running one is installed, or `executor_config_stale`), the `Rollback:` line (see [Rollback](#rollback)), the audit log head, each procedure with its state (including rollbacks waiting for a reboot), a `Needs attention: <plan_id> <class>: <sentence>` line for each procedure that needs a person (`recovery_required`, `rollback_failed` or `state_unknown`; see [Recovery](#recovery)), when each advisory source was last fetched successfully (with a warning if that is too long ago), the OS support status, and the counts of the discovery scanner. If the executor cannot be reached, it says whether the service has failed (`executor_stopped`) or is not running (`executor_not_running`) and how to check. If `pezated-audit.path` has failed (for example after `pezated-audit.service` hit its start limit), it no longer starts the auditor when a plan is written, plans are audited only by `pezated-audit.timer`, and `pezate status` prints `Warning: audit_path_failed: ...` with the steps to restore it; pezate does not reset it for you (see [7. Check the result](docs/getting-started.md#7-check-the-result)). It also shows the planner's warnings about the AI (its key, its settings, the limits on calls, where it sends data) and its network restrictions, and the procedures prepared for you to run (`Hand-offs (Depth-B, Prepared for you to run): <n> of 16`). At the top it shows who paused the executor and since when (`Paused since <time> by <user>`, where `<user>` is the user name of the uid in `/etc/passwd`, or the uid; `the executor` when the executor paused itself; `Paused since (unknown) by (unknown)` for a pause saved by an older version that did not keep where it came from, when `paused_at` and `paused_by_uid` are null in `--json`) and each approved plan a person rejected (`Approved plan <id> was rejected by <user> at <time>`; `(unknown user)` when that was not kept); with `--json`, `paused_by_uid`, `paused_at`, and for each plan `rejected_by_uid`, `rejected_at`, `was_approved`, `restore_class` (the class of the `Needs attention:` line, or null when the plan is not in `needs_attention`) and, for a procedure with a diff-backup copy, `diff_backup` (see `pezate(1)`); `status <plan_id> --json` and `list --json` give these per-plan keys too, and also `stage` (`apply`, or `apply_irreversible` for a plan on a host whose restore points are turned off) and `stage_reasons` (such as `restore_disabled_by_admin`; empty for `apply`). When the file system of the executor's audit log has less free space than pezate keeps for it, it prints `Audit log space: low (log_space_low): <free> MiB free, floor <floor> MiB.` and what to do (with `--json`, `audit_log_space` with `code`, `free_bytes` and `floor_bytes`, null otherwise); until the free space is at least the floor plus 64 MiB, `approve`, `approve --dangerous`, `resume` and `check` are refused with `log_space_low`, and approved procedures stay approved but do not start (see [7. Check the result](docs/getting-started.md#7-check-the-result)). The executor accepts a limited number of connections at a time; when they are all in use, `pezate status` prints `Executor: busy (executor_busy)` (with `--json`, `executor_refused` is `executor_busy` and the executor's fields are null, as when it cannot be reached; `executor_refused` is null otherwise) and other commands fail with `executor_busy` (exit status 4), so try again later. One connection is always kept for root, so `sudo pezate status` still works |
| `pezate show <plan_id> [--json]` | Facts, steps, package changes, affected services, the steps that need the second approval, what rollback does not cover, the warnings and the procedure hash, under the host's `Protection level:` line. Each file step shows a fixed note before its content and difference: the content was written by the planner from the AI model's answer and is written as root, so read the change before you sign. With `--json`, `file_steps` gives that note per file step (empty when there is none) |
| `pezate approve <plan_id> [--key <path>]` | Show, confirm and sign a procedure; without `--key`, with the default approval key `~/.config/pezate/approval_ed25519` |
| `pezate approve --dangerous <plan_id> [--key <path>]` | Second approval: review and sign each step in a risky area, one at a time |
| `pezate reject <plan_id> --reason <text>` | Reject a procedure that is pending, awaiting its second approval or approved, with a reason (or discard a procedure prepared for you to run). The executor's audit log records `plan_rejected` with `op`, `uid`, `plan_hash`, `from`, `was_approved`, `rejected_at` (absent for a hand-off), `hand_off` (for a hand-off) and `reason_hash`; it holds neither the plan id nor the reason text, because the executor's audit log names plans by their hash only. Rejecting an approved plan sends an `approved_plan_rejected` notification |
| `pezate rollback <plan_id> [--key <path>]` | Roll back by hand (`--cancel` is refused in this version with `rollback_cancel_not_supported`; see [Rollback](#rollback)). With `--json` instead of `--key`, print the checked facts of the rollback record; nothing is signed |
| `pezate keep <plan_id> [--key <path>] --reason fixed_by_hand\|accepted_as_is` | Sign that a procedure which stopped for a person stays as it is, after you checked the host: nothing on the host changes, and the procedure becomes `done` (`kept_as_is`); see [Rollback](#rollback) |
| `pezate pause` / `pezate resume` | Stop new plans (for example while another tool works on the server) / resume. The second health check and the automatic rollback of a procedure already applied still run while pezate is paused; to decide rollbacks yourself, set `[rollback] mode = "manual"`. Every pause and resume is recorded in the executor's audit log with the uid that asked (`paused` with `paused_at` and `paused_by_uid`, `already_paused` for a pause while already paused; `resumed`, with `was_paused` `true` when it ended a pause and `false` for a resume while not paused), and a pause of a running executor sends a `paused` notification. While a procedure is rolling back, awaits its reboot after a rollback, or needs attention for a reason that resuming cannot clear, `resume` changes nothing: it is refused with `host_blocked` and lists those procedures. A script that runs `pezate resume` should stop when it fails and leave the rest to a person |
| `pezate hand-off <plan_id> --out <dir>` | Write a procedure prepared for you to run out as files (`run.sh`, step files, `SHA256SUMS`) in a new folder `<dir>/<plan_id>`, for you to check, read and run with `sudo bash ./run.sh`; see [What pezate can fix](#what-pezate-can-fix) |
| `pezate integrity [--json]` | Programs outside the package manager, from the scanner's last run |
| `pezate audit [--json] [--prev-head <file>:<seq>:<hash>]` | Check that the hash chain of the executor's audit log is consistent (this shows the log contradicts nothing; it is not proof that nothing was rewritten). With `--prev-head`, a value you kept off the host from an earlier `Next anchor:` line, it also checks that nothing up to that line was rewritten. It does not show the entries |
| `pezate audit --planner <plan_id\|plan_hash> [--json]` | Show the records of the planner's audit log for one plan: the requests sent to the AI, its answers and the affected packages the plan leaves out, with every value escaped. The planner's log is not authoritative, and its hash chain is checked on its own, not against the planner's genesis. At most 256 records and 4 MiB of log lines are shown |
| `pezate setup` | Start the guided first-time setup (see [First steps](#first-steps)); `pezate` with no arguments does the same until a configuration has been applied on this host. It runs `sudo` once, asks for the AI key, endpoint and model, shows what would be sent before anything is sent, creates or checks your approval key as you with `ssh-keygen`, and hands the proposed configuration to `pezate-config-apply --from-setup`, which writes it, registers the key and adds you to `pezate-admin` only after you approve them on a root screen; see [Run the guided setup](docs/getting-started.md#run-the-guided-setup). Exit status 5 (`setup_needed`) when the setup is needed but was not started (for example without a terminal), 6 (`setup_already_done`) when a configuration has already been applied, 26 (`setup_user_invalid`) when the system user `pezate-setup` or a line of `/etc/passwd` or `/etc/group` fails the launcher's check, 27 or 28 when your approval key could not be created or checked, 28 (`fds_inherited`) also when the setup was started with a file descriptor open other than 0, 1 and 2, 29 (`setup_stopped`) when it stopped before the root screen |
| `pezate --version` | Print the version, and the commit it was built from when known: `pezate <version> (preview, <commit>)`, for example `pezate 0.5.2 (preview, <commit>)`; otherwise `pezate <version>` |
| `sudo pezate-config-apply` | Turn the allowlist of units into polkit rules (polkit does not limit package updates; see [Limits we accept](docs/security-model.md#limits-we-accept)) |
| `sudo pezate-config-apply --auto-policy` | On a host declared Protect-0 with snapper: build the automatic-approval policy from fixed contents, show it, ask `y`, have `ssh-keygen` sign it as you with `~/.config/pezate/approval_ed25519`, check the signature and place it in `/etc/pezate/auto-approval/`; see [Automatic approval](#automatic-approval-protect-0-only) |

The manual pages `pezate(1)` and `pezate-config-apply(8)` (in [man/](man/)) describe every option, the exit statuses and the error codes. Commands that are planned are listed in [Planned for future releases](#planned-for-future-releases).

### Stopping and uninstalling

pezate runs on its own through two systemd timers; `pezate check` runs what both of them run, once, right away:

- `pezate-fetch.timer`, every hour: fetches advisories, checks which ones affect this server and writes procedures. It applies nothing.
- `pezate-scan.timer`, once a day: the discovery scanner (see [Software outside the package manager](#software-outside-the-package-manager)).

To stop for a while:

```sh
pezate pause                              # apply nothing new; pezate resume to continue
sudo systemctl stop pezate-fetch.timer    # fetch nothing until the next boot
```

To keep it stopped, also across reboots:

```sh
sudo systemctl disable --now pezate-fetch.timer pezate-scan.timer
```

This stops fetching, scanning and new procedures. The executor keeps running: procedures already approved are still applied, unless you also run `pezate pause`.

While either `pezate-fetch.timer` or `pezate-scan.timer` is disabled, `pezate check` refuses too (`check_timer_disabled`), so that nobody in the group runs pezate on a machine where it was stopped. A timer that is only stopped (`systemctl stop`) is still enabled and does not count. To run the work once by hand anyway, use `sudo systemctl start pezate-fetch.service` and `sudo systemctl start pezate-scan.service`.

To remove pezate:

```sh
sudo apt remove pezate    # remove the programs, keep the configuration
sudo apt purge pezate     # also remove the configuration file
```

`apt purge` removes `/etc/pezate/pezate.toml` too, but keeps the audit log, the state directories and the directories that still hold secret files (such as the AI API key), and prints the main directories it kept so that you can delete them by hand; other directories, such as `/var/lib/pezate-scan`, `/var/lib/pezate-notify`, `/var/lib/pezate-audit` and `/var/lib/pezate-runner`, stay too but are not listed; remove them by hand if you no longer need them. `/var/lib/pezate-audit` holds the audit record. pezate's snapshots are not removed either, and purge does not list them: pezate does not delete its snapshots (see [Rollback](#rollback)); remove them with snapper if you no longer need them.

With the diff backup (experimental), `apt remove` keeps its copies in `/var/lib/pezate-diffbackup/`, and `apt purge` deletes that directory, including the copies of configuration files, which may hold secrets. While pezate is restoring a procedure (`pezate-diffbackup-restore@<plan_id>.service`), removing or purging the package is refused, and `PEZATE_FORCE_REMOVE=1` does not override this; wait until the restore ends (see `pezate status`) and try again. When pezate cannot tell whether such a restore is running (`systemctl list-units` fails), removing or purging is refused as well; check with `systemctl list-units 'pezate-diffbackup-restore@*'` and try again. If the package is removed or upgraded while pezate is still saving the copy before a procedure (`pezate-diffbackup-save@<plan_id>.service`), the executor and that save are stopped and the procedure is not applied; after an upgrade, start the executor again with `sudo systemctl start pezated-exec.service`.

## Planned for future releases

Nothing in this section is in v0.5, and plans can change. Each version is released when its requirements are met, not on a set date. Upgrading from 0.x to 1.0 may not keep your settings or records.

### Planned for 1.0

- **Supported systems:** Debian 12 and later, and the Ubuntu LTS releases after 24.04 LTS, including 26.04 LTS (see the table under [Planned for 1.1](#planned-for-11)). A new restore point: LVM snapshots on Ubuntu and Debian when the volume group has room for them (a default Debian install leaves none, and setup and `pezate status` are planned to say how to make room; pezate does not shrink volumes itself; the `/boot` partition is outside them, so procedures that include a kernel update are still prepared for you to run).
- **Level-B steps** (script steps), for fixes that Level-A steps cannot express. Each script gets a dry run on a throwaway copy of the system and is reviewed by a separate auditor model, and steps in risky areas (users, sudo, SSH, firewall, the boot loader, repositories, pezate itself) need a second approval. What you are trusting is **the script you approve**.
- **Fixes that Level-B steps enable:** updating application dependencies, for one or two language ecosystems at first. Firmware, microcode and key replacements are prepared for you to run, not run by pezate.
- **Updates that migrate data** are applied when they stay within what the restore point covers, with a fixed warning that a rollback also discards data written since then; otherwise they are prepared for you to run.
- **Protect-2 (business) machines:** approved changes go through a trial run and are applied in stages. Hosts with no protection-level declaration are treated as Protect-2, so 1.0 applies changes on them too (v0.5 does not). On hosts declared Protect-3, pezate writes plans and reports but applies nothing.
- **Report only**, a third outcome next to apply after approval and prepared for you to run, chosen by the machine from where a change would write.
- **Software you built yourself** is found and reported in 1.0; rebuilding it is planned for a later release. Packages from a non-official repository, and packages whose files were changed after they were installed, are recognised and not silently replaced by an update. A local rebuild whose version is in no repository cannot be told apart from an older official build; pezate shows that fact, and `apt-mark hold` keeps such a package as it is.
- **Integrity check:** files that differ from what their package installed, and customised builds.
- **Approval and rollback:** a dry-run approval mode, `pezate rollback --cancel`, a way to reopen a plan that stopped because the checks after a rollback did not pass, and an opt-in mode without a restore point (`backend = "none"`) whose screens say that changes cannot be undone; even then, changes that take effect outside the machine, such as firmware updates or key replacements, are not applied but only handed over to you. Automatic approval extends to hosts declared Protect-1.
- **Unit allowlist:** the allowlist separates restart and reload from stop.
- **AI and notices:** model servers on your own network, and early notice of vulnerabilities listed in CISA KEV.
- **Workarounds in a fixed form**, as Level-A steps (SSH server options, kernel parameters), may come in 1.0 if they are ready; otherwise in a later release.
- A security review of the parts that run as root is planned before 1.0.

### Planned for 1.1

- **RHEL 9 and 10, Rocky Linux and AlmaLinux**, with LVM restore points, `.rpm` packages and a signed dnf repository.
- **Cloud disk snapshots** as restore points, including a way to restore from outside the machine when it no longer boots (planned for around 1.1).
- **Automatic approval extends to hosts declared Protect-2**, under a policy that an administrator signs; off unless configured.
- Apply-after-approval for components in locations that non-root users can write, by running the package tools as the owning user.
- Approval from Slack.
- The package signing key moves to hardware security keys before this release.
- Under consideration: build-id lookups against debuginfod, more AI API formats, and sending selected configuration data to the AI under strict conditions.

| Distribution | Versions | Planned for |
|---|---|---|
| Debian | 12 and later | 1.0 |
| Ubuntu LTS | 24.04 and later LTS releases, including 26.04 | 1.0 |
| RHEL and compatible (Rocky Linux, AlmaLinux) | 9 and later | 1.1 (with LVM restore points) |

### Later

- ZFS restore points (planned for 1.2), snapshots taken through the hypervisor for virtual machines on your own virtualization platform (planned for 2.0), a pezate package in Debian, and packages in EPEL together with the RHEL-compatible support.
- Under consideration: copying important data to a place outside the host (the cloud, for example) before updates that migrate data or that could leave the system unable to boot, rebuilding software you built yourself, workarounds taken from advisories, container images and image-based systems, and visibility and reports for Protect-3 machines.

### Managing many servers

A management server for approving and managing many pezate servers from one place is under consideration; details have not been decided. The agent described in this README works on its own without it.

## How pezate works inside

pezate is split into components, so that the part that talks to an AI model is not the part that changes the system.

### Components

- **Fetcher** (`pezate-fetch.service`, started every hour by a timer): fetches the latest advisories. It may not reach loopback, link-local, cloud metadata or private addresses (see [If names do not resolve](#if-names-do-not-resolve)).
- **Collector:** follows each fetch on its own and imports the advisories. It writes its own journal and audit log.
- **Discovery scanner** (`pezate-scan.timer`, once a day): reads the locations in `[scan] paths` without running anything, and reports programs outside the package manager to administrators (see [Software outside the package manager](#software-outside-the-package-manager)).
- **Planner** (`pezated-plan.service`, after each successful collector run): the component that talks to the AI model. It asks the model to investigate and write the procedure, works out from its own facts the list of affected packages that the procedure leaves out, and records every request and response in its audit log (see [AI model](#ai-model)).
- **Auditor**: runs today, with no model or with recorded answers. Its AI model, a separate model that reviews a normalized copy of each Level-B step, is *planned for 1.0* (see [Planned for 1.0](#planned-for-10)).
- **Executor** (`pezated-exec.service`): uses no AI and has no network access. It checks your signature, checks the procedure again against the current state of the server, takes the restore point, and carries out the steps through PackageKit, snapper and systemd. It decides from where a change would write whether it can apply it, or keeps it as one prepared for you to run. Its state and its hash-chained audit log are in `/var/lib/pezate-exec` and `/var/log/pezate-exec`, outside the snapshot.
- **Rollback helper** (runs as root, started only for a rollback): switches the system back to the snapshot taken before the procedure when pezate rolls back (see [Rollback](#rollback)).
- **Notifier** (`pezate-notify`): an unprivileged component that reads the executor's local queue of results and sends them (see [Notifications](#notifications)).
- **Command-line tools:** `pezate` for administrators, and `pezate-config-apply`, which root runs to turn the allowlist of units into polkit rules.
- **Guided first-time setup** (`pezate setup`, until a configuration has been applied): a root launcher, `pezate-setup-root`, which `pezate` starts through `sudo`, so your own sudo rights decide who may run it; parts that look at the system, show the screens and talk to the AI model, which run as the unprivileged system user `pezate-setup`; and `pezate-config-apply --from-setup`, which runs as root and writes only what you approve on its own screen, including registering the public half of your approval key and adding you to `pezate-admin` (see [First steps](#first-steps)). The setup runs `ssh-keygen` as you, not as root, to create or check your approval key; pezate does not read the private key.

### Privilege separation

- **The AI never holds root.** The components that talk to an AI model run as unprivileged system users. The component that changes the system uses no AI and has no network access, so it hands notifications to a separate notifier through a local queue.
- **The configuration is root's.** `/etc/pezate/pezate.toml` is owned by root and pezate's own processes can only read it, so neither the planner nor an AI model can widen the allowlist.
- **Secrets stay in their own files.** No pezate service user can open the AI key file; systemd hands a copy to each planner run. The webhook's files are readable only by root and the notifier.
- **Changes go through the system's own services.** The executor asks PackageKit, snapper and systemd to make changes. polkit limits which units it may manage; it does not limit package updates, so pezate's planner checks them against the package allowlist, and the executor also checks each package step against the packages you list (`allow.packages`): it refuses a procedure with a package step that your configuration does not allow (`package_not_allowed`) and checks again just before it runs.
- **Only administrators approve.** Approvals come from members of `pezate-admin`, signed with a key registered in `/etc/pezate/signers.d/`, which root owns. Paths found by the discovery scanner are shown only to administrators.
- **Network access is narrow.** The executor can open only local (Unix) sockets, which does not depend on cgroup BPF. The fetcher, the notifier and the planner may not reach loopback, link-local or cloud metadata addresses, and the planner may reach any public address; these service address restrictions (`IPAddressDeny=`) rely on cgroup BPF (see [AI model](#ai-model)). The fetcher, the notifier and the planner also check the addresses a name resolves to themselves (`fetch_address_refused`, `webhook_address_refused`, `ai_address_refused`), which does not depend on it.

The [Security model](docs/security-model.md) describes which parts run as root, what each component may reach, and what a component that has been taken over could do.

### The flow of one procedure

```
 advisories, scan -> match -> investigate & plan (AI) -> machine checks -+------------------------------> you review & sign
                                                                         +- planned: script dry run, audit -+          |
                                     snapshot <- re-check by the executor <--------------------------------------------+
                                        |
                                     apply -> health checks -> done, or roll back
```

## Risks of using AI for security work, and how pezate counters them

pezate asks an AI model to work from data about advisories and about your server, and some of that data comes from people you do not control. AI models can be wrong, and they can be misled by text an attacker controls. Text written to steer the model is called prompt injection: it could make the model propose a harmful step, or leave out a fix that is needed. pezate is built on the assumption that this will happen. It is designed to make such mistakes visible before anything runs, and to keep a way back when something slips through.

- **Untrusted text is kept away from the model that writes procedures.** Whether pezate trusts an input depends on who can write it, not on what it says. Logs are not read at all. See [What the AI reads, and how each input is treated](docs/ai-inputs.md) and [What is sent to the AI model](#what-is-sent-to-the-ai-model).
- **Machine-checked facts come first.** Before any AI-written explanation, the approval screen shows facts that pezate worked out mechanically:
  - what will change;
  - marks on risky operations;
  - affected packages that the procedure leaves out, which stay vulnerable after it runs;
  - what a rollback would not cover.

  The AI cannot remove these marks. The list of affected packages left out is computed by the planner, so a planner that has been taken over could write a false one.
- **What you sign is what runs.** You approve a procedure by signing it with your own key. The signature covers the exact content, and the executor checks it again against the current state of the server just before it starts. An executor that has been taken over could still upgrade installed packages without approval; see [Limits we accept](docs/security-model.md#limits-we-accept).
- **The AI never holds root.** The planner runs as an unprivileged system user, and the executor uses no AI (see [Privilege separation](#privilege-separation)).
- **By default, every change is paired with a rollback plan.** pezate takes a restore point before it changes anything, and refuses to apply changes where it cannot take one. On Protect-0 hosts without snapshots, diff backup (experimental) saves what a procedure changes, but it cannot fully roll back a change (see [Diff backup (experimental)](#diff-backup-experimental)). There it still investigates and writes procedures, and it says what is missing. When the executor finds, as a procedure arrives, that it cannot roll the procedure back, it does not apply it; it keeps it as one prepared for you to run (see [What pezate can fix](#what-pezate-can-fix)). In this version, with snapper (the default), a host that has been rolled back takes no more plans to apply, and `pezate status` says so. A rollback itself can fail; see [Rollback](#rollback).
- **What the planner sends is logged.** Everything the planner sends to and receives from the AI goes to the planner's hash-chained audit log, and every check, signature and action of the executor goes to the executor's. The guided setup's one request is not kept there; see [What the guided setup sends](docs/ai-inputs.md#what-the-guided-setup-sends).
- **The same rules on every machine.** Protection levels do not relax how pezate keeps untrusted text away from the AI (see [Protection levels](#protection-levels)).

pezate's source code is public so that you, and anyone else, can audit how it uses AI: the prompts, how inputs are assembled, how outputs are checked.

These safeguards reduce the effect of AI mistakes; they do not remove it. The [Security model](docs/security-model.md) describes what pezate assumes, the attacks it is designed against, and the limits it accepts; see [Limits we accept](docs/security-model.md#limits-we-accept).

## Appendix: notes kept from the earlier layout

Earlier drafts of this README were laid out differently. This appendix keeps the notes from that layout that are not repeated in the same form above.

### Where the earlier sections are now

- What pezate does: [The problem, and how pezate solves it](#the-problem-and-how-pezate-solves-it)
- How pezate limits the impact of mistakes: [Risks of using AI for security work, and how pezate counters them](#risks-of-using-ai-for-security-work-and-how-pezate-counters-them)
- Quick start (preview): [Install and first steps](#install-and-first-steps)
- Status: [This is a preview](#this-is-a-preview)
- Two kinds of steps: [Level-A (standard steps)](#level-a-standard-steps), and Level-B (script steps) under [Planned for 1.0](#planned-for-10)
- How it works: [The flow of one procedure](#the-flow-of-one-procedure)
- Supported systems (planned for 1.0): [Supported systems and restore points](#supported-systems-and-restore-points) for v0.5, and the table under [Planned for 1.1](#planned-for-11)
- Managing many servers (planned): [Managing many servers](#managing-many-servers)

### From "What pezate can fix": the kind of steps for each kind of fix

- Packages from your distribution or another official repository: Level-A
- Settings that can block a vulnerability (SSH server options, kernel parameters, kernel modules): Level-A *(planned for 1.0)*
- The kernel: prepared for you to run (`boot_outside_snapshot`), as in the table above
- Software you built yourself, application dependencies, firmware and microcode, keys, certificates and passwords that may have leaked, and updates that migrate data: Level-B
- In v0.5, pezate writes only Level-A steps, so the rows whose kind is Level-B are *planned for 1.0*.
- How each kind was to be fixed: settings that can block a vulnerability, by a workaround in a fixed form; software you built yourself, or built with your own changes, by rebuilding it with the fix, keeping your changes; application dependencies (language packages, jar files and similar), by updating or replacing the dependency; firmware and microcode, by updating them (for example with fwupd); keys, certificates and passwords that may have leaked, by replacing them; and updates that migrate data (for example a database major version), by making a full backup first and then updating, without relying on the snapshot alone.
- Where other users can write (for example an application's own virtual environment, `node_modules`, `vendor` or WordPress plugins), preparing the fix for you to run instead, even when it could be restored, is *planned*, and so is fixing it as that user.

### From "Software outside the package manager"

- *Planned:* running a scan on demand (`pezate integrity --now`).

### From "Commands": planned commands and options

| Command | What it does |
|---|---|
| `pezate plan [--no-collect]` *(planned)* | Create a procedure now and show it (does not apply) |
| `pezate stats` *(planned)* | How often Level-B steps were needed, and why (stays on your server) |
| `pezate approve <plan_id> [--key <path>]` | `--in-window` is planned |
| `pezate pause` | `pause --wait` is planned |
| `pezate integrity [--json]` | `--now` is planned |

### From "Planned for future releases": earlier details

- Level-B steps, as designed: on by default (`[level_b] enabled = false` turns them off); the script may write only where its dry run wrote, and the approval screen shows the differences found in the dry run; the auditor reviews a normalized copy, with comments removed and names replaced, which is the exact script that is signed and run, and you see both versions, which pezate checks match; each script starts with a list of what it will do, written by the AI, and pezate shows below it what it found in the script itself and marks what the list leaves out (rely on pezate's list, not on the AI's); network access is limited to sources you trust; and the planner refuses scripts that use systemctl verbs that change unit files, what is enabled or the service manager, for example `enable`, `disable`, `daemon-reload` or `mask` (`systemctl_verb_refused`); it gives the model the reason and asks it to try again, at most twice, and if every try is refused, no procedure comes from it.
- Changes to the locations that Level-A steps can never write to are planned to need a Level-B step and the second approval, in which you explicitly open that location.
- Automatic approval: v0.5 has it for hosts declared Protect-0 (see [Automatic approval](#automatic-approval-protect-0-only)); 1.0 extends it to Protect-1 and 1.1 to Protect-2. It covers only package updates from your distribution's security repository, with the restarts and checks that go with them. A procedure that edits files, holds, stops or enables anything, adds or removes packages, or carries any risk mark always goes to a person. An upgrade that would pull in a package that is not installed yet is prepared for you to run instead. If an automatically approved change fails, pezate starts a rollback, turns automatic approval off and notifies you. `auto-kev` comes later.
- Earlier items with no release set: deleting old snapshots automatically; maintenance windows (`pezate approve --in-window`); holding a package; checking the dependencies of the units pezate does not stop; `pezate stats`, `pezate integrity --now` and `pezate pause --wait`; `pezate status` showing unpatched vulnerabilities, priorities and procedures the auditor has not answered for; a separate reader model that answers only with fixed fields for the text of official advisories; listing affected packages, their CVEs and whether they are known to be exploited without the AI; fetching EPSS and CVSS values; looking at configuration files other than those of the affected packages; checking other programs that the scanner identifies against public vulnerability data; and email notifications.

## Your decision, your responsibility

Declare the protection level of each machine honestly: pezate cannot tell that a machine matters more than you said.

pezate does not apply anything until a person approves it, unless you have declared a host Protect-0 and signed an automatic-approval policy for it yourself. Before you approve, it shows you the exact steps, what they will change and how a rollback works for them; what the AI was given is in the planner's audit log (`pezate audit --planner`). pezate is designed to reduce the effect of AI mistakes, but it cannot remove the risk entirely. Which model to use, what pezate may read, whether to turn on automatic approval, and whether to approve each procedure is your decision.

pezate is provided under the [Apache License 2.0](LICENSE), "AS IS", without warranties of any kind; see sections 7 and 8 of the license.

## More

- [Getting started](docs/getting-started.md)
- [Security model](docs/security-model.md): assumptions, safeguards, attack types and the limits pezate accepts
- [What the AI reads, and how each input is treated](docs/ai-inputs.md)
- [Data sources and attribution](docs/data-sources.md)
- [Contributing](CONTRIBUTING.md): contributions are accepted under the [Developer Certificate of Origin](https://developercertificate.org/) (`git commit -s`).
- [Use of the pezate name](TRADEMARKS.md)
- For questions and feedback, use [Discussions](https://github.com/pezate/pezate/discussions).
- To report a security problem, see [SECURITY.md](SECURITY.md). Please do not use public issues for that.

## License

[Apache License 2.0](LICENSE)
