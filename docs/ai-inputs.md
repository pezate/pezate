# What the AI reads, and how each input is treated

> [!NOTE]
> **Preview release: for test, development and personal machines (protection levels Protect-0 and Protect-1) only. Do not use pezate, or the procedures it writes, on business or production systems (Protect-2 and above).** This page describes what it sends and reads now, and marks what is *planned*. It will be updated as pezate changes.

pezate uses AI models to investigate how a server is set up, propose a strategy, write the update procedure with its rollback, and write a risk assessment for you to review. A model can be misled by text that an attacker managed to put in front of it - this is called *prompt injection*. pezate does not claim that its models cannot be fooled. Instead, it tries to make them hard to fool, is designed to keep the most easily poisoned text away from the model that writes procedures, aims to catch what slips through with mechanical checks and your approval, and lets you see exactly what each model reads.

This page lists every place the AI reads from, who can write to it, how risky it is, and how pezate treats it. We publish it so that you can judge the risk for your own environment.

## The three rules

1. **Trust is decided by who can write the input, not by what it says.** Today pezate checks owners and permissions in these places: its configuration, the approvers' keys and the trusted sources must belong to root and not be writable by group or others (see [Poisoning a root of trust](security-model.md#poisoning-a-root-of-trust)); dpkg's list of an affected package's configuration files is read only when it is owned by root and not writable by group or others, and for each of those files the planner sends who can write it (see the table below); and the discovery scanner reports programs that users other than root can write, or that sit below a directory those users can write (see [Software outside the package manager](../README.md#software-outside-the-package-manager)). As a general rule, pezate is designed to check *(planned)* the owner and permissions of every file it reads *and of every directory above it*. If anyone other than root can write it, it is treated as *untrusted*, whatever its content. When in doubt, it is treated as untrusted. (How ACLs, bind mounts and symbolic links are handled is planned / under verification.)
2. **Untrusted text is kept away from the model that writes procedures.** pezate is designed to use two separate roles *(planned)*. Until the reader is available, untrusted text is not given to any model.
   - a **reader** model may look at untrusted text, but can only answer with a small, fixed set of fields (for example "which kind of workaround is this: `disable_module`, `config_change`, `none` or `other`"). pezate checks every value against a list or a character set, and discards anything else. Text the reader writes outside those fields is not passed on.
   - a **writer** model, which writes procedures, only sees trusted inputs and the checked fields from the reader.

   This follows the publicly described ["dual LLM" pattern](https://simonwillison.net/2023/Apr/25/dual-llm-pattern/).
3. **The contents of configuration files are not sent.** Configuration files often contain passwords, tokens and keys. In this version, pezate does not send the contents of any configuration file to any model. For the configuration files of the packages an advisory affects, as listed by dpkg, it sends only each file's name, its kind and permission bits, whether the root user and group own it and who can write it, found without opening the file. Other configuration files are not looked at yet *(planned)*. A test checks that contents are not sent. Secrets (keys, passwords, tokens) are not sent. Files that only root can read, such as `/etc/shadow` and private keys, are not read at all. Everything the planner sends to a model is recorded in the planner's audit log, `/var/lib/pezate/audit.jsonl` (the guided setup's one request is not kept there; see [What the guided setup sends](#what-the-guided-setup-sends)); `pezate audit --planner <plan_id>` shows, escaped, what it holds about one plan.

In this version Level-B steps (script steps) are not run: the planner does not offer them, and the executor refuses any procedure that has one. The auditor runs today, with no model or with recorded answers only: a procedure with a script step is then marked not reviewed. The AI model for the auditor is *planned* for 1.0. What follows about Level-B steps, the auditor's model, the dry run and the sandbox is the *planned* design.

Level-B steps are also reviewed by a separate **auditor** model. It sees the same normalized script that will be signed and run. Comments are removed and variable names are replaced, so they cannot be used to persuade it. Values - paths, file names and the content of files being written - cannot be replaced, and can still contain persuasive text; pezate marks values that look like words and lists machine-checked facts next to each value. The auditor can only add warnings; it cannot remove warnings or make approval easier, and pezate does not show "no issues found".

**The auditor is not a security boundary.** It can be misled or miss things, and because it is open source, an attacker can test against it in advance. The actual safeguards are the mechanical checks, the sandbox, the dry-run comparison and your approval.

None of the components that talk to a model run as root. In this version, of the components that talk to a model, only the planner (`pezated-plan`) has network access, and it is not yet limited to the model endpoint you configured: its service denies local, link-local, multicast, cloud metadata and private network addresses, but it can reach public internet addresses and use name resolution (so data could also leave through DNS lookups). Limiting it to your configured endpoint is *planned*. The auditor's service has no network access in this version. Once Level-B steps run (*planned*), **Level-B steps that you approve will run as root**, inside a sandbox: no network, protected locations read-only, and only the locations written during the dry run writable. Approving a Level-B step will mean trusting that script within those limits.

## What one model request contains

The planner talks to one endpoint, `[ai] endpoint` with `/chat/completions` added, over the OpenAI-compatible chat completions API. Each request is one HTTPS `POST` to port 443 (TLS 1.2 or later, checked against the system's certificate store, no proxy, no redirect followed). The planner refuses an endpoint whose name resolves to a loopback, private, link-local or cloud metadata address (`ai_address_refused`).

- **Header lines:** `Host`, `Authorization: Bearer <your API key>`, `Content-Type: application/json`, `Accept: application/json`, `Content-Length`, `User-Agent: pezate/<version>` and `Connection: close`. Nothing else, and no compression is asked for.
- **Body:** `model` (your `[ai] model`), two `messages`, `max_tokens` set to 16000 and `stream` set to `false`. The first message, with the role `system`, is pezate's fixed instructions. The second, with the role `user`, is a fixed sentence followed by the facts as one JSON document between the lines `BEGIN FACTS` and `END FACTS`, and, when `[ai] language` names a language other than English or `other`, one more fixed sentence that asks for the explanation in that language. The facts hold the procedure's header (the plan ID, this host's random ID, when the plan was made and when it expires, and a hash of the package list), the affected packages with their versions, fixed versions and CVE IDs, your allowlists, the running kernel's release, counts from the discovery scanner, the names, kinds, permission bits and ownership of the affected packages' configuration files (not their contents), and fixed codes and numbers. The facts are at most 48 KiB, and the whole body at most 256 KiB. No sampling settings, tools, response format or user id are sent.
- **The apt package lists are not sent.** Before the request is built and sent, the planner reads the lists apt downloaded (`/var/lib/apt/lists`). What it reads is used only to check the model's answer (the target version of each upgrade) and to decide whether the model needs to be asked again; no name, version or other text from the lists is in any request.
- **The key** is read only from the copy systemd hands to the run, goes only into that header line, and is not written to any log or error message.

What the planner accepts back:

- At most 16 KiB of header and 1 MiB of body. An answer with any `Content-Encoding`, or sent in chunks, is refused.
- Only a `200` answer is read. For any other status, the body is not read, and the run stops with a code such as `ai_unauthorized` (401 or 403), `ai_rate_limited` (429) or `ai_server_error` (5xx).
- The body must be strict JSON with exactly one choice, a `finish_reason` of `stop`, no `refusal` and a text `content`. The text then goes through the same checks as every procedure.

Limits on calls, fixed in this version, not settings:

- A call is one request that was started, including retries. At most 6 calls in one run, and at most 48 in any 24 hours. The times of the calls are kept in `/var/lib/pezate/ai-calls.json`, and each call is written there before it is made. If that file cannot be used (for example, it is writable by others), no call is made until you delete it.
- When a limit is reached, nothing is sent, the run stops (`ai_budget_run` or `ai_budget_day`), and the planner's audit log records `model_budget_exceeded` with the count, the limit and, for the 24-hour limit, when a call is possible again.
- A request is sent again only when it never left the host: the name lookup failed, the connection failed, or the connection took longer than 10 seconds. It is sent again at most `[ai] retries` times (0 to 3, default 2), after 2, 8 and 8 seconds. An HTTP error, including 429 and server errors, a certificate failure, and anything that happens after the request started to go out, end the run, because the provider may already have done, and charged for, the work.
- Connecting may take up to 10 seconds. Sending the request and reading the answer together must end within `[ai] timeout_sec` after that (10 to 300 seconds, default 180). All calls of a run must end within 13 minutes of its start; a call that would not fit is not started (`ai_run_deadline`).
- When there is nothing to plan, no model is called.
- When nothing changed since the last plan, the model is not asked again. The call is skipped only when the previous run's plan was accepted by the executor, the executor still shows that plan as waiting for approval (`pending`) when the planner asks it on its plan socket, the request is the same, and the call that made that plan was less than 23 hours ago. "The same" is decided by a SHA-256 key over the backend's name, the model name, the endpoint as written in `[ai] endpoint`, the procedure format, the script format, the planner's version, the SHA-256 of the whole configuration file, and the full request with the plan id set to `pp-unchanged` and `created_at` and `expires_at` set to `1970-01-01T00:00:00Z`. A skipped run makes no call, counts toward no limit, writes no plan, logs `planning_unchanged` in the audit log, and prints:

  ```
  nothing changed since the plan waiting for approval, so the AI is not asked again (planning_unchanged): <plan-id>
  ```

- In every other case the model is called, and `model_backend` in the audit log records why as `last_request`: `previous_not_plan` (the previous run did not end with a plan waiting for approval, for example after a failed call, a refused answer, a call limit, a failed submission or a plan stored for a person to run), `request_changed`, `recall_after_23h`, `clock_went_back`, `previous_plan_not_waiting` (the executor shows the plan in another state, such as approved, awaiting a second approval, rejected, expired, applied or rolled back), `previous_plan_state_unknown` (the executor cannot be asked: it cannot be reached, does not know the plan, or gives no answer within 5 seconds), `key_unavailable`, `ai_last_request_missing` or `ai_last_request_bad`. With `previous_plan_not_waiting` and `previous_plan_state_unknown`, `previous_plan_state` gives the executor's state word or the failure's code. The executor's answer is used only for this decision and is not sent to the model.
- While runs are skipped, no connection to the AI endpoint is made, so an endpoint that stopped answering or a TLS problem on the connection is not noticed for up to 23 hours (the key and the local settings are still read at every run). After 23 hours the model is called again even when nothing changed, an hour before the planner would be reported as without an AI success for 24 hours.
- The record for this is `/var/lib/pezate/ai-last-request.json` (mode 0600, at most 1 KiB). It holds only the key, how the last run ended, the time of the call, the plan's id and the number of runs skipped in a row; not the request, the facts or the answer. Before every call it is first marked as ending without a plan, and only a plan the executor accepted marks it as waiting, so one failed or refused run makes the next run call the model. When the file is missing, the model is called. When it cannot be used (a link, not a regular file, owned by another user, writable by group or others, over 1 KiB, or not a valid record), the model is called and the planner prints:

  ```
  pezated-plan: warning: ai_last_request_bad: the record of the last request cannot be used, so the AI is asked; remove it and the next plan writes it again
  ```

  When it cannot be written, the planner prints the line below, and the next run calls the model:

  ```
  pezated-plan: warning: ai_last_request_write_failed: the record of the last request could not be written; the next run asks the AI
  ```

  Unlike `/var/lib/pezate/ai-calls.json`, this file does not stop a call. The path is fixed: a run that would call the endpoint refuses `--ai-last-request` and `PEZATE_PLAN_AI_LAST_REQUEST` (`ai_last_request_override_refused`), which are for tests with recorded answers.
- On a host that is not declared Protect-0 or Protect-1 in `[host] protection_level` (written `"PL0"` or `"PL1"` in the configuration; including one with no declaration), no model is called and nothing is sent.

What the planner's audit log, `/var/lib/pezate/audit.jsonl`, records about the model:

- `model_backend`: the endpoint's host name (not its path), the model name, the timeout, the number of retries and the connection timeout (`connect_timeout_sec`); why the model is asked (`last_request`); for some of those reasons, the executor's state of the previous plan or the code of the failure to ask it (`previous_plan_state`); and `last_request_write` when the record of the last request could not be updated.
- `model_request`: each request's instructions and facts in full, with its SHA-256.
- `model_response`: each answer's text in full when it is at most 32 KiB (a larger one by its SHA-256 and size only), with the token counts the provider reported, the HTTP status and the number of tries.
- `model_error`, `model_transport_retry` and `model_setup_failed`: fixed codes and numbers only, never the provider's text or the key.

## What the guided setup sends

The guided first-time setup is started by `pezate` with no arguments, until a configuration has been applied on this host, or by `pezate setup`. It also creates or checks your approval key and, after your `y` on the root screen, registers its public key and adds you to the `pezate-admin` group; your user name and public key are not sent to the model. When `[host] protection_level` of `/etc/pezate/pezate.toml` declares a level, the setup keeps it; when none is declared, the setup asks you to choose one, and the root screen asks you to approve it. The level is not sent to the model, and the model's proposal cannot name it; see [Run the guided setup](getting-started.md#run-the-guided-setup). It asks the model you chose for one configuration proposal, once; there are no follow-up questions. This section describes what its code sends.

Nothing is sent before a consent screen. Setup first checks the facts (see below), then asks which AI service you use (OpenAI, Anthropic, or another service with an OpenAI-compatible Chat Completions API), the API key, the endpoint (set by the setup for OpenAI and Anthropic, typed for another service) and the model name (a suggested default for Anthropic only), and then shows the consent screen: the endpoint as set or typed, its host name, the model, one line for each key of the facts with a fixed label (for packages, units and listening ports, only the number of entries; the full lists are in the exact bytes), what else is sent, and the provider's terms. The fixed texts of that screen are:

```
Before anything is sent, read what will be sent and where.
Endpoint: <endpoint>
Destination host: <host>
Model: <model>
These facts about this server are sent, and nothing else from it (label [key in the data]):
  <label> [<key>]: <value>
Also sent: the model name and the language the AI is to write in. Your API key is sent to the destination host only, in the request header. The provider also sees the network address the request comes from, and the pezate version in the request header.
The AI part adds only a fixed public instruction text to the request: the system prompt in the source of pezate-setup-ai (prompt.rs).
The AI provider's terms and data policy apply to what is sent. You must have your own account with that provider and accept its terms yourself; pezate cannot accept them on your behalf.
Send these facts? Press Enter or type y to send, n to stop, v to view the exact bytes sent [Y/n/v]: 
```

The setup shows its fixed texts in the language you choose, and the install script in the language of your locale. These translations have not been checked by a person; the English text is the reference, so if a translation is unclear or seems to say something different, run pezate again and choose 1 (English). This page shows the English texts.

Typing `v` prints the exact bytes sent as the facts, on one line between `The exact bytes sent as the facts (one line):` and `(end of the exact bytes)`, and asks again; the facts sent are those bytes, unchanged. Enter alone or a lowercase `y` sends. `n`, `N` or `no` sends nothing: setup prints `Nothing was sent.` and the way to configure by hand (`To configure by hand, edit /etc/pezate/pezate.toml and run: sudo pezate-config-apply`). Any other answer (`Y` and `yes` included) asks again. The end of input stops the setup and sends nothing. Input typed before the question is shown, such as Enter pressed while the screen was being drawn, is dropped and never answers it. If you press Enter without a key, the setup stops there: the AI is not used and nothing is sent.

### Where it goes

- To the `[ai] endpoint` you chose during setup, with `/chat/completions` added, over the same OpenAI-compatible chat completions API and the same HTTPS client as the planner: port 443, TLS 1.2 or later, checked against the system's certificate store, no proxy, no redirect followed. Every address the name resolves to must be public; setup does not offer an endpoint on a loopback, private, link-local or cloud metadata address in this version.
- One request, and at most two in all. The same request, byte for byte (the same facts, to the same endpoint, with the same model and key; nothing of the first answer), is sent a second time only in one of two cases, and never in both: the first did not leave the host (the name lookup failed, the connection failed, or connecting took longer than its limit), or the answer was not in the form of a proposal (not JSON, not an object, or not of the proposal's schema; setup then prints `The AI answer was not in the form pezate reads; asking the AI once more.`). An answer that proposes something pezate does not allow, or is too large, is not asked for again. Everything must end within 150 seconds. After an answer that was not in the form of a proposal, the second request is sent when at least 30 seconds of the 150 are left, and gets only the time that is left; with less, setup stops with `setup_ai_answer_unreadable`.
- What setup sends is processed under that provider's terms and data policies, not pezate's. You need your own account with that provider and must have accepted its terms yourself; pezate cannot accept them for you.
- The provider also sees the network address the request comes from, and the pezate version in the request header.

### What is sent

- **Header lines:** the same as the planner's: `Host`, `Authorization: Bearer <your API key>`, `Content-Type: application/json`, `Accept: application/json`, `Content-Length`, `User-Agent: pezate/<version>` and `Connection: close`.
- **Body:** `model` (the model name you chose), two `messages`, `max_tokens` set to 16000 and `stream` set to `false`. No sampling settings, tools or user id are sent.
- **The first message**, with the role `system`, is setup's fixed instructions. It is the same on every host and is published in the source: `crates/pezate-setup-ai/src/prompt.rs` (`SYSTEM_PROMPT`).
- **The second message**, with the role `user`, holds three parts: one sentence that names the language for the proposal's reasons and summary (English, Simplified Chinese, French, German, Spanish, Japanese or Korean, or, for Other, the language name you typed: 1 to 32 ASCII letters, spaces and `-`, with no space at either end); one fixed sentence; and the facts, as one line of JSON between the lines `<<<PEZATE-UNTRUSTED-DATA-BEGIN>>>` and `<<<PEZATE-UNTRUSTED-DATA-END>>>`.

The facts (`pezate-setup-facts/1`) are collected by `pezate-setup-inspect`, which runs as the unprivileged system user `pezate-setup`, has no network code, writes no file and reads only files any user can read. It collects this closed list and nothing else:

| Key | What it holds | Where it comes from | Limit |
|---|---|---|---|
| `os` | `id`, `version_id`, `version_codename`; each `[a-z0-9._-]`, 1 to 32 characters | `ID`, `VERSION_ID` and `VERSION_CODENAME` of `/etc/os-release` (or `/usr/lib/os-release`); no other line | one each |
| `package_manager` | `apt`, `dnf`: true or false | whether `/usr/bin/apt-get` and `/usr/bin/dnf` exist | - |
| `packages` | installed package names (`[a-z0-9][a-z0-9+.-]`, 2 to 100 characters) and versions (`[A-Za-z0-9.+~:-]`, 1 to 128) | the dpkg status database, `/var/lib/dpkg/status`: name, version and status only; descriptions are not read | 5000 entries, 64 KiB |
| `units` | names of units listed in `*.wants` directories, not every enabled unit (`[A-Za-z0-9:_.@-]`, up to 255 characters, ending in a known unit type) | names in the `*.wants` directories of `/usr/lib/systemd/system` and `/etc/systemd/system`; no unit file is opened. Units pezate refuses to touch are left out and only counted | 1000 names, 64 KiB |
| `listening` | port number (1 to 65535) and `tcp` or `udp` | `/proc/net/tcp`, `tcp6`, `udp`, `udp6`; the address is not kept | 256 |
| `snapper_configs` | snapper configuration names (`[A-Za-z0-9_-]`, 1 to 64 characters) | file names in `/etc/snapper/configs/`; no file is opened | 16 |
| `root_fs` | the type of `/` (a word from a fixed list, or `other`) and `top_level`, `subvolume` or `not_btrfs` | `/proc/self/mountinfo` | - |
| `fstab` | `root_entry` (true or false) and `root_type` (a word from the fixed list) | `/etc/fstab`: only whether a line mounts `/`, and its type | - |
| `swap` | `none`, `partition`, `file`, `mixed` or `other` | the `Type` column of `/proc/swaps` | - |
| `tools` | `btrfs`, `needrestart`, `packagekitd`, `polkitd`, `snapper`, `ssh_keygen`: true or false | whether fixed program paths exist | - |
| `dropped`, `refused`, `over_limit`, `unread_entries` | numbers only: values that did not fit their rule, refused unit names, entries past a limit, directory entries that could not be read | - | - |
| `unread` | words from a fixed list naming each source that was missing or could not be read (for example `fstab`, or `dpkg_status` with a fixed reason) | - | - |
| `schema` | the fixed text `pezate-setup-facts/1` | - | - |

- A value that does not fit its rule is dropped and only counted; it is not cut, escaped or repaired. On a host without the dpkg status database, `packages` is empty and `dpkg_status` is listed in `unread`.
- Package and unit names can include names your organization uses, such as in-house packages and services; they are sent to the endpoint you chose.
- Because addresses are not collected, a port that listens only on `127.0.0.1` or `::1` is not told apart from one open to the network, and the `udp` entries also include ports that a client program has bound.
- The facts are checked again before they are shown. The part of setup that shows the consent screen, which does not trust the collector, takes off the one trailing newline and then requires printable ASCII only, no backslash, exactly the `pezate-setup-facts/1` shape (no unknown, missing or repeated key), every value to pass the collector's own character rule and every list to stay within its limit, and no `PEZATE-UNTRUSTED-DATA`, the word of the marker lines around the facts, in any ASCII case (the part that talks to the model refuses such facts too, so they are not offered for sending). Any failure refuses the whole facts: nothing is dropped at this point, so the bytes shown stay the bytes sent. Setup then stops before it asks for the key, and nothing is sent (`facts_invalid`).
- After you answer yes, the part of setup that talks to the model checks the facts once more as a whole: printable ASCII only, no backslash, neither marker line, and exactly one JSON object. If that check fails, nothing is sent (`setup_ai_facts_bad`).

### What is not sent

- **The API key is not part of what the model reads.** It goes only into the `Authorization` header line to the endpoint you chose, not into either message; a test checks that the key appears once in the request, in that line, and nowhere in the body. An answer that contains the key, in any letter case, is refused, so that it is not shown on the screen or written to the configuration.
- **Your current `pezate.toml`.** Setup reads it to show you the difference, but none of its values are passed to the part that talks to the model, which receives only the endpoint, the model name, the language, the key and the facts.
- **Not collected at all:** host names, IP addresses (including the addresses ports listen on), user names, anything under `/home`, package descriptions, READMEs, logs, environment variables, keys, and the contents of configuration files, unit files and snapper configurations. Of `/etc/fstab`, only whether a line mounts `/` and its type are kept. A test checks that the test machine's host name and the values of its environment variables do not appear in the request.

### How the answer is used

- The proposal is data. The part that shows it reads it again with the same strict reader as the part that talks to the model. The model's summary and reasons are shown after the fixed lines `Information from the AI is shown with "AI>" at the start of each line.` and `pezate checks only the form of these lines, not whether they are right.`, with `AI> ` at the start of every line of them, wrapped lines included (no line of pezate's own starts with it); the marks on each change are decided by pezate from the values before and after, not from the model's words. A refusal from the model's side is shown only as a fixed code.
- The proposal goes through the same strict checks as a configuration you write by hand, and stricter ones for the AI settings: a failed check of the endpoint or the key stops the setup, where for a hand-written configuration it is only a warning. If it fails them, setup stops, shows which setting failed, and points you to writing the configuration by hand.
- The model can propose only a fixed list of settings: the allowlists of packages, units, sshd options, sysctl keys and kernel modules to block, and whether all security updates are allowed (`[allow] packages_all_security`), but not the allowed file paths; whether Level-B steps are on (`[level_b] enabled`, which has no effect in this version, as Level-B steps are not run), the second signer (only towards requiring another person), the rollback mode, the snapper configuration name and retention, and the health checks. Who approves, the `pezate-admin` group, the AI endpoint, model and key, the repositories, the language and the notifications are set by you only; a proposal that changes any of them is refused as a whole. The model's proposal cannot name the protection level. The level comes from `/etc/pezate/pezate.toml` when it declares one, and the setup does not change it; otherwise it is the number you type in the setup's own question, which `pezate-config-apply` takes only if this server offers that level and shows on its own line for your `y`. `pezate-config-apply` cannot see which number you typed, so compare the level on the root screen with the one you chose. The approval key and the group change that the setup offers come from the root launcher, not from the proposal. A proposal that asks questions back is also refused.
- A change that widens what pezate may do, turns off a capability that protects, lowers protection (rollback, snapshots, health checks) or removes a setting is marked `[WIDEN]`, `[NARROW]`, `[LOWER]` or `[REMOVE]`. Every change, marked or not, is asked on its own: Enter alone or `y` includes it, `n` leaves it out.
- The proposal cannot set the restore method (`[snapshot] backend`). On a host declared Protect-0 whose `/` is not btrfs, the experimental diff backup may be offered, but by `pezate-config-apply` itself, from fixed code, not by the model. It is added only if you accept that offer and again confirm it among the marked changes.
- Setup shows the resulting change to your configuration and hands it over. Then `pezate-config-apply`, running as root, shows its own difference, asks about each marked line and then about the whole change (Enter alone or `y` approves), and only then writes it. A change of the AI provider, endpoint or model is marked `[DESTINATION]` there and asked on its own. `n`, or the end of input, writes nothing. The model does not write the configuration.
- The proposal can still be wrong for your machine. pezate checks its form and the same rules as a hand-written configuration, not whether its choices are right. Read the difference before you approve it.

The API key:

- is read with terminal echo and line editing off (`ECHO`, `ECHONL` and `ICANON`) and is not shown: one `*` is written for each character typed or pasted, so its length is visible while it is typed; it must be 1 to 512 printable ASCII characters without spaces;
- is handed to the part that talks to the model only after you answer yes (Enter alone or `y`) on the consent screen;
- passes only through pipes and socket pairs between pezate's own processes, and is not written to any file on the way;
- is held in buffers that are overwritten with zeros when they are dropped (best effort: copies the kernel keeps, such as the terminal's line buffer and socket buffers, are out of reach);
- is sent only to the endpoint you chose, in the `Authorization` header line, as described above;
- reaches `pezate-config-apply` only in the setup's hand-over (the `ai_key` value), through the launcher's pipe, and is stored by it in `/etc/pezate/ai.d/api-key`, owned by root with mode 0600 (checked after the write), and not in `pezate.toml`, command-line arguments, environment variables or logs.

The parts of setup that talk to you and to the model write no file and log nothing. In this version, setup does not keep the full request and answer. Only when you approve and the configuration is written, `pezate-config-apply` sends one line to the system log (`/dev/log`): the hashes of the old and new configuration, the number of changes and of marked changes of each kind, the names of the settings that changed, each lowered setting with its fixed value before and after, the user id that sudo names, whether a key was written, whether the snapper configuration was created and the executor's user added to its `ALLOW_USERS`, whether the executor was restarted, and the protection level written; when the setup offered an approval key, also your user name, the fingerprint of that key, the file in `/etc/pezate/signers.d/` that holds it and whether you were added to `pezate-admin`. It holds no text value of the configuration (so not the endpoint or the model name), no public key and not the AI key. Any local process can write a line with the same tag to the system log, so the line is a record, not a proof. You can still write the configuration by hand without setup, for example when you have no AI key.

## Trust levels

| Level | How pezate decides | Given to the writer model? | Given to the reader model? |
|---|---|---|---|
| **Trusted** | Data protected by a signature, or files in locations only root can write that come from a package or were placed by root | Yes (for configuration files: names, kinds, permission bits, owners and classification only) | - |
| **Partly trusted** | Structured fields from official security sources, after pezate has validated their format | Yes, as validated values | - |
| **Untrusted** | Everything else - in particular anything that a non-root user can write, directly or through a parent directory | **No** | Yes, and it can only answer with fixed fields |

In this version, the contents of configuration files are not given to any model, whatever their level; only their names, kinds, permission bits, owners and classification are.

## Every input, one by one

Risk reflects who can write the input and how little effort it takes.
In the last column, "-" means the behaviour is fixed and cannot be changed by configuration. This is deliberate: there is no planned setting that passes untrusted text to the writer model. There is no reader model in this version: where a row says "reader only", the text is given to no model.

In every case you can also: choose which directories the discovery scanner looks through (`[scan] paths`), review exactly what was sent to a model and what it answered (run `pezate audit --planner <plan_id>` as root, which shows the planner's audit log records for one plan with every control, bidirectional, zero-width or non-ASCII character escaped; the log itself keeps the model's answers as they were sent, so do not print it with `cat`, and read it with `jq -a` if you read it without pezate, see [Limits we accept](security-model.md#limits-we-accept)), or choose which model and endpoint to use (an external API; an internal model server or a model on the same host is *planned*, as the planner can reach only public addresses in this version).

If you use an external API, everything pezate sends is processed under that provider's terms and data policies, not pezate's. Check how long the provider keeps inputs and outputs, whether it uses them to train models, and what its usage policy allows. pezate does not send secrets or the contents of configuration files, but it does send package names and versions, CVE IDs, and the package names, unit names and paths in your allowlists. To review exactly what was sent to the model for a plan, run `pezate audit --planner <plan_id>`; it shows what the planner's audit log records, and that log is not authoritative, as whoever controls the planner's user can write it.

### Anyone on the internet can write it (highest risk)

| What | Who can write it | Risk | How pezate treats it | You can change |
|---|---|---|---|---|
| Log contents (User-Agent, URLs, user names in auth logs, mail subjects, DNS query names) | Anyone | Highest | Not read | - |
| Web search results and pages a model might follow | Anyone | Highest | Not used | - |
| Pages linked from advisories (blogs, mailing lists, issues, exploit repositories) | Anyone | Highest | Not used | - |
| Names of connecting peers (reverse DNS, TLS certificate names) | Anyone | Highest | Not used | - |
| Uploaded files and their names (for example a web app's upload directory) | Users of your applications | Highest | Not read; outside the scope of the investigation | - |

### Local users and applications can write it (high risk)

| What | Who can write it | Risk | How pezate treats it | You can change |
|---|---|---|---|---|
| Process list, command lines, environment variables | Any local user (anyone can name their own process) | High | Not read by the planner. The only unit names the writer gets are those in your allowlist, and it gets no executable paths. Command lines and environment variables (which often hold secrets) are not sent | - |
| Home directories, user crontabs, user systemd units | That user | High | Not read | - |
| Application configuration writable by the service or deploy user (`/var/www`, `.htaccess`, an app's `config/`, CMS plugins) | The application, the people who deploy it, or whoever compromised it | High | Not read, and not sent to any model in this version. Only the configuration files that dpkg lists for an affected package, under `/etc/`, are named to the model (see the row on configuration file names below) | - |
| Git history in deployment directories (commit messages, branch names) | Developers and outside contributors | High | Not read | - |
| Language packages (pip, npm, gem...): names, descriptions, READMEs | Anyone who can publish to a public registry | High | Not given to any model in this version. For `pezate integrity` only (report only), the discovery scanner reads the crate lists that Rust programs built with cargo-auditable carry. Extracting names and versions with the reader, in a fixed form and checked by character set, is *planned*. Descriptions and READMEs are not sent. Fixing an application dependency needs a Level-B step, and Level-B steps are not run in this version (`level_b_unsupported`); preparing such a fix for you to run where users other than root can write is *planned* (see [What pezate can fix](../README.md#what-pezate-can-fix)). | - |
| File names in general | Anyone with a writable directory | High | Not given to the writer | - |

### Upstream projects and third parties can write it (medium to high risk)

| What | Who can write it | Risk | How pezate treats it | You can change |
|---|---|---|---|---|
| CVE and NVD descriptions | Organizations that issue CVEs, and reporters | Medium-high | Reader only (for example: pick the kind of workaround from a fixed list) | - |
| GitHub Security Advisories and OSV text | Each repository's owner | Medium-high | Structured version ranges are validated and used; the text goes to the reader only | - |
| Package descriptions and changelogs | Upstream developers | Medium-high | Not given to any model in this version. A summary shown to you, marked as AI-generated from untrusted text and not passed to the writer, is *planned* | - |
| Container images: contents, labels, build history | Whoever built the image (anyone, for public registries) | Medium-high | Not given to any model in this version. *Planned:* the reader only, answering only the image name, digest and which runtime on the host runs it. Image contents are out of scope | - |
| Container names and compose files | Anyone who can run containers (membership in the `docker` group is effectively root) | Medium-high | Not read in this version, and not sent to any model. The discovery scanner only counts the container stores it finds, without looking inside them | - |
| Contents of `/usr/local` and `/opt` | The administrator who installed it, or the installer it ran | Medium-high | The discovery scanner records executable paths and their owners for `pezate integrity`, shown to administrators only; the planner and the model receive only counts, never paths. READMEs and bundled documents are third-party text and are not given to the writer | Which directories the scanner looks through (`[scan] paths`) |
| Names of the configuration files of an affected package (dpkg's list of the package's conffiles) | The package's maintainer, or whoever wrote the list | Medium | Names, not contents: only paths under `/etc/`, up to 128 bytes, made of ASCII letters, digits and `. _ - + /` are kept, and other paths are dropped and only counted. For each file the planner looks without opening it and sends its kind, permission bits, whether the root user and group own it and who can write it (only root, others, or not known); owner and group numbers are not sent. At most 8 files per package and 64 in all; the rest are counted. The list is read only when it is owned by root and not writable by group or others. The writer is told that this is information only and not a reason for a step | - |
| Responses from listening services (banners, version strings) | That service, or an attacker who took it over | Medium-high | Not read | - |
| Device names in kernel messages (`dmesg`) | Hardware, including USB devices and nearby radios | Medium-high | Not read | - |
| Responses from your AI model | The model endpoint, or an attacker who took it over | Medium-high | Only a fixed response format is accepted, and each value is checked against the format and pezate's rules, such as the allowlist; pezate does not check that a value chosen within them is right for your machine | Which model and endpoint to use |

### pezate itself and nearby tools (medium risk)

| What | Who can write it | Risk | How pezate treats it | You can change |
|---|---|---|---|---|
| AI output that pezate saved earlier (explanations, risk assessments, investigation results) | An earlier model run, which may itself have been misled | Medium | Not given to the writer in a later run, so that a poisoned result does not carry over. Only facts pezate produced mechanically are reused | - |
| Output of other tools (apt, dnf, needrestart) | The tools - their output can include package descriptions | Medium | Only exit status and fixed fields are used | - |
| pezate's prompt templates and packages | pezate's development and release process | Low | Trusted. Release signatures and an SBOM that cover them are *planned* | - |
| Messages from the management server *(under consideration)* | The management server, or whoever has taken it over | Medium-high | Only approvals signed with an approver's own SSH key are trusted; the management server only relays them | - |

### Trusted sources (low risk)

| What | Who can write it | Treated as |
|---|---|---|
| Structured fields from your distribution's security tracker (affected / fixed, fixed version) | The distribution's security team | Partly trusted. Any other text, including the body of the advisory, is untrusted and goes to the reader only |
| Signed repository metadata (names, versions, hashes) | The distribution | Trusted |
| The package database (installed packages and versions) | root, through the package manager | Trusted |
| Configuration under `/etc` that only root can write | root | Trusted. In this version only names, owners and classification are sent, not contents |
| State of systemd system units (name, state, owning package) | root and packages | Trusted (text such as `Description=` only if the unit file is writable by root alone) |
| pezate's own configuration | root | Trusted |

## How this is tested (planned)

For each input above, pezate's test suite will contain synthetic text that tries to make a model slip a dangerous step into a procedure. A test passes only if pezate's mechanical checks reject the procedure, or the approval screen shows a machine-generated warning. Synthetic secrets and marker text are also placed in configuration files to check that no configuration file contents appear in what is sent to a model. These checks are meant to catch problems, not to prove that none remain.

## Limits

The table describes how pezate is designed to treat each input. It does not promise that a model will never be misled. If you find a way around these measures, please do not post the details in a public issue.

Which model and endpoint to use, what the investigation may read, and whether to approve each procedure is your decision. pezate is provided under the [Apache License 2.0](../LICENSE), "AS IS", without warranties of any kind; see sections 7 and 8 of the license.

Section 7 of the license also says: "You are solely responsible for determining the appropriateness of using or redistributing the Work and assume any risks associated with Your exercise of permissions under this License."
