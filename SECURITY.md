# Security Policy

pezate runs on servers and changes them, so we take reports about its
security seriously. Thank you for helping keep its users safe.

## Reporting a vulnerability

**Please do not report security vulnerabilities through public GitHub
issues, discussions, or pull requests.**

Report them privately through GitHub's private vulnerability reporting:

1. Go to the **Security** tab of this repository.
2. Click **Report a vulnerability**.
3. Fill in the form.

This is the only channel for security reports. Only the maintainers can
see what you send.

Please include as much of the following as you can:

- The affected component, for example the executor, the rollback helper,
  the approval tool, or the planner.
- The version or commit, and the distribution and its version.
- What an attacker needs first. For example, a local unprivileged user,
  control of the AI's output, or control of a data source.
- What the attacker gains. For example, running code as root, making the
  executor run something other than what was approved, misleading the
  person who approves, or making the host impossible to restore.
- Steps to reproduce, using test data or a test machine.

## What to expect

- We will acknowledge your report, work with you on the details, and keep
  you informed while we prepare a fix.
- We will agree with you on when the details are published, and we aim
  not to publish them before a fix or a workaround is available. If the
  issue is already public or being exploited, we may warn users sooner,
  with only what they need to protect themselves. If we have not agreed
  on a date, the 90 days in Safe harbor below apply.
- If you wish, we will credit you in the advisory.

## Scope

In scope: the code in this repository. This includes the executor and its
host code, the rollback helper, the approval and signing tools, the
planner, the procedure model and validation, the configuration loader
and pezate-config-apply, the guided first-time setup (its root launcher
and its unprivileged parts), the audit log, and the packaging files.

Out of scope:

- Vulnerabilities in packages from your distribution or other upstream
  projects. Please report those to the distribution or project concerned.
- Limitations that are already documented in the
  [security model](docs/security-model.md). For
  example, the AI can be misled, which is why procedures need human
  approval by default. A way around those protections is in scope.

## Safe harbor

We will not take legal action against you, or ask others to, for security
research on pezate that you do in good faith and within this policy. This
means that you:

- test only the pezate source code, and pezate running on machines that you
  own or have permission to test;
- do not test against the project's own infrastructure: its GitHub
  repository, its maintainers' accounts, its package repository, release
  downloads, website and signing keys. Report problems you find there
  without trying them;
- do not access, change, keep, or share other people's data, and stop and
  tell us if you come across any;
- do not disrupt systems or services that other people rely on;
- report to us privately through the channel above, and wait until the
  date we agree on before you publish details or exploit code. If we have
  not agreed on a date, wait 90 days after your report.

This promise covers only the rights of the pezate project. We cannot make
it for anyone else, such as public authorities, your distribution, your
hosting or AI provider, your employer, or the owners of systems you test.
If you are not sure whether something is covered, ask us privately
before you go ahead.

## Repository signing key

The index of pezate's apt repository and the `SHA256SUMS` file attached
to each release are signed with this OpenPGP key:

- Fingerprint: `9AFB01870A1386AD32A69A8C2ABA31D12F40F71B`
- Key type: rsa4096, one primary key with no subkeys.
- User ID: `pezate Archive Signing Key 2026`
- Expires: 2028-12-25.

The public key is not kept in this repository. It is published at
<https://pezate.github.io/packages/pezate-archive-key.asc>, where
`install_pezate.sh` fetches it.
[Verify it, read it, then run it](INSTALL.md#verify-it-read-it-then-run-it)
in INSTALL.md shows how to fetch it and print its fingerprint.

The same fingerprint is in [INSTALL.md](INSTALL.md) and in the release
notes on the GitHub release page. Check that it has the same value
through a path outside this repository, such as that page. Comparing it
only with a value in the same checkout is not enough, because whoever
replaced the tree could replace that value too.

## Release tag signing key

From v0.5.1, the first release, release tags are signed with this OpenPGP key:

- Fingerprint: `D193DA2B7E46105F5C2D2C850D8301C1166D9D7A`
- Key type: ed25519, one primary key used for signing only, with no
  subkeys.
- User ID: `hi-i-am-qurie <359349708+hi-i-am-qurie@users.noreply.github.com>`
- Expires: 2028-12-05. The expiry may be extended with the same key; the
  fingerprint then stays the same. Import the public key again to get the
  new expiry.

The public key is in this repository at
[keys/release-tag-key.asc](keys/release-tag-key.asc).
[Build from source](INSTALL.md#build-from-source) in INSTALL.md shows how
to import it and check a tag.

Check that the fingerprint has the same value through a path outside this
repository, such as the GitHub release page. Comparing it only with a
value in the same checkout is not enough, because whoever replaced the
tree could replace that value too. Also check that the key `git tag -v`
names as the signer has this fingerprint: a good signature by another key
in your keyring is not enough.

If a signing key we use for release tags or the apt repository is
exposed or replaced, we publish a security advisory in this repository
and a note on the releases page, with the new key fingerprint and the
steps to remove the old key and check the new one by another way. We do
not promise how quickly.

## Supported versions

pezate has not had a stable release yet. During the preview (version 0.5),
only the latest preview release receives security fixes, on a best-effort
basis. Older preview releases are not fixed; please upgrade to the latest
one. The preview is meant for Protect-0 and Protect-1 machines only (see
[Declare the protection level](docs/getting-started.md#declare-the-protection-level)).
