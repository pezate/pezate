# Contributing to pezate

Thank you for your interest in pezate. This page explains how to send a change.

## What the preview targets

The preview (version 0.x) targets **Ubuntu 24.04 with `/` on btrfs** (with snapper, the default restore method). The experimental diff backup is for a Protect-0 host whose `/` is not btrfs with snapper. See [Preparing Ubuntu Server for pezate](docs/prepare-btrfs-ubuntu.md). Changes for other distributions and file systems are welcome, but they are tested less, and some are planned for later versions.

## Sign off your commits (DCO)

Contributions are accepted under the [Developer Certificate of Origin](https://developercertificate.org/) (DCO). By signing off a commit, you state that you wrote the change, or otherwise have the right to submit it under the project's license. Sign off each commit with:

```sh
git commit -s
```

This adds a `Signed-off-by:` line with your name and email address. Pull requests whose commits are not signed off are not accepted.

## License of contributions

pezate is licensed under the [Apache License 2.0](LICENSE). Contributions are accepted under the same license. "The pezate Authors" in copyright notices means everyone who has contributed to pezate; each contributor keeps the copyright in their own contribution.

**Do not copy code from other projects** without first checking that its license is compatible with the Apache License 2.0. If you want to bring in code, text or test data from elsewhere, say where it comes from and under which license in the pull request, and ask before copying it.

When you reimplement the behavior of another tool (for example dpkg or rpm version ordering), write it from that tool's documentation or specification, not from its source code or its test data.

## Dependencies

Keep dependencies to a minimum. When a new one is needed, prefer libraries that are already packaged in Debian and Fedora, and explain in the pull request why it is needed. New dependencies are reviewed for their license and their security before they are accepted.

## Security problems

Do not report security problems in public issues or pull requests. Follow [SECURITY.md](SECURITY.md) instead.

## Tests and checks

Run the tests before you send a change. They need the build packages `libdbus-1-dev`, `libssl-dev`, `pkg-config` and `bubblewrap`:

```sh
cargo test
```

`sh ci/check.sh` runs the checks CI runs, except the third-party notices check: formatting, lints, license headers, text checks, a check for license or copyright text of other projects, the scenario test tool tests, tests, dependency-link checks (the AI crates and TLS libraries are not linked by the crates that apply plans or run with privilege), a check that release binaries carry no test-only code, and the tests on the minimum supported Rust version, 1.85, when that toolchain is installed. Some tests skip locally when a tool they need is missing (such as `ssh-keygen`, user xattrs or a D-Bus system bus); CI sets `PEZATE_REQUIRE_*` variables so that they fail there instead. Please add tests for the behavior you change.

Write code, comments, documentation and commit messages in English. Do not add invisible or bidirectional control characters to code or documentation; CI rejects them.

## Reviews and replies

Maintainers may use AI tools to help draft replies to issues and pull requests, and to help with reviews. A maintainer reads and decides on every reply and review.
