# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# A relative link target is refused: without -T the link may be made
# inside /etc/app, where the text names /etc/sudoers.d/app.
ln -s -- ../sudoers.d/app /etc/app
