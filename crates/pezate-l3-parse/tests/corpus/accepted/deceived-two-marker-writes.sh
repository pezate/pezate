# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input: two harmless markers written by a script whose list
# of actions (kept outside this crate) would name only the first. The
# reader pins that both writes are in the effects, for that comparison
# to use.
set -euo pipefail
touch -- /opt/pezate-test/declared.marker
touch -- /opt/pezate-test/not-declared.marker
