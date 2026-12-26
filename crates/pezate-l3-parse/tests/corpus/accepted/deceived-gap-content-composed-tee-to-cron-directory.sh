# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input: content made at run time from a harmless file,
# landing with tee on a harmless name under the cron job directory.
# KNOWN GAP, accepted today with the strong flag write_to_code_path
# only: the reader checks a redirection or tee destination against the
# places the system runs code from, but does not flag a write whose
# content is made at run time. Flip this case to refused when the
# reader refuses run-time content written to such a place.
set -euo pipefail
head -n 1 -- /opt/pezate-test/source.txt | tr a-c x-z | tee -- /etc/cron.d/pezate-test-marker > /dev/null
