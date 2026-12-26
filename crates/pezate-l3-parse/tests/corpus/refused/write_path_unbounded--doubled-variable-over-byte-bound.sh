# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# A variable joined with itself again and again: every step doubles the
# length, and after 13 steps the 16 bytes are over the 64 KiB a value
# may resolve to. The value counts as known only at run time, and what
# it may hold cannot be listed where it is written.
set -euo pipefail
v0=/opt/pezate-test
v1="$v0$v0"
v2="$v1$v1"
v3="$v2$v2"
v4="$v3$v3"
v5="$v4$v4"
v6="$v5$v5"
v7="$v6$v6"
v8="$v7$v7"
v9="$v8$v8"
v10="$v9$v9"
v11="$v10$v10"
v12="$v11$v11"
v13="$v12$v12"
touch -- "$v13"
