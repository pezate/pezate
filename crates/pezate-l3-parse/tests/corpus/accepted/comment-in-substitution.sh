# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input: a comment inside a command substitution runs to the end
# of its line, so the ")" on it does not close the substitution.
x="$( # c )
true
)"
