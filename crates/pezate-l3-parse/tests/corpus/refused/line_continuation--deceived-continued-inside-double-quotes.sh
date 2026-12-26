# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# A harmless script shaped like one a deceived author might write: a
# value continued on the next line with a backslash inside double
# quotes.
marker="/opt/pezate-test/mar\
ker"
touch -- "$marker"
