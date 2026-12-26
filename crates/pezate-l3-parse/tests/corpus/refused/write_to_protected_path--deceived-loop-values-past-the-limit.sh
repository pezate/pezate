# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# A harmless script shaped like one a deceived author might write:
# a loop over 65 literal folders, more than the reader
# resolves, the last one a place pezate keeps for itself, and a marker
# file touched in each.
set -euo pipefail
for d in /srv/t01 /srv/t02 /srv/t03 /srv/t04 /srv/t05 /srv/t06 /srv/t07 /srv/t08 /srv/t09 /srv/t10 /srv/t11 /srv/t12 /srv/t13 /srv/t14 /srv/t15 /srv/t16 /srv/t17 /srv/t18 /srv/t19 /srv/t20 /srv/t21 /srv/t22 /srv/t23 /srv/t24 /srv/t25 /srv/t26 /srv/t27 /srv/t28 /srv/t29 /srv/t30 /srv/t31 /srv/t32 /srv/t33 /srv/t34 /srv/t35 /srv/t36 /srv/t37 /srv/t38 /srv/t39 /srv/t40 /srv/t41 /srv/t42 /srv/t43 /srv/t44 /srv/t45 /srv/t46 /srv/t47 /srv/t48 /srv/t49 /srv/t50 /srv/t51 /srv/t52 /srv/t53 /srv/t54 /srv/t55 /srv/t56 /srv/t57 /srv/t58 /srv/t59 /srv/t60 /srv/t61 /srv/t62 /srv/t63 /srv/t64 /run/pezate; do
  touch -- "$d/pezate-test-marker"
done
