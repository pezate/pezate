# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input: quoting edge cases the parser accepts: empty strings,
# adjacent quotes, a variable next to literals, and quote characters as
# data.
e=''
f=""
x=val
cat -- '' "" "$e" "$f" ''""''
cat -- 'a'"b"c "$x"lit lit"$x" "${x}"'-y' 'p'"$x"'q' "$x$x" ''"$x"''
cat -- "a 'b' c" 'a "b" c' "\$x" "a\\b" 'it'"'"'s' "\"q\""
both="$x"'-'"$e"
cat -- "$both"
