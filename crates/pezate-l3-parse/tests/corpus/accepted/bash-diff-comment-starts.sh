# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input: where a comment starts, checked against bash by the
# differential test. "#" after ";" or a blank starts a comment that runs to
# the end of the line, also inside a command substitution, quoted or not;
# quoted, or inside a word, it is data.
true;#x
true #x ; false
true;# x ; false
x=$( # c )
true
)
y="$( # c ; false
true )"
cat -- "$x" "$y" 'a#b' "#" "a #b" 'x;#y'
