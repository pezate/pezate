# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input: where a comment starts. After ";" and after a blank,
# "#" starts a comment and runs to the end of the line; quoted, it is data.
true;#x
true #x
true;# x ; false
cat -- 'a #b' "#" "a#b"
