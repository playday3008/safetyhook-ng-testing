#!/bin/sh
# Checks the dynamic symbol table of each shared library given: every defined symbol must be in
# namespace shng, and no exported signature may use a std:: type other than the non-allocating
# vocabulary types the public API allows.
#
#   tools/check-exports.sh <library.so>...
#
# POSIX sh, so it also runs in the FreeBSD guests. libc++ puts std in the inline namespace __1,
# which is dropped before the check.
set -eu

if [ $# -eq 0 ]; then
    echo "usage: $0 <library.so>..." >&2
    exit 2
fi

status=0
for so in "$@"; do
    echo "== $so"
    syms=$(nm -D --defined-only "$so" | c++filt | cut -d' ' -f3- | sed 's/std::__1::/std::/g')
    printf '%s\n' "$syms"
    if printf '%s\n' "$syms" | grep -v '^shng::'; then
        echo "::error::$so exports symbols outside namespace shng"
        status=1
    fi
    if printf '%s\n' "$syms" | grep -oE 'std::[A-Za-z_]+' |
        grep -vxE 'std::(expected|span|string_view|basic_string_view|char_traits)'; then
        echo "::error::$so exports a signature with a disallowed std:: type"
        status=1
    fi
done
exit "$status"
