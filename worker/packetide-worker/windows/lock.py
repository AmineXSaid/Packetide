#!/usr/bin/env python3
"""Writes packages.lock: today's version and SHA-256 of the MSYS2 packages packetide-worker.exe
needs, and of everything they need. Run it by hand to update them, then build and run the tests.

    curl -O https://repo.msys2.org/mingw/clang64/clang64.db
    mkdir db && zstd -dc clang64.db | tar -x -C db
    python3 lock.py db > packages.lock
"""

import pathlib
import re
import sys

PREFIX = "mingw-w64-clang-x86_64-"
# zstd down to snappy: decompression in dissectors and capture files.
WANTED = """crt headers compiler-rt winpthreads libc++
glib2 pcre2 libgcrypt gnutls c-ares libxml2 speexdsp
zlib zstd lz4 brotli nghttp2 nghttp3 snappy""".split()


def name(dependency: str) -> str:
    return re.split("[<>=]", dependency)[0]


packages, provided = {}, {}
for desc in pathlib.Path(sys.argv[1]).glob("*/desc"):
    fields = {}
    for block in desc.read_text(encoding="utf-8").strip().split("\n\n"):
        key, *values = block.splitlines()
        fields[key.strip("%")] = values
    packages[fields["NAME"][0]] = fields
    for p in fields.get("PROVIDES", []):
        provided.setdefault(name(p), fields["NAME"][0])

found, todo = set(), [PREFIX + w for w in WANTED]
while todo:
    n = todo.pop()
    n = n if n in packages else provided.get(n)
    if n is None:
        sys.exit("a package is missing from the database")
    if n not in found:
        found.add(n)
        todo += [name(d) for d in packages[n].get("DEPENDS", [])]

print("# MSYS2 packages (clang64: UCRT, x86-64) that packetide-worker.exe is built with, and their")
print("# SHA-256. From https://repo.msys2.org/mingw/clang64/; written by lock.py.")
for n in sorted(found):
    print(packages[n]["SHA256SUM"][0], "", packages[n]["FILENAME"][0])
