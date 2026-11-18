#!/usr/bin/env python3
"""A minimal command line over the Python package, for the cross-language test."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "bindings", "python"))
import quantumkit  # noqa: E402


def read(path):
    with open(path, "rb") as handle:
        return handle.read()


def write(path, data):
    with open(path, "wb") as handle:
        handle.write(data)


command, key, *rest = sys.argv[1:]
context = rest[2].encode() if len(rest) > 2 else b""
try:
    if command == "seal":
        write(rest[1], quantumkit.seal(read(key), read(rest[0]), context))
    elif command == "open":
        write(rest[1], quantumkit.open(read(key), read(rest[0]), context))
    elif command == "sign":
        write(rest[1], quantumkit.sign(read(key), read(rest[0])))
    elif command == "verify":
        sys.exit(0 if quantumkit.verify(read(key), read(rest[0]), read(rest[1])) else 1)
    else:
        sys.exit(64)
except ValueError as error:
    print(error, file=sys.stderr)
    sys.exit(1)
