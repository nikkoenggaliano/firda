"""Byte ranges that must not be touched, and the strings they pin down.

frida-server and frida-inject embed an Android DEX (frida's helper client). A DEX carries
an adler32 checksum and a SHA-1 signature over its own body, and its string_ids table has
to stay sorted by string content -- so editing a string inside it invalidates the file even
though our replacement is the same length, and ART refuses to load it.

Worse, some strings appear *both* inside the DEX and in the surrounding .rodata (the
helper path `/data/local/tmp/frida-helper-` is the example). The native and the Java side
have to agree on those, so renaming the copy we *can* rewrite would be worse than renaming
neither. Every string found inside a DEX is therefore skipped everywhere in the file.
"""

import re
import struct

DEX_MAGIC = re.compile(rb"dex\n0\d\d\x00")
_HEADER_SIZE = 0x70
_ENDIAN_TAG = 0x12345678
# Same as the main extractor but without the "must start on a string boundary" rule: DEX
# string data is prefixed with a ULEB128 length, not a NUL.
_DEX_STRING = re.compile(rb"[\x20-\x7e]{2,4096}")


def find_dex_regions(data):
    """Return [(start, end)] for every embedded DEX that validates as one."""
    regions = []
    for m in DEX_MAGIC.finditer(data):
        off = m.start()
        if off + _HEADER_SIZE > len(data):
            continue
        file_size, header_size = struct.unpack_from("<II", data, off + 32)
        endian_tag = struct.unpack_from("<I", data, off + 40)[0]
        if header_size != _HEADER_SIZE or endian_tag != _ENDIAN_TAG:
            continue
        if not (_HEADER_SIZE < file_size <= len(data) - off):
            continue
        regions.append((off, off + file_size))
    return regions


def dex_strings(data, regions):
    """Every NUL-terminated string inside the given regions."""
    out = set()
    for start, end in regions:
        chunk = data[start:end]
        for m in _DEX_STRING.finditer(chunk):
            if m.end() < len(chunk) and chunk[m.end()] == 0:
                out.add(m.group())
    return out


class Guard(object):
    """Decides whether an offset or a string is off limits."""

    def __init__(self, data):
        self.regions = find_dex_regions(data)
        self.linked = dex_strings(data, self.regions)

    def covers_offset(self, offset):
        return any(a <= offset < b for a, b in self.regions)

    def covers_string(self, s):
        return s in self.linked
