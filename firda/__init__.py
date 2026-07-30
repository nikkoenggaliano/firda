"""firda -- rename frida's self-identifying strings in a prebuilt binary.

The binary is patched in place: every replacement is byte-for-byte the same length as the
token it replaces, so no offset in the ELF ever moves and no relocation has to be fixed up.
That is the whole reason this works on official release assets instead of needing a source
build of frida.
"""

__version__ = "1.0.0"

from .patcher import Patcher, PatchResult  # noqa: F401
