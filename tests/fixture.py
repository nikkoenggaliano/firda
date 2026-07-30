"""A synthetic binary that looks enough like frida-server to exercise every rule.

Small enough to keep in the repo and fast enough to run on every push, so the ruleset is
tested without downloading 50 MB of upstream release assets.
"""

import struct

PLACEHOLDER = b"/frida-zymbiote-" + b"0" * 32

# Laid out NUL-separated, in .rodata order.
RODATA = [
    b"frida-agent-<arch>.so",
    b"frida-agent-64.so",
    b"frida-agent-32.so",
    b"frida-agent-arm64.so",
    b"frida-agent-container",
    b"libfrida-agent-raw.so",
    b"frida-helper-64",
    b"frida-helper-32",
    b"re.frida.server",
    b"/frida-zymbiote-",
    PLACEHOLDER,
    b"zymbiote-arm64.elf",
    b"zymbiote-x86_64.elf",
    b"frida-main-loop",
    b"frida-eternal-agent",
    b"frida-android-helper",
    b"gum-modify-thread-worker",
    b"gum-js-loop",
    b"pool-spawner",
    b"gmain",
    b"gdbus",
    b"frida-XXXXXX",
    b"/frida-",
    b"frida-",
    # must survive
    b"re.frida.HostSession17",
    b"re.frida.Error.NotSupported",
    b"/re/frida/AgentSession",
    b"frida:rpc",
    b"frida_agent_main",
    b"gum_module_get_path",
    b"FridaDeviceType",
    b"Frida.LocalHostSession.close",
    b"0.9.27-frida",
    b"re/frida/HelperBackend",
    # extra tier only
    b"../subprojects/frida-core/lib/agent/agent.vala",
    b"/frida/runtime/",
    b"/_frida_worker_runtime.js",
    b"Frida/v17.16.4",
    b"frida_file",
    b"u:object_r:frida_file:s0",
    b"frida_memfd",
    # the DEX-linked pair: also present inside the embedded DEX below
    b"/data/local/tmp/frida-helper-",
    b"/frida-helper-",
]

# Strings that only exist inside the DEX.
DEX_ONLY = [b"Lre/frida/Helper;", b"!Usage: frida-helper <instance-id>"]


def _dex():
    """A blob with a valid-looking DEX header wrapped around some string data."""
    body = b""
    for s in DEX_ONLY + [b"/data/local/tmp/frida-helper-", b"/frida-helper-"]:
        body += bytes([len(s)]) + s + b"\x00"      # ULEB128 length prefix, like real DEX
    body += b"\x00" * (16 - len(body) % 16)
    size = 0x70 + len(body)
    header = bytearray(b"\x00" * 0x70)
    header[0:8] = b"dex\n035\x00"
    struct.pack_into("<I", header, 32, size)        # file_size
    struct.pack_into("<I", header, 36, 0x70)        # header_size
    struct.pack_into("<I", header, 40, 0x12345678)  # endian_tag
    return bytes(header) + body


def build(with_dex=True, omit=()):
    """Return (data, offsets). `omit` drops strings, to test the required-token check."""
    out = bytearray(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 56)  # plausible ELF header
    offsets = {}
    for s in RODATA:
        if s in omit:
            continue
        offsets[s] = len(out)
        out += s + b"\x00"
    # A string that does not start on a NUL boundary: the patcher must leave it alone,
    # because it is the tail of a longer string, not a string of its own.
    out += b"/opt/tools/frida-agent-64.so\x00"
    # An embedded payload: the same zymbiote placeholder as above, but preceded by code
    # rather than by a NUL. frida finds this one by searching the blob for the .rodata copy,
    # so both have to be renamed or neither.
    offsets["__payload__"] = len(out)
    out += b"\x1f\x20\x03\xd5" * 4 + PLACEHOLDER + b"\x00" + b"\xcc" * 8
    if with_dex:
        out += b"\x00" * (16 - len(out) % 16)
        offsets["__dex__"] = len(out)
        out += _dex()
    return bytes(out), offsets
