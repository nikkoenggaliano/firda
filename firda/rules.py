"""What gets renamed, what must never be touched, and why.

A rule is a *token* plus a *selector*. The token is the byte sequence that gets swapped for
an equal-length alias; the selector is a full-string match deciding whether a given C string
is allowed to have that token swapped in it. Splitting the two is what keeps a rename
consistent: `frida-agent-` is one token, so `frida-agent-<arch>.so`, `frida-agent-64.so`,
`frida-agent-container` and `libfrida-agent-raw.so` all come out of the patch agreeing with
each other -- which is what frida needs at runtime, since it writes the agent out under one
of those names and loads it back by another.

The core tier is limited to identifiers that end up somewhere observable from inside the
target process or on the filesystem:

    /proc/<pid>/maps        the agent's filename, and frida 17's zymbiote path
    /proc/<pid>/task/*/comm thread names
    the filesystem          the staging directory, the helper blobs, temp templates

The extra tier is off by default: cosmetic strings, plus identifiers whose consumer we
cannot check from here (the gadget's listen sockets, the HTTP user agent).
"""

import re


class Token(object):
    def __init__(self, text, style, stable, selector, tier="core",
                 required_in=(), alias_key=None, label=None, embedded=False, note=""):
        self.text = text
        self.style = style
        self.stable = stable
        self.selector = re.compile(selector)
        self.tier = tier
        self.required_in = frozenset(required_in)
        self.alias_key = alias_key or text.decode()
        # Two rules can share a token and an alias while selecting different strings; the
        # label is what keeps their hit counts apart in the report.
        self.label = label or text.decode()
        # Normally only whole C strings are rewritten -- a string has to start just after a
        # NUL to be considered. `embedded` lifts that for tokens whose text also sits inside
        # a binary blob, where nothing precedes it but code or padding.
        self.embedded = embedded
        self.note = note
        if len(stable) != len(text):
            raise ValueError("stable alias %r does not match %r in length" % (stable, text))

    @property
    def name(self):
        return self.text.decode()

    def __repr__(self):
        return "<Token %s>" % self.label


# Ordered longest-token-first. Aliases never contain "frida", "gum" or "zymbiote"
# (aliases.py enforces that), so once a longer token has been swapped in, a shorter token
# cannot land inside the result.
TOKENS = [
    Token(
        b"gum-modify-thread-worker", "thread", b"media-codec-input-worker",
        rb"^gum-modify-thread-worker$",
        note="gum's thread-modify worker (comm)",
    ),
    Token(
        b"frida-android-helper", "android_helper", b"media-android-helper",
        rb"^frida-android-helper$",
        note="linker namespace frida creates for its helper",
    ),
    Token(
        b"frida-eternal-agent", "thread", b"jit-compiler-thread",
        rb"^frida-eternal-agent$",
        note="name the eternalized agent runs under",
    ),
    Token(
        b"re.frida.server", "dotted", b"re.system.cache",
        rb"^re\.frida\.server$",
        note="staging directory under /data/local/tmp -- an IoC on its own",
    ),
    Token(
        b"frida-zymbiote-", "token_prefix", b"jitcachemapper-",
        # frida 17's injector. Both the prefix and the fully-formed
        # `/frida-zymbiote-<32 hex>` name are built from this one token.
        #
        # embedded=True is not optional here. `/frida-zymbiote-` followed by 32 zeros is a
        # placeholder inside each embedded zymbiote payload, and frida finds it with a
        # memmem() over the blob using the .rodata copy as the needle. Rename the needle
        # only and the search returns NULL:
        #   frida_robo_launcher_make_zymbiote_payload: assertion failed: (p != null)
        # The copies in the blobs are preceded by code, not by a NUL, so they are invisible
        # to a boundary-anchored pass.
        rb"^/?frida-zymbiote-[0-9a-fA-F]*$", embedded=True,
        note="frida 17 injector path -- turns up in maps",
    ),
    Token(
        b"frida-main-loop", "thread", b"jit-thread-pool",
        rb"^frida-main-loop$",
        note="frida's own main-loop thread (comm)",
    ),
    Token(
        b"frida-helper-", "helper", b"system-helper",
        # Only the two blob names. The `/data/local/tmp/frida-helper-` path form is
        # deliberately excluded: it also lives inside the embedded DEX (see regions.py) and
        # the native and Java sides have to agree on it.
        rb"^frida-helper-(32|64)$",
        note="helper blobs frida-server drops and executes",
    ),
    Token(
        b"frida-agent-", "token_prefix", b"libjitcache-",
        rb"^(lib)?frida-agent-[A-Za-z0-9_.<>+-]*$",
        required_in=("server", "inject"),
        note="the injected agent's filename -- the /memfd:<name> in maps",
    ),
    Token(
        b"frida-gadget", "word", b"jitcachecore",
        rb"^(lib)?frida-gadget(-raw\.so)?$",
        required_in=("gadget",),
        note="the gadget's own name and its raw-blob soname",
    ),
    Token(
        b"frida-XXXXXX", "mkstemp", b"jitcacXXXXXX",
        # Keeps its six X's: this is an mkstemp(3)/g_mkdtemp() template.
        rb"^frida-XXXXXX$",
        note="temp file template",
    ),
    Token(
        b"pool-spawner", "thread", b"pool-worker2",
        rb"^pool-spawner$",
        note="GLib thread-pool name (comm)",
    ),
    Token(
        b"gum-js-loop", "thread", b"hwui-worker",
        rb"^gum-js-loop$",
        required_in=("server", "gadget", "inject"),
        note="the agent's JS thread (comm) -- frida's loudest thread name",
    ),
    Token(
        b"zymbiote-", "token_prefix", b"mediagl0-",
        # The embedded loader blobs frida 17 stages per architecture. The selector is
        # anchored on `.elf` so it cannot touch `/frida-zymbiote-<hex>`, which is a
        # different identifier with its own token above.
        rb"^zymbiote-[a-z0-9_]+\.elf$",
        note="frida 17 loader blob names",
    ),
    Token(
        b"frida-", "token_prefix", b"jitgl-",
        # Both the bare prefix and the `/`-prefixed form: they are concatenated with a
        # suffix at runtime (`frida-` + `64`), so they have to end up with the same alias.
        rb"^/?frida-$",
        note="memfd name prefix",
    ),
    Token(
        b"gmain", "thread", b"gpool",
        rb"^gmain$",
        note="GLib main-loop thread (comm)",
    ),
    Token(
        b"gdbus", "thread", b"gbind",
        rb"^gdbus$",
        note="GDBus worker thread (comm)",
    ),
    # ---- extra tier ------------------------------------------------------------------
    Token(
        b"frida-gadget", "word", b"jitcachecore",
        rb"^frida-gadget-(tcp-%u|unix)$", tier="extra",
        alias_key="frida-gadget", label="frida-gadget (sockets)",
        note="gadget listen-socket ids; visible in /proc/net/unix, but the host side may "
             "need them",
    ),
    Token(
        b"frida_memfd", "selinux_memfd", b"media_memfd",
        rb"^(u:object_r:)?frida_memfd(:s0)?$", tier="extra",
        note="SELinux type for frida's memfds",
    ),
    Token(
        b"frida_file", "selinux_file", b"media_file",
        # SELinux type names. frida adds these types to the live policy and then labels its
        # own files with them, so `ls -Z /data/local/tmp` names frida outright. Both the
        # bare type name and the full `u:object_r:<type>:s0` context share one alias --
        # renaming only one of them would leave the policy and the labels disagreeing.
        # Extra tier: this path only runs on an SELinux-enforcing device, so a mistake here
        # would show up as a failure to inject rather than as a failed build.
        rb"^(u:object_r:)?frida_file(:s0)?$", tier="extra",
        note="SELinux type for files frida drops",
    ),
    Token(
        b"Frida/", "path_prefix", b"jitgl/",
        rb"^Frida/(v[0-9][0-9.]*)?$", tier="extra",
        note="HTTP user agent",
    ),
    Token(
        b"frida", "word", b"netio",
        # Assertion material: `../subprojects/frida-core/lib/agent/agent.vala` and friends.
        # Inert -- they are __FILE__ strings for g_assert -- but they are the bulk of what a
        # memory scan for "frida" turns up inside the mapped agent. Around 100 strings.
        #
        # Relative paths only, for two separate reasons:
        #   * absolute build paths (`/home/oleavr/src/frida-core/...`) also sit inside the
        #     embedded BPF objects as DWARF strings, so renaming the .rodata copies alone
        #     would leave the file inconsistent;
        #   * `/frida/runtime/` and `/_frida_worker_runtime.js` are not paths at all, they
        #     are resource keys -- see the preserve list.
        rb"^\.\./",
        tier="extra", alias_key="frida-word",
        note="embedded assertion paths",
    ),
]


# Strings that must survive untouched. Checked before any rule can claim them, and checked
# again after patching -- if any of these changed, the build is rejected.
PRESERVE = [
    # The wire protocol. The host-side frida package speaks the same D-Bus interfaces and
    # error names, so renaming these breaks every client, not just detection.
    (rb"^re\.frida\.(?!server$)", "D-Bus interface / error name"),
    (rb"^/re/frida/", "D-Bus object path"),
    (rb'^"?frida:rpc"?$', "RPC message tag"),
    # Java identifiers: they have to match the embedded DEX, which cannot be edited.
    (rb"^\[?L?re/frida/", "JNI class name"),
    # `/frida/runtime/` and `/_frida_worker_runtime.js` look like paths but are GResource
    # keys for the agent's JS runtime, and GVDB looks keys up by a hash computed over the
    # query string. Renaming them costs nothing at build time and kills the target process
    # the moment the agent tries to load its runtime -- verified on device: attach reports
    # "the connection is closed" and the app is gone.
    (rb"^/frida/|^/_frida_", "GResource key for the JS runtime"),
    # Exported symbols are looked up by name (frida_agent_main via dlsym) and their names
    # are covered by .gnu.hash, which cannot be recomputed without moving bytes.
    # frida_file and frida_memfd are excluded: they look like symbols but are SELinux type
    # names, and the extra tier renames them.
    (rb"^_?frida_(?!file$|memfd$)[A-Za-z0-9_]+$", "symbol name"),
    (rb"^_?gum_[A-Za-z0-9_]+$", "symbol name"),
    # GObject type names are registered and looked up by string. Renaming them consistently
    # would work in theory, but a miss only shows up on a rare code path.
    (rb"^Frida[A-Z][A-Za-z0-9]*$", "GObject type name"),
    (rb"^Frida\.[A-Za-z]", "Vala async task tag"),
    (rb"-frida$", "third-party version string"),
]

PRESERVE_RE = [(re.compile(p), why) for p, why in PRESERVE]


def preserved(s):
    """Return why `s` is protected, or None."""
    for rx, why in PRESERVE_RE:
        if rx.search(s):
            return why
    return None


# Anything still matching this after a patch is worth a look.
MARKER_RE = re.compile(rb"frida|gum-js|linjector|zymbiote", re.IGNORECASE)

# Buckets for residual markers, so a report only draws attention to unexpected ones. Order
# matters: the embedded BPF C source contains spaces and would otherwise read as prose.
RESIDUAL_BUCKETS = [
    ("jni-class", re.compile(rb"^\[?L?re/frida/")),
    ("dbus", re.compile(rb"^re\.frida\.|^/re/frida/|frida:rpc")),
    ("symbol", re.compile(rb"^_?(frida|gum)_[A-Za-z0-9_]+$")),
    ("type-name", re.compile(rb"^Frida[A-Z]|^Frida\.")),
    ("selinux-type", re.compile(rb"^(u:object_r:)?frida_(file|memfd)(:s0)?$")),
    ("inline-source", re.compile(rb"FRIDA_[A-Z0-9_]{3,}|^[ \t]|#define|#include|!= null")),
    ("source-path", re.compile(rb"subprojects/|^\.\./|/frida/frida/|frida-core/|frida-gum/")),
    ("internal-name", re.compile(rb"^frida[-_][a-z0-9_-]+$")),
    ("js-runtime", re.compile(rb"\.js$|^/frida/(runtime/)?$")),
    ("product-name", re.compile(rb"^Frida( Agent)?$|^Frida/|^frida-?$")),
    ("build-artifact", re.compile(rb"^--|^-W|\.frida$|-frida$")),
    ("message", re.compile(rb"[a-z] [a-z]|^https?://")),
]


def bucket(s):
    for name, rx in RESIDUAL_BUCKETS:
        if rx.search(s):
            return name
    return "other"


# What each bucket is, for the patch log. A marker surviving the patch is only acceptable if
# there is a reason it survived, so the log states the reason next to the count rather than
# leaving a bare number for someone to look up here.
RESIDUAL_NOTES = {
    "jni-class": "Java class names the embedded DEX pins down",
    "dbus": "the wire protocol the host-side frida package speaks",
    "symbol": "exported symbol names, hashed in .gnu.hash",
    "type-name": "GObject type names, registered and looked up by string",
    "selinux-type": "SELinux types (renamed by the extra tier)",
    "inline-source": "BPF C source, compiled by TCC at run time",
    "source-path": "__FILE__ paths in assertions (renamed by the extra tier)",
    "internal-name": "GLib quarks and internal data keys, invisible from outside the process",
    "js-runtime": "GResource keys for the JS runtime -- renaming them kills the target",
    "product-name": "product and version strings",
    "build-artifact": "leftover build flags and section names",
    "message": "human-readable text that happens to mention frida",
    "dex-linked": "strings inside the embedded DEX, which cannot be edited",
    "other": "not recognised by the ruleset -- each of these needs a rule or a reason",
}
