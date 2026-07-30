"""Replacement names for the frida tokens.

Two hard constraints:

  * An alias must be exactly as long as the token it replaces. We patch bytes in a linked
    binary, so a different length would shift everything after it.
  * An alias must look like something that genuinely belongs in an Android process. A
    random-looking name is as much of a signal as `frida-agent-64.so` is -- anything that
    ends up in /proc/<pid>/maps or /proc/<pid>/task/*/comm gets read by humans too.

Names come from a seeded RNG, so a given (profile, seed) always produces the same binary --
releases are reproducible -- while a different frida version gets different names, so the
patched names never settle into a signature of their own.

A style either keeps a literal tail (`suffix:<tail>`), which is how a token that other
strings are built from stays usable -- `frida-XXXXXX` has to keep its six X's for
mkstemp(3), `frida-agent-` reads better keeping its dash -- or draws from a pool of real
names (`thread`, `dotted`).
"""

import hashlib
import random

# Fragments that show up in real Android library and thread names. Kept short and mixed so
# the filler can hit any length without falling back to digits very often.
STEMS = (
    "jit", "jitcache", "cache", "codec", "media", "render", "gpu", "egl", "skia", "hwui",
    "vulkan", "gralloc", "memtrack", "sensor", "thermal", "audio", "camera", "input",
    "sched", "trace", "power", "vndk", "binder", "perf", "utils", "core", "hal", "gl",
    "io", "hw", "ui", "sys", "net", "dvm", "art", "vm",
)

# Plausible thread names. comm is capped at 15 bytes by the kernel, but the strings frida
# passes to g_thread_new() are not, so the pool covers longer ones too.
THREAD_NAMES = (
    "gpool", "gbind", "gtask", "gwork", "glink",
    "hwui-worker", "jit-worker1", "pool-render1", "pool-worker2", "media-codec1",
    "RenderThread", "sched-worker", "binder-pool1", "heap-worker", "gc-worker1",
    "jit-thread-pool", "hwui-render-thr", "media-swcodec1", "hwui-render-worker",
    "jit-compiler-thread", "gralloc-alloc-worker", "media-codec-worker-01",
    "hwui-frame-worker-0001", "sensor-batch-dispatcher", "media-codec-input-worker",
)

# Names for the on-disk staging directory (a reverse-DNS-ish id, like frida's own).
DOTTED_NAMES = (
    "re.system.cache", "re.android.jitc", "re.vendor.cache", "re.media.codec2",
    "re.system.trace", "re.android.perf",
)

# Literal tails a style may preserve.
SUFFIX_STYLES = {
    "word": "",
    "token_prefix": "-",
    "helper": "-helper",
    "mkstemp": "XXXXXX",
    "android_helper": "-android-helper",
    "path_prefix": "/",
    "selinux_file": "_file",
    "selinux_memfd": "_memfd",
}

_SAFE = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_+/ ")
_BANNED = ("frida", "gum", "gadget", "linjector", "zymbiote")


def _rng(seed, salt):
    """Deterministic RNG, seeded from a digest so the result never depends on Python's own
    string-seeding behaviour."""
    digest = hashlib.sha256(("%s|%s" % (seed, salt)).encode()).digest()
    return random.Random(int.from_bytes(digest[:8], "big"))


def _fill(rng, length):
    """Build exactly `length` characters of plausible lowercase name material."""
    if length < 0:
        raise ValueError("no room left for a name")
    out = ""
    while len(out) < length:
        room = length - len(out)
        choices = [s for s in STEMS if len(s) <= room]
        if not choices:
            out += "".join(rng.choice("0123456789") for _ in range(room))
            break
        out += rng.choice(sorted(choices))
    return out


def _from_pool(rng, pool, length):
    """Pick a pool entry of exactly `length`, padding or trimming when nothing fits."""
    exact = sorted(n for n in pool if len(n) == length)
    if exact:
        return rng.choice(exact)
    shorter = sorted(n for n in pool if len(n) < length)
    if shorter:
        name = rng.choice(shorter)
        while len(name) < length:
            name += rng.choice("0123456789")
        return name
    name = sorted(pool, key=len)[0][:length]
    while name and name[-1] in "-.":
        name = name[:-1] + rng.choice("0123456789")
    return name


def _sanitise(name, length):
    if len(name) != length:
        raise ValueError("alias %r is %d chars, need %d" % (name, len(name), length))
    if any(c not in _SAFE for c in name):
        raise ValueError("alias %r has a character that is not safe in a name" % name)
    low = name.lower()
    for bad in _BANNED:
        if bad in low:
            raise ValueError("alias %r still contains %r" % (name, bad))
    return name


def synth(style, length, seed, salt):
    """Generate one alias of exactly `length` bytes in the given style."""
    rng = _rng(seed, salt)
    if style in SUFFIX_STYLES:
        tail = SUFFIX_STYLES[style]
        if len(tail) > length:
            raise ValueError("style %r needs at least %d bytes" % (style, len(tail)))
        name = _fill(rng, length - len(tail)) + tail
    elif style == "thread":
        name = _from_pool(rng, THREAD_NAMES, length)
    elif style == "dotted":
        name = _from_pool(rng, DOTTED_NAMES, length)
    else:
        raise ValueError("unknown alias style %r" % style)
    return _sanitise(name, length)


def synth_unique(style, length, seed, salt, taken, tries=32):
    """Same, but never hands out a name that is already in `taken`: two identifiers sharing
    one alias would be harmless at runtime and obviously wrong to anyone reading maps."""
    for attempt in range(tries):
        salted = salt if attempt == 0 else "%s#%d" % (salt, attempt)
        name = synth(style, length, seed, salted)
        if name not in taken:
            return name
    # The name pools are small, and a short one (five characters, say) can run dry. Fall
    # back to numbering, which keeps any required tail -- an mkstemp template has to end in
    # six X's whatever else happens to it.
    base = synth(style, length, seed, salt)
    tail = SUFFIX_STYLES.get(style, "")
    head = base[:len(base) - len(tail)] if tail else base
    for n in range(1000):
        digits = str(n)
        if len(digits) > len(head):
            break
        candidate = head[:len(head) - len(digits)] + digits + tail
        if candidate in taken:
            continue
        if not tail and candidate[-1] in "-.":
            continue
        return _sanitise(candidate, length)
    raise ValueError("could not find a free alias for %r" % salt)
