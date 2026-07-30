"""The patch engine.

Reads a prebuilt frida binary, rewrites the identifier strings, and proves to itself that
nothing else moved. Every check that can fail the build lives in `verify()` -- a silently
unpatched frida-server is worse than a build error, because you only find out about it from
the target.
"""

import collections
import hashlib
import re

from . import aliases as _aliases
from . import rules
from .regions import Guard

# A C string: printable, NUL-terminated, and starting on a string boundary. The boundary
# rule is what stops us rewriting the tail of a longer string (`/some/path/frida-agent-64.so`
# is one string, not two) -- token replacement inside a whole string is always deliberate.
_CSTRING = re.compile(rb"[\x20-\x7e]{2,4096}")

Site = collections.namedtuple("Site", "offset old new token")


def iter_runs(data):
    """Every NUL-terminated printable run, with a flag for whether it starts on a string
    boundary. A run that does not is usually a string inside a binary blob -- an embedded
    payload, a compiled resource -- and only tokens marked `embedded` may touch those."""
    for m in _CSTRING.finditer(data):
        start, end = m.start(), m.end()
        if end >= len(data) or data[end] != 0:
            continue
        yield start, m.group(), start == 0 or data[start - 1] == 0


def iter_cstrings(data):
    for start, run, at_boundary in iter_runs(data):
        if at_boundary:
            yield start, run


def infer_kind(data, filename=""):
    """Which frida binary is this? Decides which renames are mandatory.

    The content probes are NUL-delimited on both sides on purpose: frida-server carries the
    message "...is not supported by frida-gadget", and a bare `in data` test for
    `frida-gadget\\x00` matches its tail and mistakes the server for the gadget."""
    low = filename.lower()
    for kind in ("server", "gadget", "inject", "portal"):
        if kind in low:
            return kind
    if b"\x00frida-agent-<arch>.so\x00" in data:
        return "server"
    if b"\x00frida-gadget\x00" in data:
        return "gadget"
    return "other"


class PatchResult(object):
    def __init__(self, data, sites, hits, aliases, manifest):
        self.data = data
        self.sites = sites
        self.hits = hits
        self.aliases = aliases
        self.manifest = manifest


class Patcher(object):
    def __init__(self, profile="random", seed="", tiers=("core",)):
        if profile not in ("random", "stable"):
            raise ValueError("unknown profile %r" % profile)
        self.profile = profile
        self.seed = seed
        self.tiers = tuple(tiers)
        self.tokens = [t for t in rules.TOKENS if t.tier in self.tiers]
        self.aliases = self._resolve_aliases()

    def _resolve_aliases(self):
        out = {}
        taken = set()
        for token in self.tokens:
            if token.alias_key in out:
                continue
            if self.profile == "stable":
                alias = token.stable
            else:
                alias = _aliases.synth_unique(
                    token.style, len(token.text), self.seed, token.alias_key, taken
                ).encode()
            if len(alias) != len(token.text):
                raise ValueError(
                    "alias %r does not match the length of %r" % (alias, token.text)
                )
            out[token.alias_key] = alias
            taken.add(alias.decode())
        return out

    def _rewrite(self, s, at_boundary=True):
        """Apply every applicable token to one string. Returns None if unchanged."""
        applicable = [
            t for t in self.tokens
            if (at_boundary or t.embedded) and t.text in s and t.selector.search(s)
        ]
        if not applicable:
            return None, []
        new = s
        used = []
        for token in applicable:
            alias = self.aliases[token.alias_key]
            if token.text in new:
                new = new.replace(token.text, alias)
                used.append(token)
        if new == s:
            return None, []
        if len(new) != len(s):
            raise AssertionError("length changed: %r -> %r" % (s, new))
        return new, used

    def patch(self, data, kind="auto", filename=""):
        if kind == "auto":
            kind = infer_kind(data, filename)
        guard = Guard(data)
        out = bytearray(data)
        sites = []
        hits = collections.Counter()
        skipped_dex = set()

        for offset, s, at_boundary in iter_runs(data):
            if guard.covers_offset(offset):
                continue
            if guard.covers_string(s):
                if rules.MARKER_RE.search(s):
                    skipped_dex.add(s)
                continue
            if rules.preserved(s):
                continue
            new, used = self._rewrite(s, at_boundary)
            if new is None:
                continue
            out[offset:offset + len(new)] = new
            sites.append(Site(offset, s, new, used[0].label))
            for token in used:
                hits[token.label] += 1

        patched = bytes(out)
        manifest = {
            "firda": __import__("firda").__version__,
            "kind": kind,
            "profile": self.profile,
            "seed": self.seed,
            "tiers": list(self.tiers),
            "aliases": {k: v.decode() for k, v in sorted(self.aliases.items())},
            "hits": dict(sorted(hits.items())),
            "sites": len(sites),
            "size": len(data),
            "sha256_in": hashlib.sha256(data).hexdigest(),
            "sha256_out": hashlib.sha256(patched).hexdigest(),
            "dex_regions": [[a, b] for a, b in guard.regions],
            "dex_linked_skipped": sorted(s.decode("latin1") for s in skipped_dex),
        }
        return PatchResult(patched, sites, hits, self.aliases, manifest)


def _preserved_counts(data):
    counts = collections.Counter()
    for _, s in iter_cstrings(data):
        why = rules.preserved(s)
        if why:
            counts[s] += 1
    return counts


def verify(original, patched, kind, hits, tiers=("core",)):
    """Return (problems, notes). A non-empty problems list must fail the build."""
    problems = []
    notes = []

    if len(patched) != len(original):
        problems.append(
            "size changed: %d -> %d bytes" % (len(original), len(patched))
        )
        return problems, notes

    if original[:4] == b"\x7fELF" and patched[:64] != original[:64]:
        problems.append("ELF header was modified")

    guard_in = Guard(original)
    for start, end in guard_in.regions:
        if original[start:end] != patched[start:end]:
            problems.append("embedded DEX at 0x%x was modified" % start)
    if guard_in.regions:
        notes.append(
            "%d embedded DEX region(s) left untouched, %d string(s) skipped as DEX-linked"
            % (len(guard_in.regions), len(guard_in.linked))
        )

    before = _preserved_counts(original)
    after = _preserved_counts(patched)
    if before != after:
        for s in sorted(set(before) | set(after)):
            if before[s] != after[s]:
                problems.append(
                    "protected string %r: %d occurrence(s) -> %d"
                    % (s.decode("latin1"), before[s], after[s])
                )
    else:
        notes.append("%d protected string(s) intact" % sum(before.values()))

    for token in rules.TOKENS:
        if token.tier not in tiers:
            continue
        if kind in token.required_in and not hits.get(token.label):
            problems.append(
                "%r is mandatory for a frida-%s build but was not found -- upstream "
                "probably renamed it" % (token.label, kind)
            )

    problems.extend(_survivors(patched, hits, tiers, guard_in))
    return problems, notes


def _survivors(patched, hits, tiers, guard):
    """Find tokens that were renamed in one place and left behind in another.

    This is the failure that is worth the most care. frida keeps a placeholder inside its
    embedded zymbiote payloads and locates it with a memmem() driven by the matching .rodata
    string; renaming one copy and not the other leaves a frida-server that builds, verifies,
    publishes -- and then dies with an assertion the moment it is asked to launch anything.

    So for every token that was renamed at least once, any surviving occurrence whose
    enclosing string the same token *would* have claimed is treated as a broken build.
    """
    problems = []
    for token in rules.TOKENS:
        if token.tier not in tiers or not hits.get(token.label):
            continue
        start = 0
        while True:
            at = patched.find(token.text, start)
            if at < 0:
                break
            start = at + 1
            if guard.covers_offset(at):
                continue
            run, run_at = _enclosing_run(patched, at)
            if run is None or guard.covers_string(run) or rules.preserved(run):
                continue
            if token.selector.search(run):
                problems.append(
                    "%r was renamed elsewhere but survives at 0x%x in %r -- the two copies "
                    "have to agree" % (token.label, run_at, run.decode("latin1"))
                )
    return problems


def _enclosing_run(data, offset):
    """The NUL-terminated printable run containing `offset`, or (None, None)."""
    start = offset
    while start > 0 and 0x20 <= data[start - 1] <= 0x7E:
        start -= 1
    end = offset
    while end < len(data) and 0x20 <= data[end] <= 0x7E:
        end += 1
    if end >= len(data) or data[end] != 0:
        return None, None
    return data[start:end], start


def residuals(data):
    """Group the frida markers that are still in the file, so only the unexpected ones
    need a human. Anything landing in `other` is a string this ruleset does not know."""
    buckets = collections.Counter()
    other = collections.Counter()
    guard = Guard(data)
    for _, s in iter_cstrings(data):
        if not rules.MARKER_RE.search(s):
            continue
        name = "dex-linked" if guard.covers_string(s) else rules.bucket(s)
        buckets[name] += 1
        if name == "other":
            other[s] += 1
    return buckets, other
