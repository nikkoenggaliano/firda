"""The patch log: one rendering of a patch run, shared by the CLI and the release script.

A patch that quietly did nothing looks exactly like a patch that worked, and the difference
only turns up on the target -- the one place it is expensive to find out. So a run does not
just say whether it succeeded. It prints what it renamed, what it deliberately refused to
touch, and which frida markers it still cannot account for, because a build is only as
trustworthy as the part of it someone can read afterwards.

Everything here is plain text on purpose: it is read in a terminal now and in a CI log weeks
from now.
"""

from . import rules


def _tokens(tiers):
    return [t for t in rules.TOKENS if t.tier in tiers]


def renames(result, tiers):
    """The alias table: every identifier in play, whether or not this binary carried it."""
    lines = []
    for token in _tokens(tiers):
        alias = result.aliases[token.alias_key].decode()
        count = result.hits.get(token.label, 0)
        if count:
            lines.append("  %-24s -> %-24s %4d  %s"
                         % (token.label, alias, count, token.note))
        else:
            # Not an error on its own: a gadget has no helper blobs, an inject has no
            # gadget name. verify() is what decides whether a miss is fatal for this kind.
            lines.append("  %-24s -> %-24s %4s  not present in this binary"
                         % (token.label, alias, "-"))
    return lines


def alias_table(alias_map, tiers):
    """The names a run will use. A property of the run, not of any one binary, so a release
    prints this once instead of repeating it under all twelve assets."""
    return ["  %-24s -> %-24s  %s"
            % (token.label, alias_map[token.alias_key].decode(), token.note)
            for token in _tokens(tiers)]


def asset_log(result, problems, notes, buckets, other, tiers, indent="  "):
    """A condensed block for one asset in a release, for use after `alias_table`."""
    matched = sum(1 for t in _tokens(tiers) if result.hits.get(t.label))
    lines = ["ok    %s" % note for note in notes]
    lines += ["FAIL  %s" % problem for problem in problems]
    if not problems:
        lines.append("ok    no renamed identifier survives where the same rule would have "
                     "claimed it")
    lines.append("kind=%s, %d string(s) rewritten across %d identifier(s)"
                 % (result.manifest["kind"], result.manifest["sites"], matched))
    lines.append("residual %d marker(s), %d unclassified"
                 % (sum(buckets.values()), len(other)))
    for s in sorted(other):
        lines.append("  unclassified: %r" % s.decode("latin1"))
    return [indent + line for line in lines]


def residual(buckets, other):
    """Surviving frida markers, grouped, with the reason each group survives."""
    lines = []
    for name, count in sorted(buckets.items(), key=lambda kv: (-kv[1], kv[0])):
        if name == "other":
            continue
        lines.append("  %-15s %5d  %s" % (name, count, rules.RESIDUAL_NOTES.get(name, "")))
    # Always printed, including at zero: an empty `other` bucket is the invariant this whole
    # ruleset is judged by, so it is worth stating rather than inferring from an absence.
    lines.append("  %-15s %5d  %s"
                 % ("other", len(other), rules.RESIDUAL_NOTES["other"]))
    return lines


def _verdict(problems, other, strict):
    if problems:
        return "FAIL -- %d problem(s), nothing written" % len(problems)
    if strict and other:
        return "FAIL -- %d unclassified marker(s) under --strict, nothing written" % len(other)
    return "PASS"


def render(result, problems, notes, buckets, other, tiers, indent="", strict=False):
    """The full log for one patched binary. An empty `problems` means it may be published.

    `strict` is the caller's --strict, and it is passed in rather than left to the caller to
    report separately: a log ending in `result PASS` next to a non-zero exit status is worse
    than no summary at all.
    """
    manifest = result.manifest
    matched = sum(1 for t in _tokens(tiers) if result.hits.get(t.label))
    total = len(_tokens(tiers))
    markers = sum(buckets.values())

    lines = [
        "firda %s  kind=%s  profile=%s  seed=%s  tiers=%s"
        % (manifest["firda"], manifest["kind"], manifest["profile"],
           manifest["seed"] or "(none)", ",".join(manifest["tiers"])),
        "",
        "renamed",
    ]
    lines += renames(result, tiers)

    lines += ["", "checks"]
    for note in notes:
        lines.append("  ok    %s" % note)
    for problem in problems:
        lines.append("  FAIL  %s" % problem)
    if not problems:
        lines.append("  ok    no renamed identifier survives where the same rule would have "
                     "claimed it")
    if strict and other:
        lines.append("  FAIL  %d unclassified marker(s), and --strict was given" % len(other))

    lines += ["", "residual frida markers"]
    lines += residual(buckets, other)
    if other:
        for s in sorted(other):
            lines.append("      %r" % s.decode("latin1"))

    size_in, size_out = manifest["size"], len(result.data)
    if size_in == size_out:
        size_line = "  size        %d bytes, unchanged" % size_in
    else:
        size_line = "  size        %d -> %d bytes -- every offset after the first edit is " \
                    "now wrong" % (size_in, size_out)

    lines += [
        "",
        "summary",
        size_line,
        "  rewritten   %d string(s) across %d of %d identifier(s)"
        % (manifest["sites"], matched, total),
        "  residual    %d marker(s) still name frida, %d unclassified"
        % (markers, len(other)),
        "  sha256 in   %s" % manifest["sha256_in"],
        "  sha256 out  %s" % manifest["sha256_out"],
        "  result      %s" % _verdict(problems, other, strict),
    ]
    return [indent + line if line else "" for line in lines]
