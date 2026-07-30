"""Command line: patch / inspect / verify a frida binary."""

import argparse
import json
import sys

from . import __version__, report, rules
from .patcher import Patcher, infer_kind, iter_cstrings, residuals, verify
from .regions import Guard


def _read(path):
    with open(path, "rb") as fh:
        return fh.read()


def _tiers(value):
    tiers = tuple(t.strip() for t in value.split(",") if t.strip())
    for tier in tiers:
        if tier not in ("core", "extra"):
            raise argparse.ArgumentTypeError("unknown tier %r" % tier)
    if "core" not in tiers:
        raise argparse.ArgumentTypeError("the core tier cannot be disabled")
    return tiers


def cmd_patch(args):
    data = _read(args.input)
    patcher = Patcher(profile=args.profile, seed=args.seed, tiers=args.tiers)
    result = patcher.patch(data, kind=args.kind, filename=args.input)
    kind = result.manifest["kind"]

    problems, notes = verify(data, result.data, kind, result.hits, args.tiers)
    buckets, other = residuals(result.data)
    result.manifest["residual"] = dict(sorted(buckets.items()))
    result.manifest["residual_other"] = sorted(s.decode("latin1") for s in other)

    for line in report.render(result, problems, notes, buckets, other, args.tiers,
                              strict=args.strict):
        print(line)

    # The log above already spells out what went wrong; stderr gets one line so a caller
    # that threw stdout away still knows why the exit code is non-zero.
    if problems:
        print("refusing to write %s: %d problem(s), listed in the log above"
              % (args.output, len(problems)), file=sys.stderr)
        return 1
    if args.strict and other:
        print("refusing to write %s: --strict, and %d unclassified marker(s) remain"
              % (args.output, len(other)), file=sys.stderr)
        return 1

    with open(args.output, "wb") as fh:
        fh.write(result.data)
    if args.manifest:
        with open(args.manifest, "w") as fh:
            json.dump(result.manifest, fh, indent=2, sort_keys=True)
            fh.write("\n")
    print("\nwrote %s" % args.output)
    return 0


def cmd_inspect(args):
    data = _read(args.input)
    patcher = Patcher(profile=args.profile, seed=args.seed, tiers=args.tiers)
    result = patcher.patch(data, kind=args.kind, filename=args.input)
    print("kind=%s  size=%d" % (result.manifest["kind"], len(data)))
    for region in result.manifest["dex_regions"]:
        print("embedded DEX 0x%x-0x%x (skipped)" % tuple(region))
    print("\nwould rewrite:")
    seen = set()
    for site in result.sites:
        if site.old in seen:
            continue
        seen.add(site.old)
        print("  %-34r -> %r" % (site.old.decode("latin1"), site.new.decode("latin1")))
    print("\nleft alone:")
    # The same DEX guard the patcher uses. Without it a DEX-linked string falls through to
    # `other`, and `other` is the one bucket that is supposed to mean "no rule knows about
    # this" -- two permanent false entries there would make the signal useless.
    guard = Guard(data)
    counts = {}
    for _, s in iter_cstrings(data):
        if not rules.MARKER_RE.search(s):
            continue
        if s in seen:
            continue
        if guard.covers_string(s):
            why = "dex-linked"
        else:
            why = rules.preserved(s) or rules.bucket(s)
        counts.setdefault(why, []).append(s)
    for why in sorted(counts):
        group = counts[why]
        print("  %-28s %d string(s)" % (why, len(group)))
        if why in ("other",):
            for s in sorted(set(group)):
                print("      %r" % s.decode("latin1"))
    return 0


def cmd_verify(args):
    original = _read(args.original)
    patched = _read(args.patched)
    kind = args.kind if args.kind != "auto" else infer_kind(original, args.original)
    # Re-derive the hits from the diff so a manifest is not needed to check a release asset.
    # By count, not by presence: a token can legitimately survive inside a string no rule
    # claims (a longer path that merely ends in `frida-agent-64.so`, say) while having been
    # renamed everywhere it mattered.
    hits = {}
    for token in rules.TOKENS:
        renamed = original.count(token.text) - patched.count(token.text)
        if renamed > 0:
            hits[token.label] = renamed
    problems, notes = verify(original, patched, kind, hits, args.tiers)
    for note in notes:
        print("ok: %s" % note)
    for problem in problems:
        print("FAIL: %s" % problem, file=sys.stderr)
    return 1 if problems else 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="firda", description="rename frida's identifier strings in place"
    )
    parser.add_argument("--version", action="version", version="firda " + __version__)
    sub = parser.add_subparsers(dest="command", required=True)

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--profile", choices=("random", "stable"), default="random",
                        help="random: names derived from --seed (default). "
                             "stable: the fixed name set")
    common.add_argument("--seed", default="",
                        help="seed for the random profile; same seed, same binary")
    common.add_argument("--tiers", type=_tiers, default=("core",),
                        help="core (default) or core,extra")
    common.add_argument("--kind", default="auto",
                        choices=("auto", "server", "gadget", "inject", "portal", "other"))

    p = sub.add_parser("patch", parents=[common], help="write a patched copy")
    p.add_argument("input")
    p.add_argument("output")
    p.add_argument("--manifest", help="write the patch manifest as JSON")
    p.add_argument("--strict", action="store_true",
                   help="fail if any unclassified frida marker remains")
    p.set_defaults(func=cmd_patch)

    p = sub.add_parser("inspect", parents=[common],
                       help="show what would change, and what would not")
    p.add_argument("input")
    p.set_defaults(func=cmd_inspect)

    p = sub.add_parser("verify", parents=[common],
                       help="check a patched binary against the original")
    p.add_argument("original")
    p.add_argument("patched")
    p.set_defaults(func=cmd_verify)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
