#!/usr/bin/env python3
"""Build a firda release: fetch upstream frida assets, rename the identifiers, repack.

The output keeps upstream's asset names, so a patched `frida-server-17.16.4-android-arm64.xz`
is a drop-in replacement for the one on frida's own release page.

Nothing here is imported from outside the standard library -- the whole point of patching
release assets instead of building frida from source is that the pipeline stays small enough
to trust.
"""

import argparse
import hashlib
import json
import lzma
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from firda import __version__ as FIRDA_VERSION  # noqa: E402
from firda import report, rules  # noqa: E402
from firda.patcher import Patcher, residuals, verify  # noqa: E402

API = "https://api.github.com/repos/frida/frida/releases"
KINDS = ("server", "gadget", "inject", "portal")


def log(message):
    print(message, flush=True)


def _request(url, accept="application/vnd.github+json"):
    request = urllib.request.Request(url, headers={
        "Accept": accept,
        "User-Agent": "firda/" + FIRDA_VERSION,
    })
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        request.add_header("Authorization", "Bearer " + token)
    return request


def fetch(url, accept="application/vnd.github+json", tries=4):
    """GET with retries: a release build that dies on one flaky connection is not a build."""
    last = None
    for attempt in range(tries):
        try:
            with urllib.request.urlopen(_request(url, accept), timeout=120) as response:
                return response.read()
        except (urllib.error.URLError, TimeoutError) as error:
            last = error
            wait = 2 ** attempt
            log("  fetch failed (%s), retrying in %ds" % (error, wait))
            time.sleep(wait)
    raise SystemExit("giving up on %s: %s" % (url, last))


def release_info(version):
    url = API + ("/latest" if version == "latest" else "/tags/" + version)
    info = json.loads(fetch(url))
    return info["tag_name"], info["assets"]


def wanted_assets(assets, version, kinds, platforms):
    pattern = re.compile(
        r"^frida-(%s)-%s-(%s)(\.so)?\.xz$"
        % ("|".join(kinds), re.escape(version), "|".join(re.escape(p) for p in platforms))
    )
    out = []
    for asset in sorted(assets, key=lambda a: a["name"]):
        if pattern.match(asset["name"]):
            out.append(asset)
    return out


def decompress(blob):
    return lzma.decompress(blob)


def compress(data, path):
    """Prefer the xz binary: it threads, and these are 50 MB inputs."""
    if shutil.which("xz"):
        proc = subprocess.run(["xz", "-T0", "-6", "-c"], input=data,
                              stdout=subprocess.PIPE, check=True)
        blob = proc.stdout
    else:
        blob = lzma.compress(data, preset=6)
    with open(path, "wb") as fh:
        fh.write(blob)
    return len(blob)


def build(args):
    version, assets = release_info(args.version)
    seed = args.seed or version
    log("frida %s -> firda %s (profile=%s seed=%s tiers=%s)"
        % (version, FIRDA_VERSION, args.profile, seed, ",".join(args.tiers)))

    selected = wanted_assets(assets, version, args.kinds, args.platforms)
    if not selected:
        raise SystemExit(
            "no upstream asset matched kinds=%s platforms=%s for frida %s"
            % (",".join(args.kinds), ",".join(args.platforms), version)
        )
    log("%d asset(s) to patch" % len(selected))

    os.makedirs(args.out, exist_ok=True)
    patcher = Patcher(profile=args.profile, seed=seed, tiers=args.tiers)
    manifest = {
        "firda": FIRDA_VERSION,
        "frida": version,
        "profile": args.profile,
        "seed": seed,
        "tiers": list(args.tiers),
        "aliases": {k: v.decode() for k, v in sorted(patcher.aliases.items())},
        "assets": [],
    }
    checksums = []

    log("\naliases for this release")
    for line in report.alias_table(patcher.aliases, args.tiers):
        log(line)

    for asset in selected:
        name = asset["name"]
        log("\n== %s" % name)
        blob = fetch(asset["browser_download_url"], accept="application/octet-stream")
        if len(blob) != asset["size"]:
            raise SystemExit("  short download: %d of %d bytes"
                             % (len(blob), asset["size"]))
        original = decompress(blob)
        log("  %d bytes compressed, %d unpacked" % (len(blob), len(original)))

        result = patcher.patch(original, kind="auto", filename=name)
        kind = result.manifest["kind"]
        problems, notes = verify(original, result.data, kind, result.hits, args.tiers)
        buckets, other = residuals(result.data)
        for line in report.asset_log(result, problems, notes, buckets, other, args.tiers):
            log(line)
        if problems:
            raise SystemExit("refusing to publish %s: %d problem(s), listed above"
                             % (name, len(problems)))

        path = os.path.join(args.out, name)
        packed = compress(result.data, path)
        digest = hashlib.sha256(open(path, "rb").read()).hexdigest()
        checksums.append((digest, name))
        log("  wrote %s (%d bytes)" % (path, packed))

        entry = dict(result.manifest)
        entry["asset"] = name
        entry["upstream_sha256_xz"] = hashlib.sha256(blob).hexdigest()
        entry["sha256_xz"] = digest
        entry["residual"] = dict(sorted(buckets.items()))
        entry["residual_other"] = sorted(s.decode("latin1") for s in other)
        manifest["assets"].append(entry)

    manifest_path = os.path.join(args.out, "firda-manifest.json")
    with open(manifest_path, "w") as fh:
        json.dump(manifest, fh, indent=2, sort_keys=True)
        fh.write("\n")

    sums_path = os.path.join(args.out, "SHA256SUMS")
    with open(sums_path, "w") as fh:
        for digest, name in checksums:
            fh.write("%s  %s\n" % (digest, name))

    if args.notes:
        with open(args.notes, "w") as fh:
            fh.write(notes_for(manifest, patcher))
    for line in summarise(manifest, args.out):
        log(line)
    return version


def summarise(manifest, out_dir):
    """The release-wide summary.

    Twelve per-asset blocks scroll past in a CI log and nobody scrolls back up, so the run
    ends with the one table worth reading: what came out, and the two numbers that say
    whether it is any good -- how much was renamed, and how much is still unaccounted for.

    Reaching this point at all means every asset passed verify(); build() exits on the first
    one that does not.
    """
    assets = manifest["assets"]
    lines = [
        "",
        "== summary",
        "  frida %s -> firda %s   profile=%s  seed=%s  tiers=%s"
        % (manifest["frida"], manifest["firda"], manifest["profile"], manifest["seed"],
           ",".join(manifest["tiers"])),
        "",
        "  %-46s %-7s %9s %9s %13s"
        % ("asset", "kind", "rewritten", "residual", "unclassified"),
    ]
    rewritten = unclassified = 0
    for entry in assets:
        others = len(entry["residual_other"])
        rewritten += entry["sites"]
        unclassified += others
        lines.append("  %-46s %-7s %9d %9d %13d"
                     % (entry["asset"], entry["kind"], entry["sites"],
                        sum(entry["residual"].values()), others))
    lines += [
        "",
        "  %d asset(s), %d string(s) rewritten, %d unclassified marker(s)"
        % (len(assets), rewritten, unclassified),
        "  all %d passed verify(): size unchanged, embedded DEX untouched, protected "
        "strings intact" % len(assets),
        "  in %s, with SHA256SUMS, firda-manifest.json and NOTES.md" % out_dir,
    ]
    if unclassified:
        lines.append("  the unclassified markers are identifiers no rule recognises -- check "
                     "them before publishing")
    return lines


def notes_for(manifest, patcher):
    lines = [
        "Patched build of frida **%s**." % manifest["frida"],
        "",
        "Upstream release assets with frida's own identifier strings renamed in place --"
        " same bytes everywhere else, so these are drop-in replacements for the assets on"
        " [frida's release page](https://github.com/frida/frida/releases/tag/%s)."
        % manifest["frida"],
        "",
        "| | |",
        "|---|---|",
        "| firda | `%s` |" % manifest["firda"],
        "| profile | `%s` |" % manifest["profile"],
        "| seed | `%s` |" % manifest["seed"],
        "| tiers | `%s` |" % ",".join(manifest["tiers"]),
        "",
        "### Renamed identifiers",
        "",
        "| frida | this build | where it shows up |",
        "|---|---|---|",
    ]
    for token in rules.TOKENS:
        if token.tier not in manifest["tiers"]:
            continue
        alias = patcher.aliases[token.alias_key].decode()
        hit = any(entry["hits"].get(token.label) for entry in manifest["assets"])
        if not hit:
            continue
        lines.append("| `%s` | `%s` | %s |" % (token.label, alias, token.note))
    lines += [
        "",
        "The names differ per release: they come from a seeded generator keyed on the frida"
        " version, so a patched build never carries the same identifiers twice. The seed is"
        " above, and `firda-manifest.json` records every rename together with the SHA-256 of"
        " both the upstream and the patched asset.",
        "",
        "### Left alone deliberately",
        "",
        "* `re.frida.*` D-Bus interfaces, error names and `frida:rpc` -- the host-side frida"
        " package speaks the same protocol, so renaming these breaks every client.",
        "* Exported symbol names such as `frida_agent_main`, which are resolved by name and"
        " hashed in `.gnu.hash`.",
        "* The embedded DEX, and every string it shares with the surrounding binary -- a DEX"
        " carries its own checksum and signature, so its bytes cannot move.",
        "",
        "### Assets",
        "",
    ]
    for entry in manifest["assets"]:
        lines.append("* `%s` -- %d string(s) rewritten" % (entry["asset"], entry["sites"]))
    lines += [
        "",
        "Verify with `SHA256SUMS`. On device, give the binary a name of its own: GLib builds"
        " thread names out of `argv[0]`, so a file still called `frida-server` reports"
        " `pool-frida-serv` in `comm` no matter what is patched inside it.",
    ]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--version", default="latest",
                        help="frida version, or 'latest' (default)")
    parser.add_argument("--out", default="dist")
    parser.add_argument("--profile", choices=("random", "stable"), default="random")
    parser.add_argument("--seed", default="",
                        help="alias seed; defaults to the frida version")
    parser.add_argument("--tiers", default="core")
    parser.add_argument("--kinds", default="server,gadget,inject")
    parser.add_argument("--platforms",
                        default="android-arm64,android-arm,android-x86_64,android-x86")
    parser.add_argument("--print-version", action="store_true",
                        help="resolve the version, print it, and do nothing else")
    args = parser.parse_args()

    args.tiers = tuple(t.strip() for t in args.tiers.split(",") if t.strip())
    args.kinds = tuple(k.strip() for k in args.kinds.split(",") if k.strip())
    args.platforms = tuple(p.strip() for p in args.platforms.split(",") if p.strip())
    for kind in args.kinds:
        if kind not in KINDS:
            raise SystemExit("unknown kind %r" % kind)
    if "core" not in args.tiers:
        raise SystemExit("the core tier cannot be disabled")

    if args.print_version:
        print(release_info(args.version)[0])
        return 0

    args.notes = os.path.join(args.out, "NOTES.md")
    os.makedirs(args.out, exist_ok=True)
    build(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
