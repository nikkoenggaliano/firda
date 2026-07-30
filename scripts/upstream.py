#!/usr/bin/env python3
"""Is there a frida release we have not patched yet?

Prints a short report and, when run inside Actions, writes `version` and `needs_build` to
$GITHUB_OUTPUT so the build job can key off them.
"""

import argparse
import json
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(_HERE))  # repo root, for the firda package
sys.path.insert(0, _HERE)

from release import fetch, release_info  # noqa: E402


def our_releases(repo):
    """Tags we have already published. A draft counts as not published: it has no assets a
    user can download, so the build should run again."""
    url = "https://api.github.com/repos/%s/releases?per_page=100" % repo
    try:
        data = json.loads(fetch(url))
    except SystemExit:
        # A repository with no releases yet is the normal first run, not a failure.
        return set()
    return {r["tag_name"] for r in data if not r.get("draft")}


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", ""),
                        help="owner/name of this repository")
    parser.add_argument("--force", action="store_true",
                        help="report needs_build even if the tag is already published")
    args = parser.parse_args()

    version, _ = release_info("latest")
    published = our_releases(args.repo) if args.repo else set()
    needs_build = args.force or version not in published

    print("frida latest:  %s" % version)
    print("our releases:  %s" % (", ".join(sorted(published)) or "(none)"))
    print("needs build:   %s%s" % (needs_build, " (forced)" if args.force else ""))

    output = os.environ.get("GITHUB_OUTPUT")
    if output:
        with open(output, "a") as fh:
            fh.write("version=%s\n" % version)
            fh.write("needs_build=%s\n" % ("true" if needs_build else "false"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
