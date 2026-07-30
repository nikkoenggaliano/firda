# firda

frida announces itself. The injected agent shows up in `/proc/<pid>/maps` as
`/memfd:frida-agent-64.so`, its threads are `gum-js-loop` and `frida-main-loop` in
`/proc/<pid>/task/*/comm`, and the server stages itself in `/data/local/tmp/re.frida.server`.
An app that reads its own maps finds all of that without doing anything clever. firda renames
those strings inside frida's prebuilt release assets and republishes them, so a patched
`frida-server-17.16.4-android-arm64.xz` keeps upstream's filename and drops straight in where
frida's own asset would go.

Every replacement is exactly as many bytes as the string it replaces, so the ELF is never
relinked and no offset moves. That is the whole reason this works on official assets instead
of needing a source build, which costs an hour per release and breaks whenever frida's build
system moves. What it does not do is hide frida's behaviour: `re.frida.*` and `frida:rpc` still
cross the wire because stock frida clients speak them, the default port is still 27042, and
ptrace state, inline hooks and thread counts are untouched. This removes name-level indicators
and nothing more, for testing applications you are authorised to test.

## Use

Python 3.9 or newer, standard library only, nothing to install. Prebuilt assets are on the
[releases page](https://github.com/nikkoenggaliano/firda/releases), tagged with the frida
version they patch and shipped with `SHA256SUMS` and a manifest recording every rename and the
seed it came from.

    python3 -m firda inspect <binary>
    python3 -m firda patch   <in> <out> --seed 17.16.4 --manifest manifest.json
    python3 -m firda verify  <original> <patched>

`--tiers core,extra` widens the ruleset from 46 rewritten strings to 157 on an arm64 server.
`--profile stable` uses a fixed name set instead of names seeded on the version. `--strict`
refuses to write a binary still holding a marker no rule recognises.

Every run ends with a summary, because a patch that quietly did nothing looks exactly like one
that worked and the only other place you find out is the target:

    summary
      size        53539216 bytes, unchanged
      rewritten   46 string(s) across 15 of 16 identifier(s)
      residual    1823 marker(s) still name frida, 0 unclassified
      sha256 in   d3d54681a5f08ba4fdfa340cd120e576f0e504b5e22a079abc809a9bb4cd0699
      sha256 out  ce8e7134588fa3f67fb0d830e60fe6b6aa499172b024c8c6e01f622e3a5bf863
      result      PASS

`other` is the line that matters. Every other residual bucket is a group of strings with a
documented reason to survive, so anything landing in `other` is an identifier the ruleset has
never seen and a sign that a new frida version needs a new rule.

## Do not rename these

Each one was learned by breaking it on a device, and all of them pass every static check.

- `/frida/runtime/` and `/_frida_worker_runtime.js` are GResource keys, not paths. GVDB hashes
  the query string, so renaming them kills the target process on inject.
- The `/frida-zymbiote-` placeholder exists in `.rodata` and inside each embedded payload,
  where frida finds it with a `memmem()`. Both copies or neither, or the server dies at startup.
- The embedded DEX, and every string it shares with the rest of the binary. It carries its own
  checksum and signature, so its bytes cannot move.
- `re.frida.*`, `frida:rpc`, and exported symbols such as `frida_agent_main`.

`verify()` fails a build on a size change, a moved ELF header or DEX, a protected string that
gained or lost an occurrence, a missing mandatory rename, or a token renamed in one place and
left behind in another. CI re-checks the packed assets independently of the patcher.

## On device

Give the binary a name of its own. GLib builds thread names from `argv[0]`, so a file still
called `frida-server` reports `pool-frida-serv` in `comm` however thoroughly it was patched --
the one indicator that cannot be fixed from inside. `scripts/deploy.sh <asset> [serial]`
handles it; a plain `adb push` does not. Verified on a Pixel 6a running Android 15 against
frida 17.16.4: the agent maps as `/memfd:<alias>-64.so`, the target's thread names are the
aliases, no line in its maps matches `frida|gum|zymbiote`, and `rpc.exports` still works.

## Development

    python3 -m unittest discover -s tests -t .

61 tests, no network, about 60 ms; CI runs them on Python 3.9 and 3.13. The ruleset lives in
`firda/rules.py` and is the file that matters. When a new frida version breaks something, run
`inspect` on the unpatched binary and look at the `other` bucket, add a token, then test it on
a device -- a build passing is not evidence that frida still works.
