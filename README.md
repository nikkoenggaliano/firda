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
