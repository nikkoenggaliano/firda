import unittest

from firda import rules


class TestTokens(unittest.TestCase):
    def test_stable_aliases_have_the_right_length(self):
        for token in rules.TOKENS:
            self.assertEqual(len(token.stable), len(token.text), token.label)

    def test_stable_aliases_are_clean(self):
        for token in rules.TOKENS:
            low = token.stable.lower()
            for bad in (b"frida", b"gum", b"gadget", b"zymbiote"):
                self.assertNotIn(bad, low, token.label)

    def test_stable_aliases_are_unique_per_alias_key(self):
        seen = {}
        for token in rules.TOKENS:
            if token.alias_key in seen:
                self.assertEqual(seen[token.alias_key], token.stable,
                                 "%s shares an alias key but not an alias" % token.label)
                continue
            self.assertNotIn(token.stable, seen.values(),
                             "%s reuses another token's alias" % token.label)
            seen[token.alias_key] = token.stable

    def test_labels_are_unique(self):
        labels = [t.label for t in rules.TOKENS]
        self.assertEqual(len(labels), len(set(labels)))

    def test_tokens_are_ordered_longest_first(self):
        # Guarantees a short token can never land inside a longer token's replacement.
        for tier in ("core", "extra"):
            lengths = [len(t.text) for t in rules.TOKENS if t.tier == tier]
            self.assertEqual(lengths, sorted(lengths, reverse=True), tier)

    def test_selector_matches_what_it_should(self):
        cases = [
            (b"frida-agent-", b"frida-agent-<arch>.so", True),
            (b"frida-agent-", b"frida-agent-64.so", True),
            (b"frida-agent-", b"libfrida-agent-raw.so", True),
            (b"frida-agent-", b"frida-agent-container", True),
            (b"frida-agent-", b"/opt/tools/frida-agent-64.so", False),
            (b"frida-agent-", b"Process refused to load frida-agent", False),
            (b"frida-helper-", b"frida-helper-64", True),
            (b"frida-helper-", b"/data/local/tmp/frida-helper-", False),
            (b"frida-helper-", b"/frida-helper-", False),
            (b"frida-zymbiote-", b"/frida-zymbiote-", True),
            (b"frida-zymbiote-", b"/frida-zymbiote-0000000000000000", True),
            (b"zymbiote-", b"zymbiote-arm64.elf", True),
            (b"zymbiote-", b"/frida-zymbiote-", False),
            (b"frida-", b"/frida-", True),
            (b"frida-", b"frida-", True),
            (b"frida-", b"frida-agent-64.so", False),
            (b"gmain", b"gmain", True),
            (b"gmain", b"gmainloop", False),
            (b"re.frida.server", b"re.frida.server", True),
            (b"re.frida.server", b"re.frida.HostSession17", False),
            (b"frida_file", b"frida_file", True),
            (b"frida_file", b"u:object_r:frida_file:s0", True),
        ]
        by_text = {}
        for token in rules.TOKENS:
            by_text.setdefault(token.text, []).append(token)
        for text, string, expected in cases:
            got = any(t.selector.search(string) for t in by_text[text])
            self.assertEqual(got, expected, "%r vs %r" % (text, string))


class TestPreserve(unittest.TestCase):
    def test_protected(self):
        for s in (b"re.frida.HostSession17", b"re.frida.Error.NotSupported",
                  b"/re/frida/AgentSession", b"frida:rpc", b'"frida:rpc"',
                  b"frida_agent_main", b"_frida_device_do_close_co",
                  b"gum_module_get_path", b"FridaDeviceType",
                  b"Frida.LocalHostSession.close", b"0.9.27-frida",
                  b"re/frida/HelperBackend", b"Lre/frida/Helper;",
                  b"/frida/runtime/", b"/_frida_worker_runtime.js"):
            self.assertIsNotNone(rules.preserved(s), s)

    def test_not_protected(self):
        # These have to stay claimable by a rule.
        for s in (b"re.frida.server", b"frida_file", b"frida_memfd",
                  b"frida-agent-64.so", b"gum-js-loop", b"frida-main-loop"):
            self.assertIsNone(rules.preserved(s), s)


class TestBuckets(unittest.TestCase):
    def test_known_shapes_are_classified(self):
        cases = {
            b"Lre/frida/Helper;": "jni-class",
            b"re.frida.HostSession17": "dbus",
            b"frida_agent_main": "symbol",
            b"FridaDeviceType": "type-name",
            b"  if (nr == FRIDA_LINUX_SYSCALL_MOUNT)": "inline-source",
            b"../subprojects/frida-core/lib/base/rpc.vala": "source-path",
            b"frida-error-quark": "internal-name",
            b"/_frida_worker_runtime.js": "js-runtime",
            b"Frida/v17.16.4": "product-name",
            b"u:object_r:frida_file:s0": "selinux-type",
            b"--only-section=.frida": "build-artifact",
            b"Unable to connect to remote frida-server": "message",
        }
        for s, expected in cases.items():
            self.assertEqual(rules.bucket(s), expected, s)


if __name__ == "__main__":
    unittest.main()
