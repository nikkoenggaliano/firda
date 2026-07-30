import unittest

from firda import rules
from firda.patcher import Patcher, infer_kind, iter_cstrings, residuals, verify
from firda.regions import Guard, find_dex_regions
from tests import fixture


def strings_of(data):
    return {s for _, s in iter_cstrings(data)}


class TestPatch(unittest.TestCase):
    def setUp(self):
        self.data, self.offsets = fixture.build()
        self.patcher = Patcher(profile="random", seed="test", tiers=("core",))
        self.result = self.patcher.patch(self.data, kind="server")
        self.out = self.result.data
        self.after = strings_of(self.out)

    def alias(self, token_text):
        for token in rules.TOKENS:
            if token.text == token_text:
                return self.result.aliases[token.alias_key]
        raise KeyError(token_text)

    def test_size_and_verify(self):
        self.assertEqual(len(self.out), len(self.data))
        problems, _ = verify(self.data, self.out, "server", self.result.hits)
        self.assertEqual(problems, [])

    def test_agent_names_are_renamed_consistently(self):
        alias = self.alias(b"frida-agent-")
        for suffix in (b"<arch>.so", b"64.so", b"32.so", b"arm64.so", b"container"):
            self.assertIn(alias + suffix, self.after)
        self.assertIn(b"lib" + alias + b"raw.so", self.after)
        for old in (b"frida-agent-<arch>.so", b"frida-agent-64.so",
                    b"frida-agent-container", b"libfrida-agent-raw.so"):
            self.assertNotIn(old, self.after)

    def test_zymbiote_tokens_stay_separate(self):
        long_alias = self.alias(b"frida-zymbiote-")
        short_alias = self.alias(b"zymbiote-")
        self.assertIn(b"/" + long_alias, self.after)
        self.assertIn(b"/" + long_alias + b"0" * 32, self.after)
        self.assertIn(short_alias + b"arm64.elf", self.after)
        self.assertNotIn(b"zymbiote", b" ".join(sorted(self.after)))

    def test_the_placeholder_inside_the_embedded_payload_is_renamed_too(self):
        # frida locates this placeholder by searching the payload blob for the .rodata copy.
        # If only one of them is renamed, frida-server dies on an assertion at launch.
        alias = self.alias(b"frida-zymbiote-")
        self.assertEqual(self.out.count(fixture.PLACEHOLDER), 0)
        expected = b"/" + alias + b"0" * 32
        self.assertEqual(self.out.count(expected), 2)

    def test_memfd_prefix_is_renamed_in_both_forms(self):
        alias = self.alias(b"frida-")
        self.assertIn(alias, self.after)
        self.assertIn(b"/" + alias, self.after)

    def test_mkstemp_template_keeps_its_x(self):
        alias = self.alias(b"frida-XXXXXX")
        self.assertTrue(alias.endswith(b"XXXXXX"))
        self.assertIn(alias, self.after)

    def test_thread_names_are_renamed(self):
        for old in (b"gum-js-loop", b"pool-spawner", b"gmain", b"gdbus",
                    b"frida-main-loop", b"gum-modify-thread-worker"):
            self.assertNotIn(old, self.after, old)
            self.assertIn(self.alias(old), self.after)

    def test_protected_strings_survive(self):
        for s in (b"re.frida.HostSession17", b"re.frida.Error.NotSupported",
                  b"/re/frida/AgentSession", b"frida:rpc", b"frida_agent_main",
                  b"gum_module_get_path", b"FridaDeviceType",
                  b"Frida.LocalHostSession.close", b"0.9.27-frida"):
            self.assertIn(s, self.after, s)

    def test_core_tier_leaves_the_extra_tier_alone(self):
        for s in (b"../subprojects/frida-core/lib/agent/agent.vala", b"Frida/v17.16.4",
                  b"frida_file", b"u:object_r:frida_file:s0", b"frida_memfd"):
            self.assertIn(s, self.after, s)

    def test_a_string_that_is_a_tail_is_not_patched(self):
        # `/opt/tools/frida-agent-64.so` is one C string; only whole strings get rewritten.
        self.assertIn(b"/opt/tools/frida-agent-64.so", self.out)

    def test_embedded_dex_is_untouched(self):
        regions = find_dex_regions(self.data)
        self.assertEqual(len(regions), 1)
        start, end = regions[0]
        self.assertEqual(self.data[start:end], self.out[start:end])

    def test_dex_linked_strings_are_skipped_outside_the_dex_too(self):
        # The native and the Java side have to agree on the helper path, and the DEX copy
        # cannot be edited, so neither copy may change.
        for s in (b"/data/local/tmp/frida-helper-", b"/frida-helper-"):
            self.assertIn(s, self.out, s)
        self.assertIn("/frida-helper-", self.result.manifest["dex_linked_skipped"])

    def test_helper_blob_names_are_still_renamed(self):
        alias = self.alias(b"frida-helper-")
        self.assertIn(alias + b"64", self.after)
        self.assertIn(alias + b"32", self.after)


class TestExtraTier(unittest.TestCase):
    def setUp(self):
        self.data, _ = fixture.build()
        patcher = Patcher(profile="random", seed="test", tiers=("core", "extra"))
        self.result = patcher.patch(self.data, kind="server")
        self.after = strings_of(self.result.data)

    def test_source_paths_and_selinux_types_are_renamed(self):
        self.assertNotIn(b"../subprojects/frida-core/lib/agent/agent.vala", self.after)
        # ...but a GResource key that merely looks like a path is not.
        self.assertIn(b"/frida/runtime/", self.after)
        self.assertIn(b"/_frida_worker_runtime.js", self.after)
        self.assertNotIn(b"frida_file", self.after)
        self.assertNotIn(b"u:object_r:frida_file:s0", self.after)
        self.assertNotIn(b"Frida/v17.16.4", self.after)

    def test_selinux_type_and_its_context_get_the_same_alias(self):
        alias = None
        for token in rules.TOKENS:
            if token.text == b"frida_file":
                alias = self.result.aliases[token.alias_key]
        self.assertIn(alias, self.after)
        self.assertIn(b"u:object_r:" + alias + b":s0", self.after)

    def test_verify_still_passes(self):
        problems, _ = verify(self.data, self.result.data, "server", self.result.hits,
                             ("core", "extra"))
        self.assertEqual(problems, [])


class TestGuards(unittest.TestCase):
    def test_missing_required_token_fails_the_build(self):
        data, _ = fixture.build(omit=(b"gum-js-loop",))
        patcher = Patcher(seed="test")
        result = patcher.patch(data, kind="server")
        problems, _ = verify(data, result.data, "server", result.hits)
        self.assertTrue(any("gum-js-loop" in p for p in problems), problems)

    def test_a_touched_dex_is_caught(self):
        data, offsets = fixture.build()
        patcher = Patcher(seed="test")
        result = patcher.patch(data, kind="server")
        tampered = bytearray(result.data)
        start = offsets["__dex__"]
        tampered[start + 0x80] ^= 0xFF
        problems, _ = verify(data, bytes(tampered), "server", result.hits)
        self.assertTrue(any("DEX" in p for p in problems), problems)

    def test_a_lost_protected_string_is_caught(self):
        data, _ = fixture.build()
        patcher = Patcher(seed="test")
        result = patcher.patch(data, kind="server")
        tampered = result.data.replace(b"frida_agent_main", b"xxxxx_agent_main")
        problems, _ = verify(data, tampered, "server", result.hits)
        self.assertTrue(any("frida_agent_main" in p for p in problems), problems)

    def test_a_half_renamed_token_is_caught(self):
        # The bug this guard exists for: one copy renamed, the other left behind.
        data, offsets = fixture.build()
        patcher = Patcher(seed="test")
        result = patcher.patch(data, kind="server")
        alias = None
        for token in rules.TOKENS:
            if token.text == b"frida-zymbiote-":
                alias = result.aliases[token.alias_key]
        half = bytearray(result.data)
        at = offsets["__payload__"]
        half[at:at + 64] = data[at:at + 64]   # restore the payload copy only
        problems, _ = verify(data, bytes(half), "server", result.hits)
        self.assertTrue(any("survives" in p for p in problems), problems)
        self.assertIn(b"/" + alias, bytes(half))   # the .rodata copy is still renamed

    def test_no_survivors_in_a_clean_patch(self):
        data, _ = fixture.build()
        for tiers in (("core",), ("core", "extra")):
            result = Patcher(seed="test", tiers=tiers).patch(data, kind="server")
            problems, _ = verify(data, result.data, "server", result.hits, tiers)
            self.assertEqual(problems, [], tiers)

    def test_size_change_is_caught(self):
        data, _ = fixture.build()
        problems, _ = verify(data, data + b"\x00", "server", {})
        self.assertTrue(any("size changed" in p for p in problems), problems)


class TestKindAndProfiles(unittest.TestCase):
    def test_infer_kind_from_filename(self):
        self.assertEqual(infer_kind(b"", "frida-server-17.0.0-android-arm64"), "server")
        self.assertEqual(infer_kind(b"", "frida-gadget-17.0.0-android-arm64.so"), "gadget")
        self.assertEqual(infer_kind(b"", "frida-inject-17.0.0-android-arm64"), "inject")

    def test_infer_kind_from_content(self):
        data, _ = fixture.build()
        self.assertEqual(infer_kind(data, "fs-17.16.4"), "server")

    def test_a_server_is_not_mistaken_for_a_gadget(self):
        # frida-server carries "...not supported by frida-gadget", whose tail looks like a
        # NUL-terminated `frida-gadget` unless both sides are anchored.
        data = b"\x00Emulated realm is not supported by frida-gadget\x00" \
               b"frida-agent-<arch>.so\x00"
        self.assertEqual(infer_kind(data, "unnamed"), "server")

    def test_stable_profile_is_reproducible_and_random_is_seeded(self):
        data, _ = fixture.build()
        a = Patcher(profile="stable").patch(data, kind="server").data
        b = Patcher(profile="stable").patch(data, kind="server").data
        self.assertEqual(a, b)
        c = Patcher(profile="random", seed="17.16.4").patch(data, kind="server").data
        d = Patcher(profile="random", seed="17.16.4").patch(data, kind="server").data
        self.assertEqual(c, d)
        e = Patcher(profile="random", seed="17.16.5").patch(data, kind="server").data
        self.assertNotEqual(c, e)

    def test_no_unclassified_markers_in_the_fixture(self):
        data, _ = fixture.build()
        result = Patcher(seed="test", tiers=("core", "extra")).patch(data, kind="server")
        _, other = residuals(result.data)
        # The only marker left unclassified is the deliberate tail-of-a-longer-string case;
        # anything else appearing here means the ruleset has a gap.
        self.assertEqual(sorted(s.decode() for s in other),
                         ["/opt/tools/frida-agent-64.so"])


class TestRegions(unittest.TestCase):
    def test_no_dex_is_fine(self):
        data, _ = fixture.build(with_dex=False)
        guard = Guard(data)
        self.assertEqual(guard.regions, [])
        result = Patcher(seed="test").patch(data, kind="server")
        problems, _ = verify(data, result.data, "server", result.hits)
        self.assertEqual(problems, [])

    def test_a_bogus_dex_header_is_rejected(self):
        data = b"\x00" * 16 + b"dex\n035\x00" + b"\x00" * 200
        self.assertEqual(find_dex_regions(data), [])


if __name__ == "__main__":
    unittest.main()
