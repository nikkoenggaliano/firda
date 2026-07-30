import unittest

from firda import aliases


class TestSynth(unittest.TestCase):
    STYLES = sorted(list(aliases.SUFFIX_STYLES) + ["thread", "dotted"])

    def test_length_is_exact(self):
        for style in self.STYLES:
            tail = len(aliases.SUFFIX_STYLES.get(style, ""))
            for length in range(max(tail + 1, 5), 40):
                name = aliases.synth(style, length, "seed", style)
                self.assertEqual(len(name), length, "%s/%d -> %r" % (style, length, name))

    def test_no_frida_markers_and_safe_chars(self):
        for style in self.STYLES:
            tail = len(aliases.SUFFIX_STYLES.get(style, ""))
            for length in range(max(tail + 1, 6), 40):
                name = aliases.synth(style, length, "seed", "salt")
                low = name.lower()
                for bad in aliases._BANNED:
                    self.assertNotIn(bad, low)
                for char in name:
                    self.assertIn(char, aliases._SAFE)

    def test_deterministic(self):
        a = aliases.synth("token_prefix", 12, "17.16.4", "frida-agent-")
        b = aliases.synth("token_prefix", 12, "17.16.4", "frida-agent-")
        self.assertEqual(a, b)

    def test_seed_changes_the_name(self):
        names = {aliases.synth("token_prefix", 12, str(v), "frida-agent-")
                 for v in ("17.16.4", "17.16.5", "17.17.0", "18.0.0")}
        self.assertGreater(len(names), 1)

    def test_styles_keep_their_tail(self):
        self.assertTrue(aliases.synth("mkstemp", 12, "s", "t").endswith("XXXXXX"))
        self.assertTrue(aliases.synth("token_prefix", 12, "s", "t").endswith("-"))
        self.assertTrue(aliases.synth("helper", 13, "s", "t").endswith("-helper"))
        self.assertTrue(aliases.synth("selinux_file", 10, "s", "t").endswith("_file"))
        self.assertTrue(aliases.synth("path_prefix", 6, "s", "t").endswith("/"))

    def test_pool_names_never_end_in_a_separator(self):
        # A trimmed pool entry such as `pool-` would read as a truncated name.
        for length in range(3, 30):
            for style in ("thread", "dotted"):
                self.assertNotIn(aliases.synth(style, length, "s", "t")[-1], "-.")

    def test_synth_unique_avoids_collisions(self):
        # Five characters is the tightest case: more requests than the pool has entries, so
        # this also exercises the numbering fallback.
        taken = set()
        for i in range(12):
            name = aliases.synth_unique("thread", 5, "seed", "token%d" % i, taken)
            self.assertNotIn(name, taken)
            self.assertEqual(len(name), 5)
            taken.add(name)

    def test_synth_unique_keeps_the_style_tail_when_numbering(self):
        taken = set()
        for i in range(8):
            name = aliases.synth_unique("mkstemp", 12, "seed", "t%d" % i, taken)
            self.assertTrue(name.endswith("XXXXXX"), name)
            taken.add(name)

    def test_unknown_style_is_rejected(self):
        with self.assertRaises(ValueError):
            aliases.synth("nope", 8, "s", "t")


if __name__ == "__main__":
    unittest.main()
