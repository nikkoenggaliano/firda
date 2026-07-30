import collections
import unittest

from firda import report, rules
from firda.patcher import Patcher, residuals, verify
from tests import fixture


def _run(tiers=("core",)):
    data, _ = fixture.build()
    patcher = Patcher(profile="stable", tiers=tiers)
    result = patcher.patch(data, kind="server")
    problems, notes = verify(data, result.data, "server", result.hits, tiers)
    buckets, other = residuals(result.data)
    return result, problems, notes, buckets, other


class TestReport(unittest.TestCase):
    def setUp(self):
        self.result, self.problems, self.notes, self.buckets, self.other = _run()

    def render(self, **kw):
        return "\n".join(report.render(self.result, self.problems, self.notes,
                                       self.buckets, self.other, ("core",), **kw))

    def test_a_clean_patch_reports_pass(self):
        self.assertEqual(self.problems, [])
        self.assertIn("result      PASS", self.render())

    def test_strict_and_an_unclassified_marker_reports_fail(self):
        # The fixture carries exactly one unclassified marker, so --strict must turn a run
        # that verify() is happy with into a failure -- and the summary has to agree with
        # the exit code the CLI is about to return.
        self.assertTrue(self.other)
        text = self.render(strict=True)
        self.assertIn("result      FAIL", text)
        self.assertNotIn("result      PASS", text)

    def test_a_size_change_is_called_out(self):
        self.result.data = self.result.data + b"\x00"
        self.assertIn("every offset after the first edit is now wrong", self.render())

    def test_every_token_in_the_tier_is_listed(self):
        text = self.render()
        for token in rules.TOKENS:
            if token.tier == "core":
                self.assertIn(token.label, text)

    def test_a_token_this_binary_lacks_is_not_shown_as_renamed(self):
        # The fixture has no gadget name. That is not an error for a server, but the log
        # must not imply it was renamed.
        self.assertIn("not present in this binary", self.render())

    def test_the_other_bucket_is_always_shown(self):
        # An empty `other` bucket is the invariant the ruleset is judged by, so the log
        # states it rather than leaving it to be inferred from an absence.
        lines = report.residual(collections.Counter({"dbus": 3}), collections.Counter())
        self.assertTrue(any(line.split()[0] == "other" for line in lines))

    def test_alias_table_covers_the_tier(self):
        patcher = Patcher(profile="stable", tiers=("core", "extra"))
        lines = report.alias_table(patcher.aliases, ("core", "extra"))
        self.assertEqual(len(lines), len([t for t in rules.TOKENS
                                          if t.tier in ("core", "extra")]))

    def test_every_residual_bucket_has_a_reason(self):
        # A surviving marker is only acceptable if the log can say why it survived.
        for name, _ in rules.RESIDUAL_BUCKETS:
            self.assertIn(name, rules.RESIDUAL_NOTES)
        for name in ("other", "dex-linked"):
            self.assertIn(name, rules.RESIDUAL_NOTES)


if __name__ == "__main__":
    unittest.main()
