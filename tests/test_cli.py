import contextlib
import io
import json
import os
import tempfile
import unittest

from firda.__main__ import main
from tests import fixture


@contextlib.contextmanager
def quiet():
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        yield out, err


class TestCli(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.src = os.path.join(self.dir, "frida-server-test-android-arm64")
        data, _ = fixture.build()
        with open(self.src, "wb") as fh:
            fh.write(data)
        self.dst = os.path.join(self.dir, "patched")
        self.manifest = os.path.join(self.dir, "manifest.json")

    def patch(self, *extra):
        with quiet() as (out, err):
            code = main(["patch", self.src, self.dst, "--seed", "test",
                         "--manifest", self.manifest] + list(extra))
        return code, out.getvalue(), err.getvalue()

    def test_patch_then_verify(self):
        code, _, err = self.patch()
        self.assertEqual(code, 0, err)
        with quiet() as (out, err):
            code = main(["verify", self.src, self.dst])
        self.assertEqual(code, 0, err.getvalue())

    def test_manifest_contents(self):
        self.patch()
        with open(self.manifest) as fh:
            manifest = json.load(fh)
        self.assertEqual(manifest["kind"], "server")
        self.assertEqual(manifest["size"], os.path.getsize(self.src))
        self.assertGreater(manifest["sites"], 20)
        self.assertIn("frida-agent-", manifest["aliases"])
        self.assertEqual(manifest["residual_other"], ["/opt/tools/frida-agent-64.so"])

    def test_strict_rejects_an_unclassified_marker(self):
        # The fixture carries exactly one on purpose, so --strict must refuse it.
        code, _, err = self.patch("--strict")
        self.assertEqual(code, 1)
        self.assertIn("unclassified", err)

    def test_verify_rejects_an_unpatched_copy(self):
        with quiet() as (out, err):
            code = main(["verify", self.src, self.src])
        self.assertEqual(code, 1)
        self.assertIn("mandatory", err.getvalue())

    def test_inspect_runs(self):
        with quiet() as (out, _):
            code = main(["inspect", self.src])
        self.assertEqual(code, 0)
        self.assertIn("would rewrite", out.getvalue())

    def test_the_core_tier_cannot_be_turned_off(self):
        with self.assertRaises(SystemExit):
            with quiet():
                main(["patch", self.src, self.dst, "--tiers", "extra"])


if __name__ == "__main__":
    unittest.main()
