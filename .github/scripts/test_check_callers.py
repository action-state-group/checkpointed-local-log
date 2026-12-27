# SPDX-License-Identifier: Apache-2.0
"""check_callers.py: the list of callers broken on purpose, and the verdict.

    python3 -m unittest discover -s .github/scripts -p test_check_callers.py
"""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_callers as cc  # noqa: E402

URL = "https://github.com/evidence-network/loop/issues/743"


class ParseList(unittest.TestCase):
    def test_reads_units_and_skips_comments(self):
        self.assertEqual(cc.parse_list(f"# c\n\nloop/ledger-check {URL}\n"), {"loop/ledger-check": URL})

    def test_refuses_a_bad_line(self):
        for text in (f"loop {URL}", "loop/02-book", "loop/02-book soon", f"loop/02-book {URL} extra",
                     "loop/02-book https://github.com/invalid/issues/1",
                     f"loop/02-book {URL}\nloop/02-book {URL}"):
            with self.subTest(text=text), self.assertRaises(cc.SetupError):
                cc.parse_list(text)

    def test_the_committed_list_parses(self):
        cc.parse_list(cc.LIST.read_text())


class Evaluate(unittest.TestCase):
    def check(self, statuses, listed=()):
        results = {unit: (status, "why") for unit, status in statuses.items()}
        code, lines = cc.evaluate(results, {unit: URL for unit in listed})
        return code, "\n".join(lines)

    def test_every_unit_builds(self):
        self.assertEqual(self.check({"loop/02-book": "ok"}), (0, "loop/02-book: builds"))

    def test_a_listed_broken_unit_passes_and_is_named(self):
        code, text = self.check({"loop/ledger-check": "broken"}, ["loop/ledger-check"])
        self.assertEqual(code, 0)
        self.assertIn(URL, text)

    def test_an_unlisted_broken_unit_fails(self):
        code, text = self.check({"loop/05-deal": "broken"})
        self.assertEqual(code, 1)
        self.assertIn("::error::loop/05-deal", text)

    def test_a_listed_unit_does_not_cover_another(self):
        code, text = self.check({"loop/ledger-check": "broken", "loop/02-book": "broken"}, ["loop/ledger-check"])
        self.assertEqual(code, 1)
        self.assertIn("::error::loop/02-book", text)
        self.assertNotIn("::error::loop/ledger-check", text)

    def test_a_listed_unit_that_builds_again_warns(self):
        code, text = self.check({"actionstate/go": "ok"}, ["actionstate/go"])
        self.assertEqual(code, 0)
        self.assertIn("::warning::actionstate/go: builds again", text)

    def test_a_setup_failure_is_not_a_broken_unit_even_when_listed(self):
        code, text = self.check({"actionstate/ts": "setup", "loop/02-book": "broken"}, ["actionstate/ts"])
        self.assertEqual(code, 2)
        self.assertIn("actionstate/ts: could not be tried", text)


class Attempt(unittest.TestCase):
    def test_tells_a_broken_build_from_a_failed_setup(self):
        for error, status in ((cc.Broken("b"), "broken"), (cc.SetupError("s"), "setup"), (FileNotFoundError("x"), "setup")):
            with mock.patch.dict(cc.BUILDERS, {"loop/02-book": mock.Mock(side_effect=error)}):
                self.assertEqual(cc.attempt("loop/02-book", Path())[0], status)

    def fail(self, output, code=1):
        return [sys.executable, "-c", f"import sys; print({output!r}); sys.exit({code})"]

    def test_a_compiler_diagnostic_is_a_broken_unit(self):
        for diagnostic, output in ((cc.GO, "bundle/bundle.go:620:13: undefined: mmr.VerifyRange"),
                                   (cc.GO, "vet: a.go:1:2: undefined: x"),
                                   (cc.RUSTC, "error[E0061]: this function takes 7 arguments\n   --> src/main.rs:152:9"),
                                   (cc.TSC, "src/bundle.ts(1879,5): error TS2554: Expected 7 arguments, but got 6.")):
            with self.subTest(output=output), self.assertRaises(cc.Broken):
                cc.run(self.fail(output), diagnostic=diagnostic)

    def test_a_pip_conflict_on_this_library_is_a_broken_unit(self):
        conflict = ("ERROR: Cannot install capsule-evidence==0.26.0 and checkpointed-local-log 0.22.0\n\n"
                    "The conflict is caused by:\n"
                    "    The user requested checkpointed-local-log 0.22.0 (from /x/python)\n"
                    "    capsule-evidence 0.26.0 depends on checkpointed-local-log<0.22 and >=0.21.0\n")
        with self.assertRaises(cc.Broken):
            cc.run(self.fail(conflict), diagnostic=cc.PIP)

    def test_a_pip_conflict_on_something_else_is_a_setup_failure(self):
        conflict = ("The conflict is caused by:\n"
                    "    The user requested checkpointed-local-log 0.22.0 (from /x/python)\n"
                    "    capsule-evidence 0.26.0 depends on cbor2<6.2\n")
        with self.assertRaises(cc.SetupError):
            cc.run(self.fail(conflict), diagnostic=cc.PIP)

    def test_python_resolves_the_checkout_with_both_capsule_evidence_packages(self):
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(cc, "checkout", return_value=Path("/ce")), \
                mock.patch.object(cc, "run") as run:
            cc.resolve_python("capsule-evidence/python", Path(tmp))
        pip = run.call_args_list[-1]
        argv = [str(a) for a in pip.args[0]]
        self.assertEqual(argv[1:6], ["-m", "pip", "install", "--dry-run", "--ignore-installed"])
        self.assertEqual(argv[6:], [str(cc.ROOT / "python"), "/ce/python", "/ce/python-store"])
        self.assertEqual(pip.kwargs, {"diagnostic": cc.PIP})

    def test_a_failure_without_one_is_a_setup_failure(self):
        cache = "go: failed to initialize build cache: operation not permitted"
        with self.assertRaises(cc.SetupError):
            cc.run(self.fail("error TS5081: Cannot find a tsconfig.json file."), diagnostic=cc.TSC)
        for diagnostic in (cc.GO, cc.RUSTC, cc.TSC, None):
            with self.subTest(diagnostic=diagnostic), self.assertRaises(cc.SetupError):
                cc.run(self.fail(cache), diagnostic=diagnostic)

    def test_a_killed_or_missing_tool_is_a_setup_failure(self):
        killed = [sys.executable, "-c", "import os, signal; os.kill(os.getpid(), signal.SIGKILL)"]
        for argv in (killed, self.fail("a.go:1:2: x", 127)):
            with self.subTest(argv=argv[-1]), self.assertRaises(cc.SetupError):
                cc.run(argv, diagnostic=cc.GO)

    def test_empty_helper_output_is_a_setup_failure(self):
        self.assertEqual(cc.last_line("a\nb\n", "x"), "b")
        with self.assertRaises(cc.SetupError):
            cc.last_line("\n", "x")

    def test_a_reused_work_directory_is_fetched_again_and_once_per_run(self):
        with mock.patch.object(cc, "run", return_value="0" * 40) as run, mock.patch.object(cc, "_fetched", set()):
            with tempfile.TemporaryDirectory() as tmp:
                stale = Path(tmp) / "o-r-main" / "old"
                stale.mkdir(parents=True)
                dest = cc.checkout(Path(tmp), "o/r", "main")
                cc.checkout(Path(tmp), "o/r", "main")
                self.assertFalse(stale.exists())
                self.assertEqual(run.call_count, 4)
                self.assertEqual(dest.name, "o-r-main")

    def test_a_missing_lock_row_is_a_setup_failure(self):
        self.assertEqual(cc.lock_row("a o/r main\n", "a"), ("o/r", "main"))
        with self.assertRaises(cc.SetupError):
            cc.lock_row("a o/r main\n", "b")

    def test_a_malformed_list_exits_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "list"
            bad.write_text("nonsense\n")
            with mock.patch.object(cc, "LIST", bad):
                self.assertEqual(cc.main(["--work", tmp]), 2)


if __name__ == "__main__":
    unittest.main()
