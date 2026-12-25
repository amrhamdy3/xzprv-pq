# Copyright (c) 2026 Amr Hamdy
# SPDX-License-Identifier: MIT

"""The demo's own checks: a bug must fail them, not pass them.

An earlier build of this demo caught every exception in the two KEM tamper
checks, so a decapsulation that raised on every call still printed PASS for
both. These tests are what would have caught that.
"""

import contextlib
import io
import unittest
from unittest import mock

from xzprv_pq import demo, hybrid


def exploding_decapsulate(*_args, **_kwargs):
    raise RuntimeError("a bug, not a refusal")


class TamperCheckTests(unittest.TestCase):
    def test_an_unexpected_error_is_not_swallowed_as_a_refusal(self) -> None:
        with mock.patch.object(hybrid, "kem_decapsulate", side_effect=exploding_decapsulate):
            with self.assertRaises(RuntimeError):
                demo.check_kem_tamper()
            with self.assertRaises(RuntimeError):
                demo.check_kem_ciphertext_splice()

    def test_a_broken_decapsulation_makes_the_demo_fail(self) -> None:
        output = io.StringIO()
        with mock.patch.object(hybrid, "kem_decapsulate", side_effect=exploding_decapsulate):
            with contextlib.redirect_stdout(output):
                code = demo.main()
        self.assertEqual(code, 1)
        text = output.getvalue()
        self.assertIn("DEMO RESULT: FAIL", text)
        line = next(line for line in text.splitlines() if line.startswith("[2/8]"))
        self.assertIn("FAIL", line)

    def test_the_tamper_detail_says_what_actually_happened(self) -> None:
        # The KEM has no error signal, so the honest result is a different
        # secret, not a refusal. The label used to say "both halves rejected".
        detail = demo.check_kem_tamper()
        self.assertIn("different secret", detail)
        self.assertNotIn("rejected", detail)
        self.assertNotIn("refused", detail)

    def test_the_demo_still_passes_when_nothing_is_broken(self) -> None:
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = demo.main()
        self.assertEqual(code, 0, output.getvalue())
        self.assertIn("DEMO RESULT: PASS (8 of 8 checks)", output.getvalue())


if __name__ == "__main__":
    unittest.main()
