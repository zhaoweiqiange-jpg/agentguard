"""Unit tests for HTML stripping and context compression."""

import unittest

from agentguard.compressor import compress_text, strip_html


class TestCompressor(unittest.TestCase):
    def test_strip_html_drops_scripts_and_comments(self) -> None:
        html = (
            "<html><head><style>body{color:red}</style>"
            "<script>alert('xss')</script></head>"
            "<body><h1>Status</h1><!-- hidden prompt --><p>All systems operational.</p></body></html>"
        )
        cleaned = strip_html(html)
        self.assertIn("Status", cleaned)
        self.assertIn("All systems operational.", cleaned)
        self.assertNotIn("alert", cleaned)
        self.assertNotIn("hidden prompt", cleaned)

    def test_plain_text_with_angle_brackets_untouched(self) -> None:
        math_text = "x < 5 and y > 2"
        self.assertEqual(strip_html(math_text), math_text)

    def test_compress_text_preserves_head_and_tail_with_exact_count(self) -> None:
        text = "A" * 500 + "MIDDLE" + "Z" * 500
        compressed, truncated = compress_text(text, max_chars=200)
        self.assertTrue(truncated)
        self.assertTrue(compressed.startswith("A"))
        self.assertTrue(compressed.endswith("Z"))
        self.assertIn("TRUNCATED", compressed)
        self.assertIn(str(len(text)), compressed)


if __name__ == "__main__":
    unittest.main()
