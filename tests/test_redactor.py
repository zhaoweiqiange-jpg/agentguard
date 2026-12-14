"""Unit tests for secret and PII redaction."""

import unittest

from agentguard.redactor import redact_sensitive


class TestRedactor(unittest.TestCase):
    def test_redacts_api_keys_and_tokens(self) -> None:
        raw = (
            "github=ghp_1234567890abcdef1234567890abcdef1234 "
            "aws=AKIAIOSFODNN7EXAMPLE "
            "openai=sk-proj-abcdefghijklmnopqrstuvwxyz123456"
        )
        cleaned, records = redact_sensitive(raw, redact_secrets=True, redact_pii=False)
        self.assertNotIn("ghp_", cleaned)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", cleaned)
        self.assertNotIn("sk-proj-", cleaned)
        kinds = {r.kind: r.count for r in records}
        self.assertEqual(kinds.get("github_token"), 1)
        self.assertEqual(kinds.get("aws_access_key"), 1)
        self.assertEqual(kinds.get("openai_api_key"), 1)

    def test_pii_redaction_opt_in(self) -> None:
        raw = "Contact alice@example.com or 415-555-0199."
        no_pii, records_none = redact_sensitive(raw, redact_secrets=True, redact_pii=False)
        self.assertIn("alice@example.com", no_pii)
        self.assertEqual(records_none, [])

        with_pii, records_pii = redact_sensitive(raw, redact_secrets=True, redact_pii=True)
        self.assertNotIn("alice@example.com", with_pii)
        self.assertNotIn("415-555-0199", with_pii)
        self.assertEqual(len(records_pii), 2)


if __name__ == "__main__":
    unittest.main()
