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

    def test_cn_mobile_redacted_by_default(self) -> None:
        raw = "客服电话 13800138000，邮箱 alice@example.com"
        cleaned, records = redact_sensitive(raw)
        self.assertNotIn("13800138000", cleaned)
        self.assertNotIn("alice@example.com", cleaned)
        kinds = {r.kind for r in records}
        self.assertIn("cn_mobile_number", kinds)
        self.assertIn("email_address", kinds)


if __name__ == "__main__":
    unittest.main()
