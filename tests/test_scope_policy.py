import unittest

from vexor.scope import ScopePolicy


class ScopePolicyTests(unittest.TestCase):
    def setUp(self):
        self.policy = ScopePolicy(["app.test.local", "api.test.local"])

    def test_allows_exact_hosts(self):
        self.assertTrue(self.policy.validate_url("https://app.test.local/api").allowed)
        self.assertTrue(self.policy.validate_url("http://api.test.local:8080/health").allowed)

    def test_rejects_out_of_scope_hosts(self):
        decision = self.policy.validate_url("https://evil.test.local/")
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.host, "evil.test.local")

    def test_rejects_lookalike_hosts(self):
        self.assertFalse(
            self.policy.validate_url("https://app.test.local.evil.org/").allowed
        )

    def test_rejects_subdomains_by_default(self):
        self.assertFalse(
            self.policy.validate_url("https://sub.app.test.local/").allowed
        )

    def test_allows_subdomains_only_when_enabled(self):
        policy = ScopePolicy(["app.test.local"], allow_subdomains=True)
        self.assertTrue(policy.validate_url("https://sub.app.test.local/").allowed)
        self.assertFalse(policy.validate_url("https://app.test.local.evil.org/").allowed)

    def test_excluded_host_overrides_allowlist(self):
        policy = ScopePolicy(["app.test.local"], excluded_hosts=["app.test.local"])
        self.assertFalse(policy.validate_url("https://app.test.local/").allowed)

    def test_rejects_invalid_urls(self):
        self.assertFalse(self.policy.validate_url("file:///etc/passwd").allowed)
        self.assertFalse(self.policy.validate_url("not a URL").allowed)

    def test_redirect_uses_destination_scope(self):
        decision = self.policy.validate_redirect(
            "https://app.test.local/login", "https://evil.test.local/collect"
        )
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.host, "evil.test.local")


if __name__ == "__main__":
    unittest.main()
