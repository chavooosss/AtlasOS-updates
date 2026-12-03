from email.message import Message
from io import BytesIO
from pathlib import Path
import sys
import unittest
from unittest.mock import call, patch
from urllib.error import HTTPError

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import deployed


class DeployedApiTests(unittest.TestCase):
    now = 1_800_000_000
    token = "test-action-token"

    def error(self, code, headers=None, body=b'{}'):
        fields = Message()
        for name, value in (headers or {}).items():
            fields[name] = value
        return HTTPError(deployed.DEPLOYMENTS_URL, code, "mocked", fields, BytesIO(body))

    def setUp(self):
        self.enterContext(patch.dict(deployed.os.environ, {"GITHUB_TOKEN": self.token}, clear=True))
        self.build_opener = self.enterContext(patch.object(deployed.urllib.request, "build_opener"))
        self.request = self.build_opener.return_value.open
        self.sleep = self.enterContext(patch.object(deployed.time, "sleep"))
        self.enterContext(patch.object(deployed.time, "time", return_value=self.now))

    def test_only_pinned_api_endpoints_receive_the_token(self):
        urls = [
            deployed.DEPLOYMENTS_URL,
            deployed.STATUS_URL.format(deployment=123),
            deployed.RAW + "/" + "a" * 40 + "/publication.json",
            deployed.SITE + "/history.json",
            "https://api.github.com/repos/another/repo/deployments",
            deployed.DEPLOYMENTS_URL.replace("api.github.com", "api.github.com.invalid"),
            deployed.DEPLOYMENTS_URL.replace("https:", "http:"),
        ]
        self.request.side_effect = [BytesIO(b"{}") for _ in urls]
        for url in urls:
            self.assertEqual(deployed.read_url(url), b"{}")

        requests = [args[0] for args, _ in self.request.call_args_list]
        self.assertEqual([req.full_url for req in requests], urls)
        self.assertEqual([req.get_header("Authorization") for req in requests],
                         [f"Bearer {self.token}"] * 2 + [None] * 5)
        for req in requests[:2]:
            self.assertIn("Authorization", req.unredirected_hdrs)
            self.assertNotIn("Authorization", req.headers)
            self.assertEqual(req.get_header("Accept"), "application/vnd.github+json")
        handler = self.build_opener.call_args.args[0]
        self.assertIsInstance(handler, deployed.NoRedirect)
        self.assertIsNone(handler.redirect_request(requests[0], None, 302, "",
                                                    {}, deployed.SITE))

    def test_invalid_token_is_neither_sent_nor_reported(self):
        malformed = self.token + "\n"
        with patch.dict(deployed.os.environ, {"GITHUB_TOKEN": malformed}):
            with self.assertRaisesRegex(ValueError, "Invalid GitHub deployments API token") as result:
                deployed.read_url(deployed.DEPLOYMENTS_URL)
        self.assertNotIn(self.token, str(result.exception))
        self.request.assert_not_called()

    def test_public_local_baseline_still_works_without_token(self):
        with patch.dict(deployed.os.environ, {}, clear=True):
            self.request.return_value = BytesIO(b"[]")
            self.assertEqual(deployed.read_url(deployed.DEPLOYMENTS_URL), b"[]")
        self.assertIsNone(self.request.call_args.args[0].get_header("Authorization"))

    def test_429_honors_retry_after_seconds(self):
        self.request.side_effect = [self.error(429, {"Retry-After": "12"}), BytesIO(b"[]")]
        self.assertEqual(deployed.read_url(deployed.DEPLOYMENTS_URL), b"[]")
        self.sleep.assert_called_once_with(12)

    def test_429_honors_retry_after_http_date(self):
        self.request.side_effect = [self.error(429, {"Retry-After": "Fri, 15 Jan 2027 08:00:25 GMT"}),
                                    BytesIO(b"[]")]
        self.assertEqual(deployed.read_url(deployed.DEPLOYMENTS_URL), b"[]")
        self.sleep.assert_called_once_with(25)

    def test_exhausted_primary_limit_waits_until_after_reset(self):
        fields = {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": str(self.now + 20),
                  "Retry-After": "5"}
        self.request.side_effect = [self.error(403, fields), BytesIO(b"[]")]
        self.assertEqual(deployed.read_url(deployed.DEPLOYMENTS_URL), b"[]")
        self.sleep.assert_called_once_with(21)

    def test_secondary_limit_uses_bounded_exponential_wait(self):
        errors = [self.error(403, body=b'{"message":"You have exceeded a secondary rate limit."}')
                  for _ in range(3)]
        self.request.side_effect = errors + [BytesIO(b"[]")]
        with self.assertRaisesRegex(ValueError, "bounded retry"):
            deployed.read_url(deployed.DEPLOYMENTS_URL)
        self.assertEqual(self.request.call_count, 3)
        self.assertEqual(self.sleep.call_args_list, [call(60), call(120)])

    def test_headerless_429_uses_a_conservative_wait(self):
        self.request.side_effect = [self.error(429), BytesIO(b"[]")]
        self.assertEqual(deployed.read_url(deployed.DEPLOYMENTS_URL), b"[]")
        self.sleep.assert_called_once_with(60)

    def test_primary_limit_without_valid_reset_fails_without_early_retry(self):
        self.request.side_effect = self.error(403, {"X-RateLimit-Remaining": "0",
                                                      "X-RateLimit-Reset": "invalid"})
        with self.assertRaisesRegex(ValueError, "HTTP 403"):
            deployed.read_url(deployed.DEPLOYMENTS_URL)
        self.request.assert_called_once()
        self.sleep.assert_not_called()

    def test_wait_budget_is_not_capped_to_an_earlier_retry(self):
        self.request.side_effect = self.error(429, {"Retry-After": "3600"})
        with self.assertRaisesRegex(ValueError, "bounded retry"):
            deployed.read_url(deployed.DEPLOYMENTS_URL)
        self.request.assert_called_once()
        self.sleep.assert_not_called()

    def test_wait_budget_applies_across_attempts(self):
        self.request.side_effect = [self.error(429, {"Retry-After": "100"}),
                                    self.error(429, {"Retry-After": "100"})]
        with self.assertRaisesRegex(ValueError, "bounded retry"):
            deployed.read_url(deployed.DEPLOYMENTS_URL)
        self.assertEqual(self.request.call_count, 2)
        self.sleep.assert_called_once_with(100)

    def test_permission_and_authentication_errors_fail_without_logging_body(self):
        for code in (401, 403):
            with self.subTest(code=code):
                self.request.reset_mock()
                self.request.side_effect = self.error(code, body=self.token.encode())
                with self.assertRaisesRegex(ValueError, f"HTTP {code}") as result:
                    deployed.read_url(deployed.DEPLOYMENTS_URL)
                self.assertNotIn(self.token, str(result.exception))
                self.request.assert_called_once()
                self.sleep.assert_not_called()

    def test_raw_file_error_does_not_start_api_retry(self):
        error = self.error(429, {"Retry-After": "12"})
        self.request.side_effect = error
        try:
            with self.assertRaises(HTTPError):
                deployed.read_url(deployed.RAW + "/publication.json")
        finally:
            error.close()
        self.request.assert_called_once()
        self.sleep.assert_not_called()
        self.assertIsNone(self.request.call_args.args[0].get_header("Authorization"))
