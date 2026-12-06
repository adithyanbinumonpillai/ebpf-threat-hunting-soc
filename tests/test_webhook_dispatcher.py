
import json
import unittest
from unittest.mock import MagicMock, patch

from ebpf_pipeline import webhook_dispatcher


class TestWebhookDispatcher(unittest.TestCase):

    def setUp(self):
        self.alert = {
            "alert_id": "test-alert-123",
            "alert_type": "behavioral_anomaly",
            "severity": "high",
            "description": "Test alert",
        }
        self.webhook_url = "http://127.0.0.1:5678/webhook/test-alerts"
        self.webhook_token = "test-secret-token"

    def test_sends_alert_as_json(self):
        response = MagicMock()
        response.getcode.return_value = 200
        response.__enter__.return_value = response

        with patch.object(
            webhook_dispatcher,
            "urlopen",
            return_value=response,
        ) as mock_urlopen:
            result = webhook_dispatcher.dispatch_alert(
                self.alert,
                self.webhook_url,
                webhook_token=self.webhook_token,
            )

        self.assertTrue(result)

        request = mock_urlopen.call_args.args[0]
        self.assertEqual(request.get_method(), "POST")
        self.assertEqual(
            request.get_header("Content-type"),
            "application/json",
        )
        self.assertEqual(
            request.get_header("X-alert-id"),
            "test-alert-123",
        )
        self.assertEqual(
            request.get_header("X-soc-webhook-token"),
            self.webhook_token,
        )
        self.assertEqual(
            json.loads(request.data.decode("utf-8")),
            self.alert,
        )
        mock_urlopen.assert_called_once()

    def test_returns_none_when_webhook_is_not_configured(self):
        with patch.object(webhook_dispatcher, "urlopen") as mock_urlopen:
            result = webhook_dispatcher.dispatch_alert(self.alert, None)

        self.assertIsNone(result)
        mock_urlopen.assert_not_called()

    def test_returns_false_when_token_is_missing(self):
        with patch.object(webhook_dispatcher, "urlopen") as mock_urlopen:
            result = webhook_dispatcher.dispatch_alert(
                self.alert,
                self.webhook_url,
            )

        self.assertFalse(result)
        mock_urlopen.assert_not_called()

    def test_returns_false_when_webhook_is_unavailable(self):
        with patch.object(
            webhook_dispatcher,
            "urlopen",
            side_effect=webhook_dispatcher.URLError("Connection refused"),
        ):
            result = webhook_dispatcher.dispatch_alert(
                self.alert,
                self.webhook_url,
                webhook_token=self.webhook_token,
            )

        self.assertFalse(result)

    def test_returns_false_for_non_success_http_status(self):
        response = MagicMock()
        response.getcode.return_value = 500
        response.__enter__.return_value = response

        with patch.object(
            webhook_dispatcher,
            "urlopen",
            return_value=response,
        ):
            result = webhook_dispatcher.dispatch_alert(
                self.alert,
                self.webhook_url,
                webhook_token=self.webhook_token,
            )

        self.assertFalse(result)


if __name__ == "__main__":
    unittest.main()
