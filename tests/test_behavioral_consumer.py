import contextlib
import io
import os
import sys
import unittest
from unittest.mock import patch

from ebpf_pipeline import behavioral_consumer


class FakeMessage:
    def __init__(self, value):
        self.value = value
        self.offset = 7


class FakeKafkaConsumer:
    def __init__(self, *args, **kwargs):
        self.messages = [
            FakeMessage({"event_type": "test_event"})
        ]
        self.commits = 0
        self.closed = False

    def __iter__(self):
        return iter(self.messages)

    def commit(self):
        self.commits += 1

    def close(self):
        self.closed = True


class TestBehavioralConsumerWebhook(unittest.TestCase):

    def setUp(self):
        self.alert = {
            "alert_id": "test-alert-123",
            "alert_type": "behavioral_anomaly",
            "severity": "high",
            "description": "Test alert",
        }

    def run_consumer(self, webhook_url, delivery_result):
        fake_consumer = FakeKafkaConsumer()
        output = io.StringIO()

        with patch.object(
            behavioral_consumer,
            "KafkaConsumer",
            return_value=fake_consumer,
        ), patch.object(
            behavioral_consumer,
            "BehavioralDetectionEngine",
        ) as engine_class, patch.object(
            behavioral_consumer,
            "dispatch_alert",
            return_value=delivery_result,
        ) as dispatch, patch.object(
            sys,
            "argv",
            ["behavioral_consumer"],
        ), patch.dict(
            os.environ,
            {
    "N8N_WEBHOOK_URL": webhook_url,
    "N8N_WEBHOOK_TOKEN": "test-secret-token",
},
        ), contextlib.redirect_stdout(output):

            engine_class.return_value.observe.return_value = [self.alert]
            behavioral_consumer.main()

        return fake_consumer, dispatch, output.getvalue()

    def test_dispatches_alert_when_webhook_is_configured(self):
        consumer, dispatch, output = self.run_consumer(
            "http://127.0.0.1:5678/webhook/test-alerts",
            True,
        )

        dispatch.assert_called_once_with(
    self.alert,
    "http://127.0.0.1:5678/webhook/test-alerts",
    webhook_token="test-secret-token",
)
        self.assertEqual(consumer.commits, 1)
        self.assertTrue(consumer.closed)
        self.assertIn("n8n webhook delivered", output)
        self.assertIn('"test-alert-123"', output)

    def test_delivery_failure_does_not_stop_processing(self):
        consumer, dispatch, output = self.run_consumer(
            "http://127.0.0.1:5678/webhook/test-alerts",
            False,
        )

        dispatch.assert_called_once()
        self.assertEqual(consumer.commits, 1)
        self.assertTrue(consumer.closed)
        self.assertIn("WARNING: n8n webhook delivery failed", output)
        self.assertIn("Events processed: 1", output)

    def test_webhook_is_skipped_when_not_configured(self):
        consumer, dispatch, output = self.run_consumer("", None)

        dispatch.assert_not_called()
        self.assertEqual(consumer.commits, 1)
        self.assertTrue(consumer.closed)
        self.assertIn('"test-alert-123"', output)
        self.assertNotIn("n8n webhook delivered", output)


if __name__ == "__main__":
    unittest.main()
