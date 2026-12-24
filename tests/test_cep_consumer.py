import contextlib
import io
import json
import sys
import unittest
from unittest.mock import patch

from ebpf_pipeline import cep_consumer


class FakeMessage:
    def __init__(self, value):
        self.value = value


class FakeKafkaConsumer:
    def __init__(self, *args, **kwargs):
        self.closed = False
        self.messages = [
            FakeMessage({
                "event_id": "parent-event",
                "host": "ubuntu-ebpf",
                "timestamp": "2026-11-27T10:00:00Z",
                "event_type": "process_exec",
                "process": {
                    "pid": 100,
                    "binary": "/usr/bin/bash",
                },
            }),
            FakeMessage({
                "event_id": "child-event",
                "host": "ubuntu-ebpf",
                "timestamp": "2026-11-27T10:00:01Z",
                "event_type": "process_exec",
                "process": {
                    "pid": 200,
                    "binary": "/usr/bin/curl",
                    "parent": {"pid": 100},
                },
            }),
        ]

    def __iter__(self):
        return iter(self.messages)

    def close(self):
        self.closed = True


class TestCEPConsumer(unittest.TestCase):

    def test_consumes_events_and_builds_process_tree(self):
        fake_consumer = FakeKafkaConsumer()

        output = io.StringIO()

        with patch.object(
            cep_consumer,
            "KafkaConsumer",
            return_value=fake_consumer,
        ), patch.object(
            sys,
            "argv",
            ["cep_consumer", "--from-beginning"],
        ), contextlib.redirect_stdout(output):
            cep_consumer.main()

        self.assertTrue(fake_consumer.closed)

        result = output.getvalue()
        self.assertIn("PROCESS EXECUTION TREES", result)

        tree_text = result.split(
            "===== PROCESS EXECUTION TREES ====="
        )[1]
        forest = json.loads(tree_text)

        self.assertEqual(forest[0]["pid"], 100)
        self.assertEqual(forest[0]["children"][0]["pid"], 200)


if __name__ == "__main__":
    unittest.main()
