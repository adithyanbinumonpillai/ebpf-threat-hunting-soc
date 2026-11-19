import unittest

from ebpf_pipeline.normalizer import normalize_event


class TestNormalizer(unittest.TestCase):

    def test_normalizes_process_event(self):
        raw = {
            "time": "2026-11-19T10:00:00Z",
            "node_name": "ubuntu-ebpf",
            "process_exec": {},
            "process": {
                "pid": 1234,
                "uid": 1000,
                "binary": "/usr/bin/curl",
                "arguments": "curl https://example.com",
            },
        }

        result = normalize_event(raw)

        self.assertEqual(result["schema_version"], "1.0")
        self.assertEqual(result["source"], "tetragon")
        self.assertEqual(result["event_type"], "process_exec")
        self.assertEqual(result["host"], "ubuntu-ebpf")
        self.assertEqual(result["process"]["pid"], 1234)
        self.assertEqual(result["process"]["binary"], "/usr/bin/curl")
        self.assertEqual(result["raw"], raw)
        self.assertTrue(result["event_id"])

    def test_generates_timestamp_when_missing(self):
        result = normalize_event({"event_type": "network"})
        self.assertTrue(result["timestamp"])
        self.assertEqual(result["event_type"], "network")

    def test_rejects_non_dictionary(self):
        with self.assertRaises(TypeError):
            normalize_event("not an event")

    def test_generates_deterministic_event_id(self):
        event = {"event_type": "file", "file": {"path": "/tmp/test"}}
        first = normalize_event(event)
        second = normalize_event(event)
        self.assertEqual(first["event_id"], second["event_id"])


if __name__ == "__main__":
    unittest.main()
