import json
import tempfile
import unittest
from pathlib import Path

from scripts.collect_forensic_evidence import load_events, build_timeline


class TestForensicEvidence(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.evidence_file = Path(self.temp_dir.name) / "events.jsonl"

    def tearDown(self):
        self.temp_dir.cleanup()

    def write_events(self, events):
        with self.evidence_file.open("w", encoding="utf-8") as f:
            for event in events:
                f.write(json.dumps(event) + "\n")

    def test_load_events_and_manifest(self):
        self.write_events([
            {"timestamp": "2026-12-20T10:00:00Z",
             "event_type": "process_exec"}
        ])
        events, manifest = load_events([self.evidence_file])
        self.assertEqual(len(events), 1)
        self.assertEqual(len(manifest[0]["sha256"]), 64)

    def test_chronological_timeline(self):
        self.write_events([
            {"timestamp": "2026-12-20T10:00:05Z",
             "event_type": "file",
             "process": {"pid": 10},
             "file": {"path": "/tmp/test", "operation": "write"}},
            {"timestamp": "2026-12-20T10:00:00Z",
             "event_type": "process_exec",
             "process": {"pid": 10, "binary": "/usr/bin/bash"}}
        ])
        events, _ = load_events([self.evidence_file])
        timeline = build_timeline(events)
        self.assertEqual(timeline[0]["event_type"], "process_exec")
        self.assertEqual(timeline[1]["event_type"], "file")

    def test_network_classification(self):
        self.write_events([
            {"timestamp": "2026-12-20T10:00:00Z",
             "event_type": "network",
             "network": {"protocol": "TCP",
                         "destination": "10.0.0.5",
                         "port": 443}}
        ])
        events, _ = load_events([self.evidence_file])
        timeline = build_timeline(events)
        self.assertEqual(timeline[0]["classification"], "network_activity")

    def test_potential_lateral_movement(self):
        self.write_events([
            {"timestamp": "2026-12-20T10:00:00Z",
             "event_type": "network",
             "network": {"protocol": "TCP",
                         "destination": "10.0.0.8",
                         "port": 22}}
        ])
        events, _ = load_events([self.evidence_file])
        timeline = build_timeline(events)
        self.assertEqual(
            timeline[0]["classification"],
            "potential_lateral_movement"
        )


if __name__ == "__main__":
    unittest.main()
