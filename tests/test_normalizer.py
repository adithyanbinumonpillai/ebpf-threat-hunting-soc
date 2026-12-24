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


def test_normalizes_nested_process_kprobe_event():
    raw = {
        "time": "2026-11-29T10:00:00Z",
        "node_name": "ubuntu-ebpf",
        "process_kprobe": {
            "process": {
                "pid": 2345,
                "uid": 1000,
                "binary": "/usr/bin/python3",
                "start_time": "2026-11-29T09:59:00Z",
            },
            "function_name": "__x64_sys_setuid",
            "args": [{"int_arg": 0}],
            "return": {"int_arg": 0},
        },
    }

    result = normalize_event(raw)

    assert result["event_type"] == "process_kprobe"
    assert result["host"] == "ubuntu-ebpf"
    assert result["process"]["pid"] == 2345
    assert result["process"]["uid"] == 1000
    assert result["process"]["binary"] == "/usr/bin/python3"
    assert result["process"]["start_time"] == "2026-11-29T09:59:00Z"
    assert result["raw"] == raw


def test_timestamp_source_is_event_time():
    result = normalize_event({
        "time": "2026-11-29T10:00:00Z",
        "event_type": "network",
    })

    assert result["timestamp_source"] == "event.time"
    assert result["timestamp"] == "2026-11-29T10:00:00+00:00"


def test_timestamp_source_falls_back_to_event_timestamp():
    result = normalize_event({
        "timestamp": "2026-11-29T10:00:00Z",
        "event_type": "network",
    })

    assert result["timestamp_source"] == "event.timestamp"


def test_timestamp_source_falls_back_to_process_start_time():
    result = normalize_event({
        "process": {
            "pid": 1234,
            "start_time": "2026-11-29T10:00:00Z",
        },
    })

    assert result["timestamp_source"] == "process.start_time"


def test_generated_timestamp_is_marked():
    result = normalize_event({"event_type": "network"})

    assert result["timestamp"]
    assert result["timestamp_source"] == "generated"


def test_extracts_ptrace_request_from_integer_args():
    result = normalize_event({
        "event_type": "process_kprobe",
        "process_kprobe": {
            "function_name": "sys_ptrace",
            "args": [4, 2000, 0, 0],
            "return": 0,
        },
    })

    assert result["ptrace_request"] == 4


def test_extracts_ptrace_request_from_tetragon_int_arg():
    result = normalize_event({
        "event_type": "process_kprobe",
        "process_kprobe": {
            "function_name": "__x64_sys_ptrace",
            "args": [{"int_arg": 5}, {"int_arg": 2000}],
            "return": {"int_arg": 0},
        },
    })

    assert result["ptrace_request"] == 5
