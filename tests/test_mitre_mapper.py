import unittest

from ebpf_pipeline.mitre_mapper import map_to_mitre


class TestMitreMapper(unittest.TestCase):

    def test_maps_bash_execution(self):
        event = {
            "event_type": "process_exec",
            "process": {"binary": "/bin/bash"}
        }

        result = map_to_mitre(event)

        self.assertEqual(result["mapping_status"], "candidate")
        self.assertEqual(
            result["mitre"]["technique"]["id"], "T1059.004"
        )
        self.assertEqual(
            result["mitre"]["tactic"]["name"], "Execution"
        )

    def test_maps_python_execution(self):
        event = {
            "event_type": "process_exec",
            "process": {"binary": "/usr/bin/python3"}
        }

        result = map_to_mitre(event)

        self.assertEqual(result["mapping_status"], "candidate")
        self.assertEqual(
            result["mitre"]["technique"]["id"], "T1059.006"
        )

    def test_unknown_executable_is_unmapped(self):
        event = {
            "event_type": "process_exec",
            "process": {"binary": "/usr/bin/curl"}
        }

        result = map_to_mitre(event)

        self.assertEqual(result["mapping_status"], "unmapped")
        self.assertIsNone(result["mitre"])

    def test_network_event_is_unmapped(self):
        event = {
            "event_type": "network",
            "process": {"binary": "/bin/bash"}
        }

        result = map_to_mitre(event)

        self.assertEqual(result["mapping_status"], "unmapped")
        self.assertIsNone(result["mitre"])

    def test_rejects_invalid_input(self):
        with self.assertRaises(TypeError):
            map_to_mitre("invalid event")

    def test_preserves_original_event(self):
        event = {
            "event_id": "test123",
            "event_type": "process_exec",
            "process": {"binary": "/bin/bash"}
        }

        result = map_to_mitre(event)

        self.assertEqual(result["event_id"], "test123")
        self.assertNotIn("mitre", event)

    def test_maps_ptrace_syscall(self):
        event = {
            "event_type": "process_kprobe",
            "raw": {
                "process_kprobe": {
                    "function_name": "sys_ptrace",
                    "args": [16, 1234],
                    "return": 0
                }
            }
        }

        result = map_to_mitre(event)

        self.assertEqual(result["mapping_status"], "candidate")
        self.assertEqual(result["syscall"]["name"], "ptrace")
        self.assertEqual(
            result["mitre"]["technique"]["id"], "T1055.008"
        )
        self.assertEqual(
            result["mitre"]["assessment"], "requires_context"
        )

    def test_preserves_syscall_arguments(self):
        event = {
            "event_type": "process_kprobe",
            "raw": {
                "syscall": {
                    "name": "ptrace",
                    "args": [16, 1234]
                }
            }
        }

        result = map_to_mitre(event)

        self.assertEqual(result["syscall"]["arguments"], [16, 1234])

    def test_unknown_syscall_is_unmapped(self):
        event = {
            "event_type": "process_kprobe",
            "raw": {
                "syscall": {
                    "name": "unknown_call",
                    "args": []
                }
            }
        }

        result = map_to_mitre(event)

        self.assertEqual(result["mapping_status"], "unmapped")
        self.assertIsNone(result["mitre"])

    def test_adds_syscall_schema_to_unmapped_event(self):
        event = {
            "event_type": "network",
            "process": {"binary": "/usr/bin/curl"}
        }

        result = map_to_mitre(event)

        self.assertIn("syscall", result)
        self.assertIsNone(result["syscall"]["name"])
        self.assertEqual(result["mapping_status"], "unmapped")

if __name__ == "__main__":
    unittest.main()
