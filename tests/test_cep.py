import unittest

from ebpf_pipeline.cep import ProcessTreeCorrelator


class TestProcessTreeCorrelator(unittest.TestCase):

    def setUp(self):
        self.correlator = ProcessTreeCorrelator()

    def event(self, event_id, pid, parent_pid=None,
              host="ubuntu-ebpf", event_type="process_exec",
              timestamp="2026-11-27T10:00:00+00:00",
              binary="/usr/bin/test"):
        return {
            "event_id": event_id,
            "host": host,
            "timestamp": timestamp,
            "event_type": event_type,
            "process": {
                "pid": pid,
                "parent_pid": parent_pid,
                "binary": binary,
            },
        }

    def test_parent_child_linking(self):
        self.correlator.add_event(self.event("child", 200, 100))
        forest = self.correlator.build_forest()

        self.assertEqual(len(forest), 1)
        self.assertEqual(forest[0]["pid"], 100)
        self.assertEqual(forest[0]["children"][0]["pid"], 200)

    def test_parent_event_can_arrive_later(self):
        self.correlator.add_event(self.event("child", 200, 100))
        self.correlator.add_event(self.event("parent", 100))

        forest = self.correlator.build_forest()

        self.assertEqual(len(forest), 1)
        self.assertEqual(forest[0]["pid"], 100)
        self.assertFalse(forest[0]["placeholder"])
        self.assertEqual(forest[0]["children"][0]["pid"], 200)

    def test_duplicate_event_is_ignored(self):
        event = self.event("duplicate", 100)

        self.assertTrue(self.correlator.add_event(event))
        self.assertFalse(self.correlator.add_event(event))
        self.assertEqual(self.correlator.process_count(), 1)
        self.assertEqual(len(self.correlator.nodes[("ubuntu-ebpf", 100)].events), 1)

    def test_same_pid_on_different_hosts(self):
        self.correlator.add_event(self.event("host1", 100, host="host-one"))
        self.correlator.add_event(self.event("host2", 100, host="host-two"))

        self.assertEqual(self.correlator.process_count(), 2)
        self.assertEqual(len(self.correlator.build_forest()), 2)

    def test_process_without_parent(self):
        self.correlator.add_event(self.event("standalone", 300))

        forest = self.correlator.build_forest()

        self.assertEqual(len(forest), 1)
        self.assertEqual(forest[0]["pid"], 300)
        self.assertIsNone(forest[0]["parent_pid"])

    def test_circular_parent_relationship_is_rejected(self):
        self.correlator.add_event(self.event("first", 100, 200))
        self.correlator.add_event(self.event("second", 200, 100))

        forest = self.correlator.build_forest()

        self.assertTrue(forest)
        self.assertEqual(sum(1 for _ in forest), 1)


    def test_nested_parent_object(self):
        event = self.event("nested-child", 200)
        event["process"]["parent"] = {
            "pid": 100,
            "binary": "/usr/bin/bash",
        }

        self.correlator.add_event(event)
        forest = self.correlator.build_forest()

        self.assertEqual(forest[0]["pid"], 100)
        self.assertEqual(forest[0]["children"][0]["pid"], 200)

    def test_multiple_event_types_group_under_same_process(self):
        self.correlator.add_event(
            self.event("exec", 1234, event_type="process_exec")
        )
        self.correlator.add_event(
            self.event("network", 1234, event_type="network")
        )
        self.correlator.add_event(
            self.event("file", 1234, event_type="file")
        )

        self.assertEqual(self.correlator.process_count(), 1)
        node = self.correlator.nodes[("ubuntu-ebpf", 1234)]
        self.assertEqual(len(node.events), 3)


if __name__ == "__main__":
    unittest.main()
