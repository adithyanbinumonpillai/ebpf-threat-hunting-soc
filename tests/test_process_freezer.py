import os
import unittest
import signal
from unittest.mock import patch

from ebpf_pipeline.process_freezer import ProcessFreezer


class TestProcessFreezer(unittest.TestCase):

    def setUp(self):
        self.freezer = ProcessFreezer(dry_run=True)

    def test_dry_run_enabled_by_default(self):
        freezer = ProcessFreezer()
        self.assertTrue(freezer.dry_run)

    def test_system_pid_protected(self):
        self.assertIn(1, self.freezer.protected_pids)

    def test_current_process_protected(self):
        self.assertIn(os.getpid(), self.freezer.protected_pids)

    def test_invalid_pid_rejected(self):
        result = self.freezer.freeze_tree(0, authorized=True)
        self.assertEqual(result["status"], "rejected")

    def test_boolean_pid_rejected(self):
        result = self.freezer.freeze_tree(True, authorized=True)
        self.assertEqual(result["status"], "rejected")

    def test_unauthorized_freeze_rejected(self):
        result = self.freezer.freeze_tree(99999)
        self.assertEqual(result["status"], "rejected")
        self.assertIn("authorization", result["reason"])

    def test_missing_start_time_rejected(self):
        with patch.object(
            ProcessFreezer, "_read_process",
            return_value={"start_time": "123", "ppid": 2}
        ):
            result = self.freezer.freeze_tree(
                99999, authorized=True
            )
        self.assertEqual(result["status"], "rejected")
        self.assertIn("start time", result["reason"])

    def test_dry_run_does_not_send_signals(self):
        with patch.object(
            ProcessFreezer, "_read_process",
            return_value={
                "pid": 99999,
                "state": "S",
                "ppid": 2,
                "start_time": "123",
            }
        ), patch.object(
            ProcessFreezer, "_get_process_tree",
            return_value={
                99999: {
                    "pid": 99999,
                    "state": "S",
                    "ppid": 2,
                    "start_time": "123",
                }
            }
        ), patch("os.kill") as mock_kill:

            result = self.freezer.freeze_tree(
                99999,
                expected_start_time="123",
                authorized=True,
            )

            self.assertEqual(result["status"], "dry_run")
            mock_kill.assert_not_called()

    def test_process_identity_mismatch_rejected(self):
            with patch.object(
                ProcessFreezer,
                "_read_process",
                return_value={
                    "pid": 99999,
                    "state": "S",
                    "ppid": 2,
                    "start_time": "456",
                },
            ):
                result = self.freezer.freeze_tree(
                    99999,
                    expected_start_time="123",
                    authorized=True,
                )

            self.assertEqual(result["status"], "rejected")
            self.assertIn("identity mismatch", result["reason"])

    def test_partial_resume_retains_failed_pidfd_for_retry(self):
            self.freezer.dry_run = False

            processes = {
                100: {"pid": 100, "ppid": 1},
                101: {"pid": 101, "ppid": 100},
            }

            self.freezer.frozen_processes[100] = {
                "processes": processes,
                "pidfds": {100: 10, 101: 11},
            }

            with patch.object(
                self.freezer,
                "_send_signal",
                side_effect=[OSError("temporary failure"), None],
            ), patch("os.close") as mock_close:

                result = self.freezer.resume_tree(100)

            self.assertEqual(result["status"], "partial")
            self.assertEqual(result["remaining"], [100])
            self.assertEqual(
                self.freezer.frozen_processes[100]["pidfds"],
                {100: 10},
            )
            mock_close.assert_called_once_with(11)

            with patch.object(
                self.freezer,
                "_send_signal",
            ) as mock_signal, patch("os.close") as mock_close:

                result = self.freezer.resume_tree(100)

            self.assertEqual(result["status"], "resumed")
            self.assertEqual(result["remaining"], [])
            self.assertNotIn(100, self.freezer.frozen_processes)
            mock_signal.assert_called_once_with(10, signal.SIGCONT)
            mock_close.assert_called_once_with(10)

if __name__ == "__main__":
    unittest.main()
