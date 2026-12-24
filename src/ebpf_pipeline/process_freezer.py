"""Safely freeze and resume an authorized process tree."""

import os
import signal


class ProcessFreezer:
    """Controlled process-tree freezer with dry-run enabled by default."""

    def __init__(self, dry_run=True, protected_pids=None):
        self.dry_run = dry_run
        self.protected_pids = set(protected_pids or [])
        self.protected_pids.add(1)

        current_pid = os.getpid()

        while current_pid > 1:
            self.protected_pids.add(current_pid)
            process = self._read_process(current_pid)

            if process is None:
                break

            current_pid = process["ppid"]

        self.frozen_processes = {}

    @staticmethod
    def _read_process(pid):
        """Read process identity and parent PID from /proc."""
        try:
            with open(f"/proc/{pid}/stat", encoding="utf-8") as file:
                stat = file.read()

            end = stat.rfind(")")
            if end < 0:
                return None

            fields = stat[end + 2:].split()

            return {
                "pid": pid,
                "state": fields[0],
                "ppid": int(fields[1]),
                "start_time": fields[19],
            }
        except (OSError, ValueError, IndexError):
            return None

    @classmethod
    def _get_process_tree(cls, root_pid):
        """Discover a process tree and fail closed on incomplete scans."""
        processes = {}
        pending = [root_pid]

        try:
            entries = os.listdir("/proc")
        except OSError:
            return None

        children = {}

        for entry in entries:
            if not entry.isdigit():
                continue

            pid = int(entry)
            process = cls._read_process(pid)

            if process is None:
                continue

            children.setdefault(process["ppid"], []).append(pid)

        while pending:
            pid = pending.pop()

            if pid in processes:
                continue

            process = cls._read_process(pid)

            if process is None:
                if pid == root_pid:
                    return None
                continue

            processes[pid] = process
            pending.extend(children.get(pid, []))

        return processes

    @staticmethod
    def _send_signal(pidfd, sig):
        """Send a signal through a process file descriptor."""
        signal.pidfd_send_signal(pidfd, sig)

    @staticmethod
    def _depth(pid, processes):
        """Calculate a process's depth within the discovered tree."""
        depth = 0
        current = pid
        visited = set()

        while current in processes:
            if current in visited:
                break
            visited.add(current)

            parent = processes[current].get("ppid")
            if parent not in processes:
                break

            depth += 1
            current = parent

        return depth

    def freeze_tree(
        self, root_pid, expected_start_time=None, authorized=False
    ):
        """Freeze an authorized process tree using pidfds."""
        if isinstance(root_pid, bool) or not isinstance(root_pid, int):
            return {"status": "rejected", "reason": "Invalid PID"}

        if root_pid <= 1:
            return {"status": "rejected", "reason": "Invalid PID"}

        if root_pid in self.protected_pids:
            return {"status": "rejected", "reason": "Protected PID"}

        if not authorized:
            return {"status": "rejected", "reason": "Explicit authorization required"}

        if expected_start_time is None:
            return {"status": "rejected", "reason": "Expected start time is required"}

        root = self._read_process(root_pid)
        if root is None or "start_time" not in root:
            return {"status": "rejected", "reason": "Could not read process start time"}

        if root["start_time"] != str(expected_start_time):
            return {"status": "rejected", "reason": "Process identity mismatch"}

        tree = self._get_process_tree(root_pid)
        if not tree or root_pid not in tree:
            return {"status": "rejected", "reason": "Could not discover process tree"}

        if any(pid in self.protected_pids for pid in tree):
            return {"status": "rejected", "reason": "Process tree contains protected PID"}

        process_ids = sorted(tree)

        if self.dry_run:
            return {"status": "dry_run", "processes": process_ids}

        pidfds = {}
        stopped = []

        try:
            for pid in process_ids:
                pidfds[pid] = os.pidfd_open(pid)

            for pid in sorted(
                process_ids,
                key=lambda item: self._depth(item, tree),
                reverse=True,
            ):
                current = self._read_process(pid)
                original = tree[pid]

                if (
                    current is None
                    or current.get("start_time") != original.get("start_time")
                    or current.get("ppid") != original.get("ppid")
                ):
                    raise RuntimeError(f"Process identity changed: {pid}")

                self._send_signal(pidfds[pid], signal.SIGSTOP)
                stopped.append(pid)

            self.frozen_processes[root_pid] = {
                "processes": tree,
                "pidfds": pidfds,
            }

            return {"status": "frozen", "processes": process_ids}

        except (OSError, RuntimeError) as error:
            for pid in reversed(stopped):
                try:
                    self._send_signal(pidfds[pid], signal.SIGCONT)
                except OSError:
                    pass

            for fd in pidfds.values():
                try:
                    os.close(fd)
                except OSError:
                    pass

            return {"status": "rejected", "reason": str(error)}

    def resume_tree(self, root_pid):
        """Resume a frozen tree and retain failed pidfds for retry."""
        record = self.frozen_processes.get(root_pid)

        if record is None:
            return {
                "status": "rejected",
                "reason": "No frozen process tree found",
            }

        processes = record["processes"]
        pidfds = record["pidfds"]
        errors = []

        for pid in sorted(
            list(pidfds),
            key=lambda item: self._depth(item, processes),
        ):
            fd = pidfds[pid]

            try:
                self._send_signal(fd, signal.SIGCONT)
                os.close(fd)
                del pidfds[pid]
            except OSError as error:
                errors.append({"pid": pid, "error": str(error)})

        remaining = sorted(pidfds)

        if not remaining:
            del self.frozen_processes[root_pid]
            status = "resumed"
        else:
            status = "partial"

        return {
            "status": status,
            "processes": sorted(processes),
            "remaining": remaining,
            "errors": errors,
        }
