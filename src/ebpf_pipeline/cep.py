"""Correlate normalized eBPF events into process execution trees."""

from collections import defaultdict


class ProcessNode:
    """Represent one process and the events associated with it."""

    def __init__(self, host, pid):
        self.host = host
        self.pid = pid
        self.parent_pid = None
        self.binary = None
        self.start_time = None
        self.events = []
        self.children = set()
        self.parent_key = None
        self.placeholder = True


class ProcessTreeCorrelator:
    """Build process trees from normalized, potentially disordered events."""

    def __init__(self):
        self.nodes = {}
        self.seen_event_ids = set()

    def _get_node(self, host, pid):
        key = (host, pid)

        if key not in self.nodes:
            self.nodes[key] = ProcessNode(host, pid)

        return self.nodes[key]

    def _would_create_cycle(self, child_key, parent_key):
        current = parent_key
        visited = set()

        while current is not None and current not in visited:
            if current == child_key:
                return True

            visited.add(current)
            node = self.nodes.get(current)
            current = node.parent_key if node else None

        return False

    def add_event(self, event):
        """Add one normalized event and correlate it with its process."""

        if not isinstance(event, dict):
            raise TypeError("Event must be a dictionary")

        event_id = event.get("event_id")

        if event_id:
            if event_id in self.seen_event_ids:
                return False
            self.seen_event_ids.add(event_id)

        process = event.get("process") or {}

        if not isinstance(process, dict):
            return False

        pid = process.get("pid")

        if pid is None:
            return False

        host = event.get("host") or "unknown"
        node = self._get_node(host, pid)

        node.placeholder = False
        node.binary = process.get("binary") or node.binary
        node.start_time = (
            process.get("start_time") or node.start_time
        )

        parent = process.get("parent")
        parent_pid = None

        if isinstance(parent, dict):
            parent_pid = parent.get("pid")
        elif isinstance(parent, int):
            parent_pid = parent

        if parent_pid is None:
            parent_pid = process.get("parent_pid")

        if parent_pid is not None and parent_pid != pid:
            parent_key = (host, parent_pid)

            self._get_node(host, parent_pid)

            if not self._would_create_cycle(
                (host, pid), parent_key
            ):
                if node.parent_key != parent_key:
                    if node.parent_key in self.nodes:
                        self.nodes[node.parent_key].children.discard(
                            (host, pid)
                        )

                    node.parent_key = parent_key
                    node.parent_pid = parent_pid
                    self.nodes[parent_key].children.add((host, pid))

        node.events.append(event)
        node.events.sort(key=lambda item: item.get("timestamp", ""))

        return True

    def _serialize(self, key, visited=None):
        if visited is None:
            visited = set()

        if key in visited:
            return None

        visited.add(key)
        node = self.nodes[key]

        children = []

        for child_key in sorted(
            node.children, key=lambda item: (str(item[0]), item[1])
        ):
            child = self._serialize(child_key, visited)

            if child is not None:
                children.append(child)

        return {
            "host": node.host,
            "pid": node.pid,
            "parent_pid": node.parent_pid,
            "binary": node.binary,
            "start_time": node.start_time,
            "placeholder": node.placeholder,
            "events": node.events,
            "children": children,
        }

    def build_forest(self, host=None):
        """Return all process trees, optionally filtered by host."""

        roots = []

        for key, node in self.nodes.items():
            if host is not None and node.host != host:
                continue

            if node.parent_key is None or node.parent_key not in self.nodes:
                roots.append(key)

        roots.sort(key=lambda item: (str(item[0]), item[1]))

        forest = []

        for key in roots:
            tree = self._serialize(key)

            if tree is not None:
                forest.append(tree)

        return forest

    def process_count(self):
        """Return the number of unique host/PID process entries."""
        return len(self.nodes)
