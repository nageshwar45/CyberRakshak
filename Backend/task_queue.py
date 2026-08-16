"""
Task Queue System for CyberRakshak Multi-User Support
======================================================
Provides thread-safe resource managers with queue tracking:

1. emulator_queue — FIFO mutex for the single Android emulator.
2. llm_queue — FIFO mutex for the Ollama LLM requests.
"""

import threading
import time
import uuid
from collections import OrderedDict

class ResourceQueue:
    """
    Thread-safe FIFO queue that serializes access to a specific resource.
    """
    def __init__(self, resource_name: str, avg_analysis_time: int):
        self.name = resource_name
        self.avg_analysis_time = avg_analysis_time
        self._lock = threading.Lock()
        self._resource_lock = threading.Lock() # Enforces max_concurrent=1
        self._queue = OrderedDict()
        self._current_task_id = None
        self._cancelled = set()
        
        self._total_processed = 0
        self._total_wait_sec = 0.0
        self._total_processing_sec = 0.0

    def enqueue(self, task_name: str = "unknown") -> str:
        task_id = str(uuid.uuid4())[:8]
        with self._lock:
            self._queue[task_id] = {
                "task_id": task_id,
                "task_name": task_name,
                "status": "waiting",
                "enqueued_at": time.time(),
                "started_at": None,
            }
        print(f"[{self.name} Queue] Task {task_id} enqueued for '{task_name}'. Queue size: {len(self._queue)}")
        return task_id

    def wait_for_turn(self, task_id: str, timeout: float = 600) -> bool:
        deadline = time.time() + timeout
        poll_interval = 1.0

        while time.time() < deadline:
            if task_id in self._cancelled:
                self._cleanup_task(task_id)
                print(f"[{self.name} Queue] Task {task_id} cancelled.")
                return False

            with self._lock:
                if not self._queue:
                    return False
                first_id = next(iter(self._queue))

            if first_id == task_id:
                acquired = self._resource_lock.acquire(timeout=5)
                if acquired:
                    with self._lock:
                        if task_id in self._queue:
                            self._queue[task_id]["status"] = "running"
                            self._queue[task_id]["started_at"] = time.time()
                        self._current_task_id = task_id
                    print(f"[{self.name} Queue] Task {task_id} acquired {self.name}.")
                    return True

            time.sleep(poll_interval)

        self._cleanup_task(task_id)
        print(f"[{self.name} Queue] Task {task_id} timed out.")
        return False

    def wait_for_turn_stream(self, task_id: str, timeout: float = 600):
        deadline = time.time() + timeout
        poll_interval = 2.0

        while time.time() < deadline:
            if task_id in self._cancelled:
                self._cleanup_task(task_id)
                print(f"[{self.name} Queue] Task {task_id} cancelled.")
                yield False
                return

            with self._lock:
                if not self._queue:
                    yield False
                    return
                first_id = next(iter(self._queue))

            if first_id == task_id:
                acquired = self._resource_lock.acquire(timeout=5)
                if acquired:
                    with self._lock:
                        if task_id in self._queue:
                            self._queue[task_id]["status"] = "running"
                            self._queue[task_id]["started_at"] = time.time()
                        self._current_task_id = task_id
                    print(f"[{self.name} Queue] Task {task_id} acquired {self.name}.")
                    yield True
                    return
            
            position = self.get_position(task_id)
            if position > 0:
                yield position

            time.sleep(poll_interval)

        self._cleanup_task(task_id)
        print(f"[{self.name} Queue] Task {task_id} timed out.")
        yield False

    def release(self, task_id: str):
        with self._lock:
            if task_id in self._queue:
                task_info = self._queue[task_id]
                if task_info.get("started_at"):
                    wait_time = task_info["started_at"] - task_info["enqueued_at"]
                    self._total_wait_sec += wait_time
                    processing_time = time.time() - task_info["started_at"]
                    self._total_processing_sec += processing_time
                self._total_processed += 1
                del self._queue[task_id]
            if self._current_task_id == task_id:
                self._current_task_id = None

        try:
            self._resource_lock.release()
        except RuntimeError:
            pass

        print(f"[{self.name} Queue] Task {task_id} released. Queue size: {len(self._queue)}")

    def get_avg_processing_time(self) -> float:
        """Returns the average time a task holds the resource (for wait estimation)."""
        if self._total_processed > 0:
            return self._total_processing_sec / self._total_processed
        return float(self.avg_analysis_time)

    def cancel(self, task_id: str) -> bool:
        with self._lock:
            if task_id not in self._queue:
                return False
            if self._queue[task_id]["status"] == "running":
                return False
            self._cancelled.add(task_id)
        print(f"[{self.name} Queue] Task {task_id} cancelled by user.")
        return True

    def get_position(self, task_id: str) -> int:
        with self._lock:
            if task_id not in self._queue:
                return -1
            if self._queue[task_id]["status"] == "running":
                return 0
            position = 0
            for tid in self._queue:
                if tid == task_id:
                    return position
                position += 1
        return -1

    def get_queue_status(self) -> dict:
        with self._lock:
            queue_length = len(self._queue)
            waiting_count = sum(1 for t in self._queue.values() if t["status"] == "waiting")
            current_task_name = None
            if self._current_task_id and self._current_task_id in self._queue:
                current_task_name = self._queue[self._current_task_id].get("task_name")

            avg_time = (self._total_wait_sec / self._total_processed
                        if self._total_processed > 0 else self.avg_analysis_time)

            return {
                "queue_length": queue_length,
                "waiting_count": waiting_count,
                "estimated_wait_sec": int(waiting_count * avg_time),
                "current_task": current_task_name,
                "total_processed": self._total_processed,
            }

    def _cleanup_task(self, task_id: str):
        with self._lock:
            if task_id in self._queue:
                del self._queue[task_id]
            self._cancelled.discard(task_id)


# ============================================================================
# GLOBAL SINGLETONS
# ============================================================================
emulator_queue = ResourceQueue("Emulator", avg_analysis_time=90)
llm_queue = ResourceQueue("LLM", avg_analysis_time=30)
