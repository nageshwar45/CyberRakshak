"""
Task Queue System for CyberRakshak Multi-User Support
======================================================
Provides two thread-safe resource managers:

1. EmulatorQueue — FIFO mutex for the single Android emulator.
   Only one APK can be detonated at a time. Other users wait in line
   with real-time position tracking.

2. LLMSemaphore — Concurrency limiter for Ollama LLM requests.
   Prevents GPU OOM by limiting concurrent LLM inference calls.
"""

import threading
import time
import uuid
from collections import OrderedDict


# ============================================================================
# EMULATOR QUEUE — FIFO mutex for single-emulator access
# ============================================================================
class EmulatorQueue:
    """
    Thread-safe FIFO queue that serializes access to the Android emulator.

    Usage:
        task_id = emulator_queue.enqueue("myapp.apk")
        try:
            emulator_queue.wait_for_turn(task_id, timeout=600)
            # ... run dynamic analysis ...
        finally:
            emulator_queue.release(task_id)
    """

    # Average dynamic analysis time in seconds (used for ETA estimation)
    AVG_ANALYSIS_TIME = 90

    def __init__(self):
        self._lock = threading.Lock()          # Protects internal state
        self._emulator_lock = threading.Lock() # Only 1 task uses emulator at a time
        self._queue = OrderedDict()            # task_id -> task_info dict
        self._current_task_id = None
        self._cancelled = set()                # Task IDs that have been cancelled

        # Stats
        self._total_processed = 0
        self._total_wait_sec = 0.0

    def enqueue(self, filename: str = "unknown.apk") -> str:
        """
        Add a new task to the queue. Returns a unique task_id.
        The task starts in 'waiting' state.
        """
        task_id = str(uuid.uuid4())[:8]
        with self._lock:
            self._queue[task_id] = {
                "task_id": task_id,
                "filename": filename,
                "status": "waiting",
                "enqueued_at": time.time(),
                "started_at": None,
            }
        print(f"[Queue] Task {task_id} enqueued for '{filename}'. Queue size: {len(self._queue)}")
        return task_id

    def wait_for_turn(self, task_id: str, timeout: float = 600) -> bool:
        """
        Block until it's this task's turn to use the emulator.

        Returns True if the task acquired the emulator.
        Returns False if the task was cancelled or timed out.
        """
        deadline = time.time() + timeout
        poll_interval = 1.0  # Check every 1 second

        while time.time() < deadline:
            # Check if cancelled
            if task_id in self._cancelled:
                self._cleanup_task(task_id)
                print(f"[Queue] Task {task_id} was cancelled while waiting.")
                return False

            # Check if we're first in line
            with self._lock:
                if not self._queue:
                    return False
                first_id = next(iter(self._queue))

            if first_id == task_id:
                # It's our turn — try to acquire the emulator
                acquired = self._emulator_lock.acquire(timeout=5)
                if acquired:
                    with self._lock:
                        if task_id in self._queue:
                            self._queue[task_id]["status"] = "running"
                            self._queue[task_id]["started_at"] = time.time()
                        self._current_task_id = task_id
                    print(f"[Queue] Task {task_id} acquired emulator. Starting analysis.")
                    return True

            time.sleep(poll_interval)

        # Timeout reached
        self._cleanup_task(task_id)
        print(f"[Queue] Task {task_id} timed out after {timeout}s.")
        return False

    def wait_for_turn_stream(self, task_id: str, timeout: float = 600):
        """
        Generator that yields queue positions while waiting.
        Yields True when the emulator is acquired.
        Yields False if cancelled or timed out.
        """
        deadline = time.time() + timeout
        poll_interval = 2.0  # Yield every 2 seconds

        while time.time() < deadline:
            if task_id in self._cancelled:
                self._cleanup_task(task_id)
                print(f"[Queue] Task {task_id} was cancelled while waiting.")
                yield False
                return

            with self._lock:
                if not self._queue:
                    yield False
                    return
                first_id = next(iter(self._queue))

            if first_id == task_id:
                acquired = self._emulator_lock.acquire(timeout=5)
                if acquired:
                    with self._lock:
                        if task_id in self._queue:
                            self._queue[task_id]["status"] = "running"
                            self._queue[task_id]["started_at"] = time.time()
                        self._current_task_id = task_id
                    print(f"[Queue] Task {task_id} acquired emulator.")
                    yield True
                    return
            
            position = self.get_position(task_id)
            if position > 0:
                yield position

            time.sleep(poll_interval)

        self._cleanup_task(task_id)
        print(f"[Queue] Task {task_id} timed out after {timeout}s.")
        yield False

    def release(self, task_id: str):
        """Release the emulator after analysis completes (or fails)."""
        with self._lock:
            if task_id in self._queue:
                task_info = self._queue[task_id]
                if task_info.get("started_at"):
                    wait_time = task_info["started_at"] - task_info["enqueued_at"]
                    self._total_wait_sec += wait_time
                self._total_processed += 1
                del self._queue[task_id]
            if self._current_task_id == task_id:
                self._current_task_id = None

        # Release the emulator lock so the next task can acquire it
        try:
            self._emulator_lock.release()
        except RuntimeError:
            pass  # Lock wasn't held (e.g., cancelled before acquiring)

        print(f"[Queue] Task {task_id} released emulator. Queue size: {len(self._queue)}")

    def cancel(self, task_id: str) -> bool:
        """
        Cancel a waiting task. Returns True if the task was found and cancelled.
        Cannot cancel a task that is already running.
        """
        with self._lock:
            if task_id not in self._queue:
                return False
            if self._queue[task_id]["status"] == "running":
                return False  # Can't cancel a running task
            self._cancelled.add(task_id)
        print(f"[Queue] Task {task_id} cancelled by user.")
        return True

    def get_position(self, task_id: str) -> int:
        """
        Get the queue position for a task.
        Returns 0 if running, 1+ if waiting, -1 if not found.
        """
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
        """Get current queue status for the /api/queue-status endpoint."""
        with self._lock:
            queue_length = len(self._queue)
            waiting_count = sum(1 for t in self._queue.values() if t["status"] == "waiting")
            current_filename = None
            if self._current_task_id and self._current_task_id in self._queue:
                current_filename = self._queue[self._current_task_id].get("filename")

            avg_time = (self._total_wait_sec / self._total_processed
                        if self._total_processed > 0 else self.AVG_ANALYSIS_TIME)

            return {
                "queue_length": queue_length,
                "waiting_count": waiting_count,
                "estimated_wait_sec": int(waiting_count * avg_time),
                "current_task": current_filename,
                "total_processed": self._total_processed,
            }

    def _cleanup_task(self, task_id: str):
        """Remove a task from the queue (on cancel or timeout)."""
        with self._lock:
            if task_id in self._queue:
                del self._queue[task_id]
            self._cancelled.discard(task_id)


# ============================================================================
# LLM SEMAPHORE — Concurrency limiter for Ollama
# ============================================================================
class LLMSemaphore:
    """
    Thread-safe concurrency limiter for Ollama LLM requests.

    Prevents GPU OOM by ensuring only `max_concurrent` LLM inference
    calls run simultaneously. Additional requests wait in line.

    Usage:
        if llm_semaphore.acquire(timeout=300):
            try:
                for token in stream_ollama_tokens(prompt):
                    yield token
            finally:
                llm_semaphore.release()
    """

    def __init__(self, max_concurrent: int = 1):
        self._max = max_concurrent
        self._semaphore = threading.Semaphore(max_concurrent)
        self._active_count = 0
        self._waiting_count = 0
        self._count_lock = threading.Lock()
        self._total_processed = 0

    def acquire(self, timeout: float = 300) -> bool:
        """
        Acquire a slot for LLM inference.
        Blocks until a slot is available or timeout is reached.
        Returns True if acquired, False on timeout.
        """
        with self._count_lock:
            self._waiting_count += 1

        acquired = self._semaphore.acquire(timeout=timeout)

        with self._count_lock:
            self._waiting_count -= 1
            if acquired:
                self._active_count += 1

        if acquired:
            print(f"[LLM Queue] Acquired LLM slot. Active: {self._active_count}/{self._max}")
        else:
            print(f"[LLM Queue] Timed out waiting for LLM slot after {timeout}s")

        return acquired

    def release(self):
        """Release an LLM inference slot."""
        with self._count_lock:
            self._active_count = max(0, self._active_count - 1)
            self._total_processed += 1

        self._semaphore.release()
        print(f"[LLM Queue] Released LLM slot. Active: {self._active_count}/{self._max}")

    def get_load(self) -> dict:
        """Get current LLM load for the /api/queue-status endpoint."""
        with self._count_lock:
            return {
                "active": self._active_count,
                "waiting": self._waiting_count,
                "max_concurrent": self._max,
                "total_processed": self._total_processed,
            }

# ============================================================================
# GLOBAL SINGLETONS
# ============================================================================
emulator_queue = EmulatorQueue()
# 1 for local GPU. Can be increased to 2 or more if deployed on Cloud Run with Gemini API.
llm_semaphore = LLMSemaphore(max_concurrent=1)
