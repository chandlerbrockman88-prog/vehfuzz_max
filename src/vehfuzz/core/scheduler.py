"""Test Scheduler for managing test execution modes.

Supports:
- Parallel testing (concurrent execution)
- Sequential testing (ordered execution)

Reference: Test automation frameworks (pytest, JUnit)
"""
from __future__ import annotations

import asyncio
import threading
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

_EXECUTION_BOUNDARY_ERRORS = (RuntimeError, OSError, ValueError, TypeError)


class TestPriority(Enum):
    """Test case priority levels."""
    CRITICAL = 0
    HIGH = 1
    MEDIUM = 2
    LOW = 3
    BACKGROUND = 4


class TestStatus(Enum):
    """Test execution status."""
    PENDING = "pending"
    RUNNING = "running"
    PASSED = "passed"
    FAILED = "failed"
    SKIPPED = "skipped"
    TIMEOUT = "timeout"
    ERROR = "error"


class ScheduleMode(Enum):
    """Test scheduling modes."""
    SEQUENTIAL = "sequential"
    PARALLEL = "parallel"


@dataclass
class TestCase:
    """A test case to be scheduled."""
    test_id: str
    name: str
    data: bytes
    priority: TestPriority = TestPriority.MEDIUM
    timeout_s: float = 30.0
    retries: int = 0
    max_retries: int = 3
    dependencies: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    # Execution state
    status: TestStatus = TestStatus.PENDING
    start_time: float | None = None
    end_time: float | None = None
    result: dict[str, Any] = field(default_factory=dict)
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "test_id": self.test_id,
            "name": self.name,
            "priority": self.priority.name,
            "status": self.status.value,
            "timeout_s": self.timeout_s,
            "retries": self.retries,
            "tags": self.tags,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "duration_s": (
                self.end_time - self.start_time
                if self.start_time and self.end_time else None
            ),
            "error": self.error,
        }


@dataclass
class SchedulerStats:
    """Scheduler statistics."""
    total_tests: int = 0
    passed: int = 0
    failed: int = 0
    skipped: int = 0
    errors: int = 0
    timeouts: int = 0
    total_duration_s: float = 0.0
    start_time: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_tests": self.total_tests,
            "passed": self.passed,
            "failed": self.failed,
            "skipped": self.skipped,
            "errors": self.errors,
            "timeouts": self.timeouts,
            "pass_rate": round(self.passed / max(1, self.total_tests) * 100, 2),
            "total_duration_s": round(self.total_duration_s, 2),
            "elapsed_s": round(time.time() - self.start_time, 2),
        }


class TestExecutor(ABC):
    """Abstract base class for test executors."""

    @abstractmethod
    async def execute(self, test: TestCase) -> dict[str, Any]:
        """Execute a test case and return results."""
        ...


class TestScheduler:
    """Scheduler for managing test execution."""

    def __init__(self, config: dict[str, Any]) -> None:
        self._mode = ScheduleMode(config.get("mode", "sequential"))
        self._max_parallel = int(config.get("max_parallel", 4))
        self._default_timeout = float(config.get("default_timeout_s", 30.0))

        # Test queues
        self._pending: list[TestCase] = []
        self._running: dict[str, TestCase] = {}
        self._completed: list[TestCase] = []

        # Executor
        self._executor: TestExecutor | None = None

        # State
        self._lock = threading.RLock()
        self._running_flag = False
        self._paused = False
        self._stats = SchedulerStats()

    def set_executor(self, executor: TestExecutor) -> None:
        """Set the test executor."""
        self._executor = executor

    def add_test(self, test: TestCase) -> None:
        """Add a test to the queue."""
        with self._lock:
            if test.timeout_s <= 0:
                test.timeout_s = self._default_timeout
            self._pending.append(test)
            self._stats.total_tests += 1

    def add_tests(self, tests: list[TestCase]) -> None:
        """Add multiple tests to the queue."""
        for test in tests:
            self.add_test(test)

    def set_mode(self, mode: ScheduleMode) -> None:
        """Change scheduling mode."""
        self._mode = mode

    def _get_next_test(self) -> TestCase | None:
        """Get next test based on scheduling mode."""
        with self._lock:
            if not self._pending:
                return None

            if self._mode == ScheduleMode.SEQUENTIAL:
                return self._pending.pop(0)
            if self._mode == ScheduleMode.PARALLEL:
                return self._pending.pop(0)
            return self._pending.pop(0)

    def _check_dependencies(self, test: TestCase) -> bool:
        """Check if test dependencies are satisfied."""
        if not test.dependencies:
            return True

        with self._lock:
            completed_ids = {t.test_id for t in self._completed if t.status == TestStatus.PASSED}
            return all(dep in completed_ids for dep in test.dependencies)

    async def _execute_test(self, test: TestCase) -> None:
        """Execute a single test."""
        if self._executor is None:
            test.status = TestStatus.ERROR
            test.error = "No executor configured"
            return

        test.status = TestStatus.RUNNING
        test.start_time = time.time()

        with self._lock:
            self._running[test.test_id] = test

        try:
            # Execute with timeout
            result = await asyncio.wait_for(
                self._executor.execute(test),
                timeout=test.timeout_s,
            )
            test.result = result
            test.status = TestStatus.PASSED if result.get("passed", False) else TestStatus.FAILED

        except asyncio.TimeoutError:
            test.status = TestStatus.TIMEOUT
            test.error = f"Test timed out after {test.timeout_s}s"
            self._stats.timeouts += 1

        except _EXECUTION_BOUNDARY_ERRORS as e:
            test.status = TestStatus.ERROR
            test.error = str(e)
            self._stats.errors += 1

        finally:
            test.end_time = time.time()

            with self._lock:
                self._running.pop(test.test_id, None)
                self._completed.append(test)

                # Update stats
                if test.status == TestStatus.PASSED:
                    self._stats.passed += 1
                elif test.status == TestStatus.FAILED:
                    self._stats.failed += 1

                # Calculate duration
                if test.start_time and test.end_time:
                    self._stats.total_duration_s += test.end_time - test.start_time

    async def run_sequential(self) -> SchedulerStats:
        """Run tests sequentially."""
        self._running_flag = True
        self._stats = SchedulerStats()

        while self._running_flag:
            if self._paused:
                await asyncio.sleep(0.1)
                continue

            test = self._get_next_test()
            if test is None:
                break

            # Check dependencies
            if not self._check_dependencies(test):
                # Re-queue with lower priority
                test.priority = TestPriority(min(test.priority.value + 1, 4))
                self.add_test(test)
                continue

            await self._execute_test(test)

            # Retry failed tests
            if test.status == TestStatus.FAILED and test.retries < test.max_retries:
                test.retries += 1
                test.status = TestStatus.PENDING
                self.add_test(test)

        self._running_flag = False

        return self._stats

    async def run_parallel(self) -> SchedulerStats:
        """Run tests in parallel."""
        self._running_flag = True
        self._stats = SchedulerStats()

        async def worker() -> None:
            while self._running_flag:
                if self._paused:
                    await asyncio.sleep(0.1)
                    continue

                test = self._get_next_test()
                if test is None:
                    break

                if not self._check_dependencies(test):
                    test.priority = TestPriority(min(test.priority.value + 1, 4))
                    self.add_test(test)
                    await asyncio.sleep(0.01)
                    continue

                await self._execute_test(test)

                if test.status == TestStatus.FAILED and test.retries < test.max_retries:
                    test.retries += 1
                    test.status = TestStatus.PENDING
                    self.add_test(test)

        # Create worker tasks
        workers = [asyncio.create_task(worker()) for _ in range(self._max_parallel)]

        # Wait for all workers
        await asyncio.gather(*workers)

        self._running_flag = False

        return self._stats

    async def run(self) -> SchedulerStats:
        """Run tests based on current mode."""
        if self._mode == ScheduleMode.PARALLEL:
            return await self.run_parallel()
        else:
            return await self.run_sequential()

    def reset(self) -> None:
        """Reset scheduler state."""
        with self._lock:
            self._pending.clear()
            self._running.clear()
            self._completed.clear()
            self._stats = SchedulerStats()
            self._running_flag = False
            self._paused = False

def create_scheduler(config: dict[str, Any]) -> TestScheduler:
    """Factory function to create a test scheduler."""
    return TestScheduler(config)


def create_test_case(
    test_id: str,
    name: str,
    data: bytes,
    priority: str = "medium",
    **kwargs: Any,
) -> TestCase:
    """Factory function to create a test case."""
    priority_map = {
        "critical": TestPriority.CRITICAL,
        "high": TestPriority.HIGH,
        "medium": TestPriority.MEDIUM,
        "low": TestPriority.LOW,
        "background": TestPriority.BACKGROUND,
    }
    return TestCase(
        test_id=test_id,
        name=name,
        data=data,
        priority=priority_map.get(priority.lower(), TestPriority.MEDIUM),
        **kwargs,
    )
