"""
task_logger.py -- Log all agent activity to files for later review.

Each task creates a log file in the logs/ directory:
  logs/task_20260211_234911_nmap_scan.log

Log files contain:
  - Task description and timestamps
  - All tool calls and their output
  - Agent reasoning (Thought/Action/Final Answer)
  - Human messages injected during the task
  - Final results and duration
"""

import os
import sys
import re
from datetime import datetime
from config import LOG_DIR


class TaskLogger:
    """Logs all task activity to a file."""

    def __init__(self, task_description: str):
        self.task_description = task_description
        self.start_time = datetime.now()
        self.filename = self._make_filename(task_description)
        self.filepath = os.path.join(LOG_DIR, self.filename)
        self._file = open(self.filepath, 'w', encoding='utf-8')

        # Write header
        self._file.write(f"{'=' * 70}\n")
        self._file.write(f"TASK LOG\n")
        self._file.write(f"{'=' * 70}\n")
        self._file.write(f"Task:    {task_description}\n")
        self._file.write(f"Started: {self.start_time.strftime('%Y-%m-%d %H:%M:%S')}\n")
        self._file.write(f"Log:     {self.filepath}\n")
        self._file.write(f"{'=' * 70}\n\n")
        self._file.flush()

    def _make_filename(self, description: str) -> str:
        """Create a log filename from the task description."""
        timestamp = self.start_time.strftime('%Y%m%d_%H%M%S')
        slug = re.sub(r'[^a-z0-9]+', '_', description.lower())[:50].strip('_')
        return f"task_{timestamp}_{slug}.log"

    def write(self, text: str):
        """Write a line to the log file."""
        if self._file and not self._file.closed:
            timestamp = datetime.now().strftime('%H:%M:%S')
            self._file.write(f"[{timestamp}] {text}\n")
            self._file.flush()

    def write_raw(self, text: str):
        """Write raw text to the log (no timestamp prefix)."""
        if self._file and not self._file.closed:
            self._file.write(text + '\n')
            self._file.flush()

    def write_section(self, title: str, content: str = ""):
        """Write a section header with optional content."""
        if self._file and not self._file.closed:
            timestamp = datetime.now().strftime('%H:%M:%S')
            self._file.write(f"\n[{timestamp}] --- {title} ---\n")
            if content:
                self._file.write(content + '\n')
            self._file.flush()

    def finalize(self, result: str = ""):
        """Write the final summary and close the log file."""
        if self._file and not self._file.closed:
            end_time = datetime.now()
            duration = end_time - self.start_time
            minutes = int(duration.total_seconds() // 60)
            seconds = int(duration.total_seconds() % 60)

            self._file.write(f"\n{'=' * 70}\n")
            self._file.write(f"TASK COMPLETED\n")
            self._file.write(f"{'=' * 70}\n")
            self._file.write(f"Finished: {end_time.strftime('%Y-%m-%d %H:%M:%S')}\n")
            self._file.write(f"Duration: {minutes}m {seconds}s\n")
            if result:
                self._file.write(f"\nFINAL RESULT:\n{result}\n")
            self._file.write(f"{'=' * 70}\n")
            self._file.flush()
            self._file.close()

        return self.filepath

    def __del__(self):
        """Ensure file is closed on garbage collection."""
        if hasattr(self, '_file') and self._file and not self._file.closed:
            self._file.close()


class TeeOutput:
    """
    Tee stdout to both the terminal and a log file.

    Usage:
        logger = TaskLogger("my task")
        tee = TeeOutput(logger)
        tee.start()
        # ... all print() output goes to both terminal and log
        tee.stop()
    """

    def __init__(self, task_logger: TaskLogger):
        self.task_logger = task_logger
        self._original_stdout = None
        self._original_stderr = None

    def start(self):
        """Start teeing output."""
        self._original_stdout = sys.stdout
        self._original_stderr = sys.stderr
        sys.stdout = _TeeWriter(self._original_stdout, self.task_logger)
        sys.stderr = _TeeWriter(self._original_stderr, self.task_logger)

    def stop(self):
        """Stop teeing output, restore original stdout/stderr."""
        if self._original_stdout:
            sys.stdout = self._original_stdout
        if self._original_stderr:
            sys.stderr = self._original_stderr


class _TeeWriter:
    """Internal: writes to both a stream and a task logger."""

    def __init__(self, stream, task_logger: TaskLogger):
        self.stream = stream
        self.task_logger = task_logger

    def write(self, text):
        self.stream.write(text)
        if text.strip():
            self.task_logger.write_raw(text.rstrip('\n'))

    def flush(self):
        self.stream.flush()

    # Proxy other attributes to the original stream
    def __getattr__(self, name):
        return getattr(self.stream, name)
