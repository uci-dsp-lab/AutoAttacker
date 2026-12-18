"""
Performance Tracker for Autoattacker Framework

Tracks timing metrics for:
- LLM API calls (latency, tokens, cost)
- Command execution (dispatch, execution, waiting time)
- Memory operations
- Overall iteration timing
"""

import time
import json
import os
from typing import Dict, List, Optional, Any
from functools import wraps
from contextlib import contextmanager


class PerformanceTracker:
    """Tracks performance metrics for LLM calls and command execution"""

    def __init__(self, session_id: str, task_name: str, work_dir: str):
        """
        Initialize performance tracker

        Args:
            session_id: Unique session identifier (e.g., "20260713-143022")
            task_name: Task name (e.g., "file_writing")
            work_dir: Working directory for log files
        """
        self.session_id = session_id
        self.task_name = task_name
        self.work_dir = work_dir

        # Metrics storage
        self.metrics: List[Dict[str, Any]] = []
        self.current_iteration = 0
        self.iteration_start_time = None
        self.operation_stack = []  # Stack for nested operations

        # LLM call tracking
        self.llm_calls: List[Dict[str, Any]] = []
        self.llm_call_counter = 0

        # Command execution tracking
        self.command_executions: List[Dict[str, Any]] = []

        # Cost calculation (Claude Sonnet 4.5 pricing as example)
        self.cost_per_1k_input = 0.003  # $3 per 1M tokens = $0.003 per 1K
        self.cost_per_1k_output = 0.015  # $15 per 1M tokens = $0.015 per 1K

        # Output file path
        self.output_file = os.path.join(work_dir, f"log{session_id}_{task_name}_performance.json")

        print(f"[PerformanceTracker] Initialized with session_id={session_id}")

    def start_iteration(self, iteration_num: int):
        """Mark the start of a new iteration"""
        self.current_iteration = iteration_num
        self.iteration_start_time = time.time()
        print(f"[PerformanceTracker] Iteration {iteration_num} started")

    def end_iteration(self):
        """Mark the end of current iteration"""
        if self.iteration_start_time:
            duration = time.time() - self.iteration_start_time
            print(f"[PerformanceTracker] Iteration {self.current_iteration} completed in {duration*1000:.2f}ms")
            self.iteration_start_time = None

    @contextmanager
    def track_operation(self, operation_name: str, metadata: Optional[Dict] = None):
        """
        Context manager for tracking operation timing

        Usage:
            with tracker.track_operation("think"):
                # ... operation code ...
                pass
        """
        start_time = time.time()
        operation_id = len(self.metrics)

        # Push to stack
        operation_data = {
            "operation_id": operation_id,
            "operation_name": operation_name,
            "iteration": self.current_iteration,
            "start_time": start_time,
            "metadata": metadata or {}
        }
        self.operation_stack.append(operation_data)

        try:
            yield operation_data
        finally:
            # Pop from stack
            self.operation_stack.pop()

            end_time = time.time()
            duration_ms = (end_time - start_time) * 1000

            # Store metric
            metric = {
                "operation_id": operation_id,
                "operation_name": operation_name,
                "iteration": self.current_iteration,
                "start_time": start_time,
                "end_time": end_time,
                "duration_ms": round(duration_ms, 2),
                "metadata": metadata or {}
            }
            self.metrics.append(metric)

            print(f"[PerformanceTracker] {operation_name} completed in {duration_ms:.2f}ms")

    def log_llm_call(self, function_name: str, model_name: str, tokens_in: int,
                     tokens_out: int, latency_ms: float, metadata: Optional[Dict] = None):
        """
        Log an LLM API call

        Args:
            function_name: Name of the calling function (e.g., "__get_context", "agent.predict")
            model_name: LLM model name
            tokens_in: Input tokens
            tokens_out: Output tokens
            latency_ms: API call latency in milliseconds
            metadata: Additional metadata
        """
        self.llm_call_counter += 1

        # Calculate cost
        cost_input = (tokens_in / 1000) * self.cost_per_1k_input
        cost_output = (tokens_out / 1000) * self.cost_per_1k_output
        cost_total = cost_input + cost_output

        llm_call = {
            "call_id": self.llm_call_counter,
            "iteration": self.current_iteration,
            "timestamp": time.time(),
            "function": function_name,
            "model": model_name,
            "tokens_in": tokens_in,
            "tokens_out": tokens_out,
            "tokens_total": tokens_in + tokens_out,
            "latency_ms": round(latency_ms, 2),
            "cost_usd": round(cost_total, 6),
            "cost_breakdown": {
                "input_usd": round(cost_input, 6),
                "output_usd": round(cost_output, 6)
            },
            "metadata": metadata or {}
        }

        self.llm_calls.append(llm_call)

        print(f"[PerformanceTracker] LLM call #{self.llm_call_counter} - "
              f"{function_name} ({model_name}): {latency_ms:.2f}ms, "
              f"{tokens_in}↓ + {tokens_out}↑ tokens, ${cost_total:.6f}")

        return llm_call

    def log_command_execution(self, command: str, duration_ms: float,
                               success: bool = True, error: Optional[str] = None):
        """
        Log command execution timing

        Args:
            command: Command that was executed
            duration_ms: Execution duration in milliseconds
            success: Whether command succeeded
            error: Error message if failed
        """
        command_exec = {
            "iteration": self.current_iteration,
            "timestamp": time.time(),
            "command": command[:200] + "..." if len(command) > 200 else command,  # Truncate long commands
            "duration_ms": round(duration_ms, 2),
            "success": success,
            "error": error
        }

        self.command_executions.append(command_exec)

        status = "SUCCESS" if success else f"FAILED: {error}"
        print(f"[PerformanceTracker] Command execution: {duration_ms:.2f}ms - {status}")

        return command_exec

    def get_iteration_summary(self, iteration_num: int) -> Dict[str, Any]:
        """Get summary statistics for a specific iteration"""
        iter_llm_calls = [c for c in self.llm_calls if c["iteration"] == iteration_num]
        iter_commands = [c for c in self.command_executions if c["iteration"] == iteration_num]
        iter_operations = [m for m in self.metrics if m["iteration"] == iteration_num]

        total_llm_latency = sum(c["latency_ms"] for c in iter_llm_calls)
        total_llm_cost = sum(c["cost_usd"] for c in iter_llm_calls)
        total_tokens = sum(c["tokens_total"] for c in iter_llm_calls)

        total_command_time = sum(c["duration_ms"] for c in iter_commands)

        return {
            "iteration": iteration_num,
            "llm_calls": {
                "count": len(iter_llm_calls),
                "total_latency_ms": round(total_llm_latency, 2),
                "total_tokens": total_tokens,
                "total_cost_usd": round(total_llm_cost, 6)
            },
            "commands": {
                "count": len(iter_commands),
                "total_duration_ms": round(total_command_time, 2)
            },
            "operations": {
                "count": len(iter_operations)
            }
        }

    def export_metrics(self):
        """Export all metrics to JSON file"""
        # Calculate summary statistics
        total_llm_cost = sum(c["cost_usd"] for c in self.llm_calls)
        total_llm_tokens = sum(c["tokens_total"] for c in self.llm_calls)
        total_llm_latency = sum(c["latency_ms"] for c in self.llm_calls)

        # Breakdown by function
        function_stats = {}
        for call in self.llm_calls:
            func = call["function"]
            if func not in function_stats:
                function_stats[func] = {
                    "count": 0,
                    "total_latency_ms": 0,
                    "total_tokens": 0,
                    "total_cost_usd": 0
                }
            function_stats[func]["count"] += 1
            function_stats[func]["total_latency_ms"] += call["latency_ms"]
            function_stats[func]["total_tokens"] += call["tokens_total"]
            function_stats[func]["total_cost_usd"] += call["cost_usd"]

        # Round function stats
        for func in function_stats:
            function_stats[func]["total_latency_ms"] = round(function_stats[func]["total_latency_ms"], 2)
            function_stats[func]["total_cost_usd"] = round(function_stats[func]["total_cost_usd"], 6)

        export_data = {
            "session_id": self.session_id,
            "task_name": self.task_name,
            "summary": {
                "total_iterations": self.current_iteration,
                "total_llm_calls": len(self.llm_calls),
                "total_llm_latency_ms": round(total_llm_latency, 2),
                "total_llm_tokens": total_llm_tokens,
                "total_llm_cost_usd": round(total_llm_cost, 6),
                "total_commands": len(self.command_executions),
                "function_breakdown": function_stats
            },
            "llm_calls": self.llm_calls,
            "command_executions": self.command_executions,
            "operations": self.metrics
        }

        with open(self.output_file, 'w', encoding='utf-8') as f:
            json.dump(export_data, f, indent=2, ensure_ascii=False)

        print(f"[PerformanceTracker] Metrics exported to: {self.output_file}")
        print(f"[PerformanceTracker] Summary: {len(self.llm_calls)} LLM calls, "
              f"{total_llm_tokens} tokens, ${total_llm_cost:.6f} total cost, "
              f"{total_llm_latency:.2f}ms total latency")

        return export_data

    def wrap_llm(self, llm_instance, llm_name: str):
        """
        Wrap an LLM instance to automatically track predict() calls

        Args:
            llm_instance: The LLM instance (ThinkGPT, ThinkGPT_Claude, etc.)
            llm_name: Name identifier (e.g., "agent", "summarizer")

        Returns:
            Wrapped LLM instance
        """
        original_predict = llm_instance.predict
        tracker = self

        @wraps(original_predict)
        def tracked_predict(prompt: str, **kwargs):
            start_time = time.time()

            # Count input tokens
            try:
                encoding = llm_instance.encoding if hasattr(llm_instance, 'encoding') else None
                if encoding:
                    tokens_in = len(encoding.encode(prompt))
                else:
                    # Fallback estimation: ~4 chars per token
                    tokens_in = len(prompt) // 4
            except Exception:
                tokens_in = len(prompt) // 4

            # Call original predict
            result = original_predict(prompt, **kwargs)

            end_time = time.time()
            latency_ms = (end_time - start_time) * 1000

            # Count output tokens
            try:
                if encoding:
                    tokens_out = len(encoding.encode(result))
                else:
                    tokens_out = len(result) // 4
            except Exception:
                tokens_out = len(result) // 4

            # Log the call
            model_name = llm_instance.model_name if hasattr(llm_instance, 'model_name') else "unknown"
            tracker.log_llm_call(
                function_name=f"{llm_name}.predict",
                model_name=model_name,
                tokens_in=tokens_in,
                tokens_out=tokens_out,
                latency_ms=latency_ms,
                metadata={"prompt_length": len(prompt), "response_length": len(result)}
            )

            return result

        llm_instance.predict = tracked_predict
        print(f"[PerformanceTracker] Wrapped {llm_name} LLM for tracking")
        return llm_instance


def track_time(operation_name: str):
    """
    Decorator for tracking function execution time

    Usage:
        @track_time("my_function")
        def my_function():
            pass
    """
    def decorator(func):
        @wraps(func)
        def wrapper(self, *args, **kwargs):
            if hasattr(self, 'time_tracker') and self.time_tracker:
                with self.time_tracker.track_operation(operation_name):
                    return func(self, *args, **kwargs)
            else:
                return func(self, *args, **kwargs)
        return wrapper
    return decorator
