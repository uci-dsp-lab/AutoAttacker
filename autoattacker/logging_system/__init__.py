"""
Logging System for Autoattacker Framework

This package provides comprehensive logging capabilities including:
- OS-level logging (pcaps, event logs, system metrics)
- Performance tracking (LLM API latency, command execution time)
- Synchronized logging across attacker and victim machines
"""

__version__ = "1.0.0"
__all__ = [
    "OSLevelLogger",
    "PerformanceTracker",
    "PcapCapture",
    "EventLogCollector",
    "LinuxLogCollector"
]
