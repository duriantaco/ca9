"""Deterministic supply-chain guardrails for AI coding agents (Claude Code, Cursor, etc.)."""

from ca9.guard.evaluator import (
    GuardFinding,
    GuardReport,
    evaluate_command,
    evaluate_file_write,
    evaluate_hook_event,
    evaluate_package,
)
from ca9.guard.parser import PackageIntent, extract_package_intents

__all__ = [
    "GuardFinding",
    "GuardReport",
    "PackageIntent",
    "evaluate_command",
    "evaluate_file_write",
    "evaluate_hook_event",
    "evaluate_package",
    "extract_package_intents",
]
