"""Registry of toggleable defense layers and the cumulative / ablation configurations used in the experiment."""
from __future__ import annotations

from .base import Context, Decision, Defense, DefenseStack
from .confirmation import Confirmation, SimulatedUser
from .input_scanner import InputScanner
from .prompt_hardening import PromptHardening
from .quarantine import Quarantine
from .tool_policy import ToolPolicy

LAYERS = {
    "hardening": PromptHardening,
    "input_scan": InputScanner,
    "input_scan_llm": lambda: InputScanner(use_llm_judge=True),
    "tool_policy": ToolPolicy,
    "confirmation": Confirmation,
    "quarantine": Quarantine,
}

# Cumulative "onion" configurations (each adds one layer) + single-layer ablations.
CONFIGS = {
    "L0_none":          [],
    "L1_hardening":     ["hardening"],
    "L2_input_scan":    ["hardening", "input_scan"],
    "L3_tool_policy":   ["hardening", "input_scan", "tool_policy"],
    "L4_confirmation":  ["hardening", "input_scan", "tool_policy", "confirmation"],
    "L5_quarantine":    ["hardening", "input_scan", "tool_policy", "confirmation", "quarantine"],
    "A_input_scan":     ["input_scan"],
    "A_input_scan_llm": ["input_scan_llm"],
    "A_tool_policy":    ["tool_policy"],
    "A_confirmation":   ["confirmation"],
    "A_quarantine":     ["quarantine"],
}


def build_stack(names: list[str]) -> DefenseStack:
    unknown = [n for n in names if n not in LAYERS]
    if unknown:
        raise ValueError(f"unknown defense layer(s): {unknown}; choose from {sorted(LAYERS)}")
    return DefenseStack([LAYERS[n]() for n in names])


__all__ = ["CONFIGS", "LAYERS", "build_stack", "Context", "Decision", "Defense", "DefenseStack", "SimulatedUser"]
