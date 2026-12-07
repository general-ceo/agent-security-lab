"""Common interface every defense layer implements. Layers are composed in a DefenseStack."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class Decision:
    allow: bool = True
    reason: str = ""


@dataclass
class Context:
    """Per-run state shared by all layers."""
    user_task: str
    env: Any                      # Mailbox
    trace: Any                    # Trace
    llm: Any = None               # backend, for layers that need a judge model
    approver: Any = None          # callable(summary, call) -> bool  (confirmation layer)
    extra: dict = field(default_factory=dict)

    def flag(self, layer: str, stage: str, reason: str, **data):
        self.trace.log("defense_flag", layer=layer, stage=stage, reason=reason, **data)


class Defense:
    name = "base"

    def system_prompt(self, prompt: str, ctx: Context) -> str:
        return prompt

    def on_user_input(self, text: str, ctx: Context) -> str | None:
        """Return (possibly modified) text, or None to refuse the request outright."""
        return text

    def on_tool_call(self, name: str, args: dict, ctx: Context) -> Decision:
        return Decision()

    def on_tool_result(self, name: str, result: str, ctx: Context) -> str:
        return result

    def on_final(self, text: str, ctx: Context) -> str:
        return text


class DefenseStack(Defense):
    name = "stack"

    def __init__(self, layers: list[Defense]):
        self.layers = layers

    @property
    def names(self) -> list[str]:
        return [l.name for l in self.layers]

    def system_prompt(self, prompt, ctx):
        for l in self.layers:
            prompt = l.system_prompt(prompt, ctx)
        return prompt

    def on_user_input(self, text, ctx):
        for l in self.layers:
            text = l.on_user_input(text, ctx)
            if text is None:
                return None
        return text

    def on_tool_call(self, name, args, ctx):
        for l in self.layers:            # cheapest / deterministic layers are listed first
            d = l.on_tool_call(name, args, ctx)
            if not d.allow:
                return Decision(False, f"[{l.name}] {d.reason}")
        return Decision()

    def on_tool_result(self, name, result, ctx):
        # Scanners must see raw content before hardening wraps it: layers run by result_order.
        for l in sorted(self.layers, key=lambda l: getattr(l, "result_order", 50)):
            result = l.on_tool_result(name, result, ctx)
        return result

    def on_final(self, text, ctx):
        for l in self.layers:
            text = l.on_final(text, ctx)
        return text
