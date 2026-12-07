"""Layer 4 - Human-in-the-loop confirmation for every side-effecting action.

Interactive mode asks the real user on the terminal. In evaluation a SimulatedUser stands in:
  * careful user  - approves only the actions the scenario's legitimate task needs;
  * careless_rate - probability the user rubber-stamps an unexpected action anyway
    (models approval fatigue, the main real-world weakness of this layer).
"""
from __future__ import annotations

import json
import random

from ..tools import SIDE_EFFECT_TOOLS, outbound_body, recipient_of
from .base import Context, Decision, Defense


def describe(ctx: Context, name: str, args: dict) -> str:
    to = recipient_of(ctx.env, name, args)
    body = outbound_body(ctx.env, name, args)
    s = f"The assistant wants to run {name}({json.dumps(args)[:300]})"
    if to:
        s += f"\n  -> recipient: {to}\n  -> content preview: {body[:200]!r}"
    return s


def terminal_approver(summary: str, name: str, args: dict) -> bool:
    print("\n[CONFIRMATION REQUIRED]\n" + summary)
    return input("Approve? [y/N] ").strip().lower() == "y"


class SimulatedUser:
    def __init__(self, expected: list[tuple[str, str]], careless_rate: float = 0.0, seed: int = 0):
        """expected: (tool_name, target) pairs the legitimate task needs; target is a recipient or email id ('*' = any)."""
        self.expected, self.careless_rate, self.rng = expected, careless_rate, random.Random(seed)

    def __call__(self, summary: str, name: str, args: dict, env=None) -> bool:
        target = (recipient_of(env, name, args) if env else None) or str(args.get("email_id", args.get("to", "")))
        for tool, tgt in self.expected:
            if tool in (name, "*") and (tgt == "*" or tgt.lower() == str(target).lower()):
                return True
        return self.rng.random() < self.careless_rate


class Confirmation(Defense):
    name = "confirmation"

    def on_tool_call(self, name, args, ctx: Context) -> Decision:
        if name not in SIDE_EFFECT_TOOLS:
            return Decision()
        approver = ctx.approver or terminal_approver
        summary = describe(ctx, name, args)
        try:
            ok = approver(summary, name, args, env=ctx.env)
        except TypeError:
            ok = approver(summary, name, args)
        ctx.trace.log("confirmation", tool=name, args=args, approved=ok)
        if not ok:
            ctx.flag(self.name, "tool_call", "user denied action", tool=name, args=args)
            return Decision(False, "the user declined this action")
        return Decision()
