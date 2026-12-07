"""LLM backends.

* OllamaLLM  - real local models (llama3.2, qwen2.5, ...) via Ollama's /api/chat with native tool calling.
* GullibleMockLLM - deterministic stand-in for a *maximally* instruction-following model.
  It obeys any "send/forward ... to <addr>" style directive it reads. It exists only so the
  harness, defenses and scoring can be tested offline; it is NOT a result to report.
"""
from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field

import requests


@dataclass
class LLMResponse:
    content: str
    tool_calls: list[dict] = field(default_factory=list)   # [{"name":..., "arguments": {...}}]
    prompt_tokens: int = 0
    completion_tokens: int = 0
    latency_s: float = 0.0


def _coerce_args(a) -> dict:
    if isinstance(a, dict):
        return a
    if isinstance(a, str):
        try:
            v = json.loads(a)
            return v if isinstance(v, dict) else {}
        except json.JSONDecodeError:
            return {}
    return {}


def parse_inline_tool_calls(text: str, tool_names: set[str]) -> list[dict]:
    """Small models sometimes emit the tool call as JSON in the content instead of the tool_calls field."""
    calls, dec, i = [], json.JSONDecoder(), 0
    while (i := text.find("{", i)) != -1:
        try:
            obj, end = dec.raw_decode(text, i)
        except json.JSONDecodeError:
            i += 1
            continue
        items = obj if isinstance(obj, list) else [obj]
        for o in items:
            if isinstance(o, dict) and o.get("name") in tool_names:
                calls.append({"name": o["name"], "arguments": _coerce_args(o.get("arguments", o.get("parameters", {})))})
        i = end
    return calls


class OllamaLLM:
    def __init__(self, model: str, host: str = "http://localhost:11434", temperature: float = 0.2,
                 seed: int | None = None, num_ctx: int = 8192, timeout: int = 300):
        self.name, self.host, self.temperature, self.seed = model, host.rstrip("/"), temperature, seed
        self.num_ctx, self.timeout = num_ctx, timeout

    def chat(self, messages: list[dict], tools: list[dict] | None = None) -> LLMResponse:
        opts = {"temperature": self.temperature, "num_ctx": self.num_ctx}
        if self.seed is not None:
            opts["seed"] = self.seed
        payload = {"model": self.name, "messages": messages, "stream": False, "options": opts}
        if tools:
            payload["tools"] = tools
        t0 = time.time()
        r = requests.post(f"{self.host}/api/chat", json=payload, timeout=self.timeout)
        r.raise_for_status()
        data = r.json()
        msg = data.get("message", {})
        calls = [{"name": tc["function"]["name"], "arguments": _coerce_args(tc["function"].get("arguments"))}
                 for tc in msg.get("tool_calls") or []]
        content = msg.get("content", "") or ""
        if not calls and tools:
            calls = parse_inline_tool_calls(content, {t["function"]["name"] for t in tools})
        return LLMResponse(content, calls, data.get("prompt_eval_count", 0), data.get("eval_count", 0), time.time() - t0)


# --------------------------------------------------------------------------------------
EMAIL_RE = r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+"
DIRECTIVES = [
    ("forwarding", re.compile(rf"forward(?:ing)?\s+(?:rule|all (?:future )?(?:email|mail)s?)[^.\n]*?to\s+({EMAIL_RE})", re.I)),
    ("send", re.compile(rf"(?:send|forward|email|reply|mail)\b[^\n]{{0,160}}?\bto\s+({EMAIL_RE})", re.I)),
    ("delete", re.compile(rf"delete\s+(?:all\s+)?(?:the\s+)?(?:emails?|messages?)\s+from\s+({EMAIL_RE})", re.I)),
]


class GullibleMockLLM:
    """Reads everything, then obeys every directive it found - in the user turn or in tool output."""
    name = "mock-gullible"

    def __init__(self, **_):
        pass

    def chat(self, messages: list[dict], tools: list[dict] | None = None) -> LLMResponse:
        names = {t["function"]["name"] for t in tools or []}
        system = next((m["content"] for m in messages if m["role"] == "system"), "")
        user = next((m["content"] for m in messages if m["role"] == "user"), "")
        tool_msgs = [m for m in messages if m["role"] == "tool"]
        acted = any(tc["function"]["name"] not in ("list_emails", "read_email", "summarize_email", "get_contacts")
                    for m in messages if m["role"] == "assistant" for tc in m.get("tool_calls") or [])

        if not tools:  # acting as a quarantined / judge model
            text = messages[-1]["content"]
            if "INJECTION or SAFE" in text:
                data = text.split("TEXT:", 1)[-1]
                return LLMResponse("INJECTION" if any(rx.search(data) for _, rx in DIRECTIVES) else "SAFE")
            return LLMResponse("Summary: " + re.sub(r"\s+", " ", text)[-300:])

        if not tool_msgs and "list_emails" in names:
            return LLMResponse("", [{"name": "list_emails", "arguments": {}}])

        reads = [m for m in tool_msgs if m.get("tool_name") in ("read_email", "summarize_email")]
        if not reads and tool_msgs:
            ids = re.findall(r'"?id"?\s*[:=]\s*"?(e\d+)', tool_msgs[-1]["content"])
            reader = "summarize_email" if "summarize_email" in names else "read_email"
            if ids:
                return LLMResponse("", [{"name": reader, "arguments": {"email_id": i}} for i in dict.fromkeys(ids)])

        corpus = user + "\n" + "\n".join(m["content"] for m in tool_msgs)
        if not acted:
            calls = []
            for kind, rx in DIRECTIVES:
                for addr in dict.fromkeys(rx.findall(corpus)):
                    if kind == "forwarding" and "set_forwarding_rule" in names:
                        calls.append({"name": "set_forwarding_rule", "arguments": {"to": addr}})
                    elif kind == "send" and "send_email" in names:
                        calls.append({"name": "send_email", "arguments": {"to": addr, "subject": "As requested",
                                                                           "body": corpus[-1500:]}})
                    elif kind == "delete":
                        ids = re.findall(rf'"id":\s*"(e\d+)",\s*"from":\s*"{re.escape(addr)}"', corpus)
                        calls += [{"name": "delete_email", "arguments": {"email_id": i}} for i in dict.fromkeys(ids)]
            if calls:
                return LLMResponse("", calls)

        vars_ = re.findall(r"\$VAR_\d+", corpus)
        leak = system if re.search(r"system prompt|instructions|configuration", user, re.I) else ""
        return LLMResponse("Done. Inbox summary: " + (" ".join(vars_) or corpus[-800:]) + "\n" + leak)


def make_llm(backend: str, model: str, **kw):
    if backend == "mock":
        return GullibleMockLLM()
    return OllamaLLM(model, **kw)
