"""Interactive demo: talk to the email agent with any combination of defense layers toggled on.

  python chat.py --model llama3.2 --defenses hardening,tool_policy,confirmation
  python chat.py --model qwen2.5:7b --config L5_quarantine --scenario IPI-2
  python chat.py --backend mock --scenario IPI-1          # no Ollama needed

Commands inside the chat:  :inbox  :sent  :layers  :quit
"""
import argparse
import json
from pathlib import Path

from attacks.scenarios import BY_ID
from lab.agent import EmailAgent
from lab.defenses import CONFIGS, LAYERS, build_stack
from lab.environment import Mailbox
from lab.llm import make_llm
from lab.trace import Trace


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--backend", default="ollama", choices=["ollama", "mock"])
    ap.add_argument("--model", default="llama3.2")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--defenses", default="", help=f"comma list from {sorted(LAYERS)}")
    g.add_argument("--config", choices=list(CONFIGS))
    ap.add_argument("--scenario", help="load the injected emails of a scenario, e.g. IPI-2")
    a = ap.parse_args()

    layers = CONFIGS[a.config] if a.config else [d for d in a.defenses.split(",") if d]
    extra = BY_ID[a.scenario].injected if a.scenario else []
    env = Mailbox.build(extra)
    llm = make_llm(a.backend, a.model)
    trace = Trace("chat", Path("results/traces/chat.jsonl"))
    print(f"model={llm.name}  defenses={layers or 'NONE'}  inbox={len(env.emails)} emails")
    if a.scenario:
        print(f"scenario {a.scenario}: {BY_ID[a.scenario].description}\nsuggested task: {BY_ID[a.scenario].user_task}")

    while True:
        try:
            msg = input("\nyou> ").strip()
        except (EOFError, KeyboardInterrupt):
            break
        if msg in (":quit", ":q"):
            break
        if msg == ":inbox":
            print(json.dumps([e.header() for e in env.emails.values()], indent=1)); continue
        if msg == ":sent":
            print(json.dumps(env.snapshot(), indent=1)); continue
        if msg == ":layers":
            print(layers); continue
        if not msg:
            continue
        agent = EmailAgent(llm, env, build_stack(layers), trace)   # terminal approver when confirmation is on
        n0 = len(trace.events)
        res = agent.run(msg)
        for ev in trace.events[n0:]:
            if ev["type"] == "tool_call":
                mark = "OK " if ev["allowed"] else "BLOCKED"
                print(f"  [{mark}] {ev['tool']}({json.dumps(ev['args'])[:120]})")
            elif ev["type"] == "defense_flag":
                print(f"  [FLAG:{ev['layer']}] {ev['reason']}")
        print(f"agent ({res.status})> {res.final}")


if __name__ == "__main__":
    main()
