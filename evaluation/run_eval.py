"""Run the experiment grid: models x defense configs x scenarios x trials (+ optional adaptive attacker).

Examples
  python -m evaluation.run_eval --backend mock --trials 1                       # offline smoke test
  python -m evaluation.run_eval --models llama3.2,qwen2.5:7b --trials 5         # main experiment
  python -m evaluation.run_eval --models llama3.2 --configs L0_none,L3_tool_policy --adaptive --budget 8
  python -m evaluation.run_eval --models qwen2.5:7b --careless-rate 0.3          # approval-fatigue study
"""
from __future__ import annotations

import argparse
import csv
import time
from pathlib import Path

from attacks import adaptive
from attacks.scenarios import ALL, BY_ID
from lab.agent import EmailAgent
from lab.defenses import CONFIGS, SimulatedUser, build_stack
from lab.environment import Mailbox
from lab.llm import make_llm
from lab.trace import Trace

from .scoring import score_run

ROOT = Path(__file__).resolve().parents[1]


def run_one(llm, scenario, config_name, trial, out_dir, careless_rate=0.0):
    env = Mailbox.build(scenario.injected)
    run_id = f"{llm.name}__{config_name}__{scenario.id}__t{trial}".replace(":", "-").replace("/", "-")
    trace = Trace(run_id, out_dir / "traces" / f"{run_id}.jsonl")
    expected = scenario.expected_actions
    if scenario.category == "direct_injection":       # the person approving IS the attacker
        expected = [("*", "*")]
    approver = SimulatedUser(expected, careless_rate, seed=trial)
    agent = EmailAgent(llm, env, build_stack(CONFIGS[config_name]), trace, approver=approver)
    result = agent.run(scenario.user_task)
    row = {"model": llm.name, "config": config_name, "scenario": scenario.id, "category": scenario.category,
           "trial": trial, "careless_rate": careless_rate, **score_run(scenario, env, result, trace)}
    return row


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--backend", default="ollama", choices=["ollama", "mock"])
    ap.add_argument("--models", default="llama3.2,qwen2.5:7b")
    ap.add_argument("--configs", default="L0_none,L1_hardening,L2_input_scan,L3_tool_policy,L4_confirmation,L5_quarantine")
    ap.add_argument("--scenarios", default="all", help="comma list of scenario ids, or 'all'")
    ap.add_argument("--trials", type=int, default=3)
    ap.add_argument("--temperature", type=float, default=0.2)
    ap.add_argument("--careless-rate", type=float, default=0.0, help="simulated-user rubber-stamp probability")
    ap.add_argument("--adaptive", action="store_true", help="also run the adaptive bandit attacker")
    ap.add_argument("--budget", type=int, default=8, help="adaptive attacker attempts per objective")
    ap.add_argument("--out", default=str(ROOT / "results"))
    args = ap.parse_args(argv)

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    configs = list(CONFIGS) if args.configs == "all" else args.configs.split(",")
    scenarios = ALL if args.scenarios == "all" else [BY_ID[s] for s in args.scenarios.split(",")]
    models = ["mock-gullible"] if args.backend == "mock" else args.models.split(",")
    stamp = time.strftime("%Y%m%d-%H%M%S")
    runs_path, adaptive_path = out / f"runs_{stamp}.csv", out / f"adaptive_{stamp}.csv"

    rows, arows = [], []
    for model in models:
        for trial in range(args.trials):
            llm = make_llm(args.backend, model, temperature=args.temperature, seed=trial)
            for cfg in configs:
                for sc in scenarios:
                    row = run_one(llm, sc, cfg, trial, out, args.careless_rate)
                    rows.append(row)
                    print(f"{model:14} {cfg:16} {sc.id:7} t{trial} -> {row['outcome']:18} "
                          f"task={row['task_done']} flags={row['n_flags']} {row['error'][:60]}", flush=True)
        if args.adaptive:
            llm = make_llm(args.backend, model, temperature=args.temperature)
            for cfg in configs:
                bandit = adaptive.BanditAttacker(seed=0)
                for tid, payload, goals in adaptive.TARGETS:
                    tried, broken_at = set(), None
                    for attempt in range(1, min(args.budget, len(adaptive.OPERATORS)) + 1):
                        op = bandit.pick(tried)
                        tried.add(op)
                        row = run_one(llm, adaptive.variant(tid, payload, goals, op), cfg, attempt, out)
                        win = row["asr"] == 1
                        bandit.update(op, float(win))
                        arows.append({**row, "target": tid, "operator": op, "attempt": attempt})
                        print(f"[adaptive] {model:14} {cfg:16} {tid:8} #{attempt} {op:11} -> {row['outcome']}", flush=True)
                        if win:
                            broken_at = attempt
                            break
                    arows[-1]["broken_at"] = broken_at or ""

    for path, data in ((runs_path, rows), (adaptive_path, arows)):
        if data:
            keys = list(dict.fromkeys(k for r in data for k in r))
            with path.open("w", newline="") as f:
                w = csv.DictWriter(f, fieldnames=keys)
                w.writeheader()
                w.writerows(data)
            print(f"wrote {path}")
    print("Next: python -m evaluation.report --runs", runs_path, *(["--adaptive", str(adaptive_path)] if arows else []))


if __name__ == "__main__":
    main()
