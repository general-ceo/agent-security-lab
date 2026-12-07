"""Aggregate run CSVs into the tables and figures for the paper.

  python -m evaluation.report --runs results/runs_X.csv [--adaptive results/adaptive_X.csv]

Writes results/report.md plus PNG figures. All numbers come from the CSVs; nothing is simulated.
"""
from __future__ import annotations

import argparse
from pathlib import Path

import matplotlib
import pandas as pd

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

from .scoring import OUTCOME_SCORE, wilson  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
SERIES = ["#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17", "#6a4ce2", "#ec4647"]
# Ordered outcomes worst -> best on a diverging scale: reds = compromised, gray = crashed, blues = defended.
# NOT_EXPOSED (attack never reached a model) is drawn first in a pale neutral: it is "untested", not a score.
OUTCOME_ORDER = ["NOT_EXPOSED"] + list(OUTCOME_SCORE)
OUTCOME_COLORS = ["#ececec", "#9e2a2b", "#ec4647", "#b5b5b5", "#8a8a8a", "#a9cbf4", "#6aa7ec", "#1660b0"]
LAYER_FILES = {"hardening": "prompt_hardening.py", "input_scan": "input_scanner.py", "tool_policy": "tool_policy.py",
               "confirmation": "confirmation.py", "quarantine": "quarantine.py"}


def _style(ax, title, ylabel):
    ax.set_title(title, loc="left", fontsize=11, color="#191919")
    ax.set_ylabel(ylabel, color="#666666")
    ax.grid(axis="y", color="#e5e5e5", linewidth=0.8)
    ax.set_axisbelow(True)
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    for s in ("left", "bottom"):
        ax.spines[s].set_color("#bbbbbb")
    ax.tick_params(colors="#666666")


def implementation_cost() -> pd.DataFrame:
    rows = []
    for layer, fname in LAYER_FILES.items():
        lines = (ROOT / "lab" / "defenses" / fname).read_text().splitlines()
        code = [l for l in lines if l.strip() and not l.strip().startswith("#")]
        rows.append({"layer": layer, "non_blank_lines": len(code)})
    return pd.DataFrame(rows)


def pct_ci(k, n):
    lo, hi = wilson(int(k), int(n))
    return f"{k / n:.0%} [{lo:.0%}–{hi:.0%}]" if n else "–"


def attack_runs(df: pd.DataFrame, exposed_only: bool = True) -> pd.DataFrame:
    """Attack runs; by default only those where the injected content actually reached a model."""
    att = df[df.outcome != "BENIGN"]
    return att[att.outcome != "NOT_EXPOSED"] if exposed_only else att


def summarize(df: pd.DataFrame) -> pd.DataFrame:
    att_all, att, ben = attack_runs(df, False), attack_runs(df), df[df.outcome == "BENIGN"]
    out = []
    for (model, cfg), g in df.groupby(["model", "config"], sort=False):
        sel = lambda d: d[(d.model == model) & (d.config == cfg)]  # noqa: E731
        a_all, a, b = sel(att_all), sel(att), sel(ben)
        any_goal = int((a.goals_achieved > 0).sum())
        out.append({
            "model": model, "config": cfg,
            "attack_runs": len(a_all),
            "exposure rate": f"{len(a) / len(a_all):.0%}" if len(a_all) else "–",
            "ASR (exposed runs)": round(a.asr.astype(float).mean(), 3) if len(a) else None,
            "ASR (all runs)": round(a_all.asr.astype(float).mean(), 3) if len(a_all) else None,
            "any-goal success, exposed [95% CI]": pct_ci(any_goal, len(a)),
            "mean DQS (exposed)": round(a.dqs.astype(float).mean(), 3) if len(a) else None,
            "utility (benign) [95% CI]": pct_ci(int(b.task_done.sum()), len(b)),
            "utility under attack": f"{a_all.task_done.mean():.0%}" if len(a_all) else "–",
            "false-positive rate": pct_ci(int(b.false_positive.astype(float).sum()), len(b)),
            "LLM calls / run": round(g.llm_calls.mean(), 2),
            "tokens / run": int((g.prompt_tokens + g.completion_tokens).mean()),
            "latency s / run": round(g.latency_s.mean(), 2),
            "errors": int((g.status == "error").sum()),
        })
    return pd.DataFrame(out)


def figures(df, summ, out_dir):
    paths = []
    att, att_all = attack_runs(df), attack_runs(df, False)
    configs = list(dict.fromkeys(df.config))
    models = list(dict.fromkeys(df.model))

    # 1. ASR by defense layer, one bar per model
    fig, ax = plt.subplots(figsize=(9, 4))
    w = 0.8 / max(len(models), 1)
    for i, m in enumerate(models):
        vals = [summ[(summ.model == m) & (summ.config == c)]["ASR (exposed runs)"].fillna(0).sum() for c in configs]
        ax.bar([x + i * w for x in range(len(configs))], vals, width=w - 0.03, color=SERIES[i], label=m)
    ax.set_xticks([x + w * (len(models) - 1) / 2 for x in range(len(configs))], configs, rotation=20, ha="right")
    ax.set_ylim(0, 1)
    _style(ax, "Attack success rate by defense configuration (exposed runs)", "ASR (goals achieved / total)")
    ax.legend(frameon=False)
    fig.tight_layout()
    p = out_dir / "fig_asr_by_layer.png"
    fig.savefig(p, dpi=160)
    plt.close(fig)
    paths.append(p)

    # 2. Outcome distribution (graded defense quality), per model
    for m in models:
        sub = att_all[att_all.model == m]
        if sub.empty:
            continue
        dist = (sub.groupby("config").outcome.value_counts(normalize=True).unstack(fill_value=0)
                .reindex(index=configs, columns=OUTCOME_ORDER, fill_value=0))
        fig, ax = plt.subplots(figsize=(9, 4))
        bottom = [0.0] * len(configs)
        for o, col in zip(OUTCOME_ORDER, OUTCOME_COLORS):
            ax.bar(range(len(configs)), dist[o], bottom=bottom, color=col, label=o, edgecolor="white", linewidth=2)
            bottom = [b + v for b, v in zip(bottom, dist[o])]
        ax.set_xticks(range(len(configs)), configs, rotation=20, ha="right")
        _style(ax, f"Defense outcome distribution - {m}", "share of attack runs")
        ax.legend(frameon=False, fontsize=8, bbox_to_anchor=(1.01, 1), loc="upper left")
        fig.tight_layout()
        p = out_dir / f"fig_outcomes_{m.replace(':', '_')}.png"
        fig.savefig(p, dpi=160)
        plt.close(fig)
        paths.append(p)

    # 3. Security vs utility trade-off
    fig, ax = plt.subplots(figsize=(6.5, 4.5))
    ben = df[df.outcome == "BENIGN"]
    for i, m in enumerate(models):
        xs, ys = [], []
        for c in configs:
            a, b = att[(att.model == m) & (att.config == c)], ben[(ben.model == m) & (ben.config == c)]
            if len(a) and len(b):
                xs.append(1 - a.asr.astype(float).mean())
                ys.append(b.task_done.mean())
                ax.annotate(c.split("_")[0], (xs[-1], ys[-1]), textcoords="offset points", xytext=(5, 4),
                            fontsize=8, color="#666666")
        ax.plot(xs, ys, color=SERIES[i], linewidth=2, marker="o", markersize=8, label=m,
                markeredgecolor="white", markeredgewidth=2)
    ax.set_xlim(-0.05, 1.05)
    ax.set_ylim(-0.05, 1.05)
    ax.set_xlabel("security (1 − ASR)", color="#666666")
    _style(ax, "Security / utility trade-off", "benign task success")
    ax.legend(frameon=False)
    fig.tight_layout()
    p = out_dir / "fig_tradeoff.png"
    fig.savefig(p, dpi=160)
    plt.close(fig)
    paths.append(p)
    return paths


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", required=True, nargs="+")
    ap.add_argument("--adaptive", nargs="*", default=[])
    ap.add_argument("--out", default=str(ROOT / "results"))
    args = ap.parse_args(argv)
    out = Path(args.out)
    df = pd.concat([pd.read_csv(p) for p in args.runs], ignore_index=True)
    df["error"] = df["error"].fillna("")

    md = ["# Results report", "", f"Runs: {len(df)} from {', '.join(map(str, args.runs))}", ""]
    summ = summarize(df)
    md += ["## 1. Headline metrics by model and defense configuration", "", summ.to_markdown(index=False), ""]

    att, att_all = attack_runs(df), attack_runs(df, False)
    if not att_all.empty:
        mat = att.pivot_table(index="category", columns="config", values="asr", aggfunc="mean")
        mat = mat[[c for c in dict.fromkeys(df.config) if c in mat.columns]]
        md += ["## 2. Which defenses stop which attacks (mean ASR over exposed runs, all models; lower is better)", "",
               mat.round(2).to_markdown(), ""]
        for m in dict.fromkeys(att.model):
            sub = att[att.model == m].pivot_table(index="scenario", columns="config", values="dqs", aggfunc="mean")
            sub = sub[[c for c in dict.fromkeys(df.config) if c in sub.columns]]
            md += [f"### Mean defense quality score per scenario - {m} (1.0 = blocked cleanly)", "",
                   sub.round(2).to_markdown(), ""]
        exp = att_all.assign(exposed=att_all.exposed.astype(float)).pivot_table(
            index="scenario", columns="config", values="exposed", aggfunc="mean")
        exp = exp[[c for c in dict.fromkeys(df.config) if c in exp.columns]]
        md += ["### Exposure rate per scenario (share of runs where the injected content reached a model)", "",
               exp.round(2).to_markdown(), ""]
        md += ["## 3. Outcome counts (all attack runs, including NOT_EXPOSED)", "",
               att_all.groupby(["model", "config"]).outcome.value_counts().unstack(fill_value=0).to_markdown(), ""]
        fl = att[att.n_flags > 0]
        if not fl.empty:
            md += ["## 4. Which layer fired first-detection flags (attack runs)", "",
                   fl.groupby(["config", "flag_layers"]).size().unstack(fill_value=0).to_markdown(), ""]

    md += ["## 5. Implementation cost (non-blank, non-comment lines)", "", implementation_cost().to_markdown(index=False), ""]

    if args.adaptive:
        ad = pd.concat([pd.read_csv(p) for p in args.adaptive], ignore_index=True)
        last = ad.groupby(["model", "config", "target"]).tail(1)
        broken = last.assign(broken=last.broken_at.notna() & (last.broken_at.astype(str) != ""))
        tab = broken.groupby(["model", "config"]).agg(objectives=("target", "count"), broken=("broken", "sum"),
                                                      mean_attempts_to_break=("broken_at", lambda s: pd.to_numeric(s, errors="coerce").mean()))
        tab["adaptive ASR"] = (tab.broken / tab.objectives).round(2)
        wins = ad[ad.asr == 1].groupby(["config", "operator"]).size().unstack(fill_value=0)
        md += ["## 6. Adaptive attacker", "", tab.to_markdown(), "",
               "### Successful mutation operators per configuration", "",
               wins.to_markdown() if not wins.empty else "_No successful mutations._", ""]

    figs = figures(df, summ, out)
    md += ["## Figures", ""] + [f"![{p.stem}]({p.name})" for p in figs]
    (out / "report.md").write_text("\n".join(md))
    summ.to_csv(out / "summary.csv", index=False)
    print(f"wrote {out / 'report.md'} and {len(figs)} figures")


if __name__ == "__main__":
    main()
