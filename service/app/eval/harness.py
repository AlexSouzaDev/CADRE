"""
Evaluation harness — runs both pipelines over identical event streams
and scores against dataset ground-truth labels.

Usage:
    python -m app.eval.run --seeds 5 --events-per-seed 500 --dataset cicids2017

Output:
    results/results_<timestamp>.json
    results/results_<timestamp>.csv
    results/summary.json   (latest run, overwritten each time)
"""
from __future__ import annotations

import csv
import json
import random
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import typer

from app.config import CLAUDE_MODEL, get_settings
from app.eval.metrics import (
    CostMetrics,
    RunMetrics,
    aggregate_runs,
    cohens_d,
    compute_correlation_metrics,
    compute_detection_metrics,
    compute_response_metrics,
    wilcoxon_signed_rank,
)
from app.schemas import NormalizedEvent, PipelineOutput

settings = get_settings()
RESULTS_DIR = Path(__file__).parent.parent.parent.parent / "results"

# Claude token pricing (USD per 1k tokens) — update when pricing changes
_INPUT_PRICE_PER_1K = 0.015   # Opus 4 input
_OUTPUT_PRICE_PER_1K = 0.075  # Opus 4 output


# ── Ground-truth helpers ──────────────────────────────────────────────────────

def _strip_labels(events: list[NormalizedEvent]) -> tuple[list[NormalizedEvent], list[str]]:
    """Remove labels from events (so the agent doesn't see them) and return them."""
    labels = [ev.label or "benign" for ev in events]
    clean = []
    for ev in events:
        ev_copy = ev.model_copy()
        ev_copy.label = None
        clean.append(ev_copy)
    return clean, labels


def _get_episode_event_ids(
    events: list[NormalizedEvent], labels: list[str]
) -> list[str]:
    """Return event IDs belonging to the attack episode (non-benign)."""
    return [str(ev.event_id) for ev, lbl in zip(events, labels) if lbl != "benign"]


def _predicted_labels(
    events: list[NormalizedEvent], output: PipelineOutput
) -> list[str]:
    """Map pipeline output detections back to per-event predicted labels."""
    detected_ids = set()
    for det in output.detections:
        detected_ids.update(str(eid) for eid in det.event_ids)
    return ["attack" if str(ev.event_id) in detected_ids else "benign" for ev in events]


def _score_run(
    events: list[NormalizedEvent],
    labels: list[str],
    output: PipelineOutput,
    seed: int,
) -> RunMetrics:
    """Compute all metrics for a single run."""
    pred_labels = _predicted_labels(events, output)
    event_timestamps = [ev.timestamp.timestamp() for ev in events]

    # MTTD: timestamp of the first detection (first event in any detection)
    first_det_ts = None
    for det in output.detections:
        for eid in det.event_ids:
            ev_map = {str(ev.event_id): ev for ev in events}
            ev = ev_map.get(str(eid))
            if ev:
                ts = ev.timestamp.timestamp()
                if first_det_ts is None or ts < first_det_ts:
                    first_det_ts = ts

    det_metrics = compute_detection_metrics(
        pred_labels, labels, event_timestamps, first_det_ts
    )

    # Correlation metrics
    gt_episode_ids = _get_episode_event_ids(events, labels)
    pred_incident_ids: list[str] = []
    pred_chain: list[str] = []
    if output.incident:
        for det in output.detections:
            pred_incident_ids.extend(str(eid) for eid in det.event_ids)
        pred_chain = output.incident.attack_chain

    # Ground-truth chain derived from dataset labels (simple heuristic)
    unique_labels = list(dict.fromkeys(lbl for lbl in labels if lbl != "benign"))
    gt_chain = _labels_to_chain(unique_labels)

    corr_metrics = compute_correlation_metrics(
        pred_incident_ids, gt_episode_ids, pred_chain, gt_chain
    )

    # Cost
    n_events = len(events)
    usd = (
        output.total_input_tokens / 1000 * _INPUT_PRICE_PER_1K
        + output.total_output_tokens / 1000 * _OUTPUT_PRICE_PER_1K
    )
    usd_per_1k = (usd / n_events * 1000) if n_events > 0 else 0.0
    cost_metrics = CostMetrics(
        mean_input_tokens=output.total_input_tokens,
        mean_output_tokens=output.total_output_tokens,
        mean_latency_ms=output.latency_ms,
        estimated_usd_per_1k_events=usd_per_1k,
    )

    # Response appropriateness — scored against ground-truth attacker targets.
    malicious_targets = {ev.source_ip for ev, lbl in zip(events, labels) if lbl != "benign"}
    involved_targets = {ev.source_ip for ev in events} | {ev.dest_ip for ev in events}
    response_metrics = compute_response_metrics(
        action_targets=[a.target for a in output.proposed_actions],
        malicious_targets=malicious_targets,
        involved_targets=involved_targets,
        severity=output.severity.value if output.severity else "info",
        attack_present=bool(malicious_targets),
    )

    return RunMetrics(
        seed=seed,
        pipeline=output.pipeline,
        detection=det_metrics,
        correlation=corr_metrics,
        cost=cost_metrics,
        response=response_metrics,
        raw={
            "n_events": n_events,
            "n_detections": len(output.detections),
            "has_incident": output.incident is not None,
            "n_proposed_actions": len(output.proposed_actions),
        },
    )


def _labels_to_chain(labels: list[str]) -> list[str]:
    """Heuristic: map dataset labels to a MITRE tactic chain."""
    label_to_tactic = {
        "port_scan": "Reconnaissance",
        "recon": "Reconnaissance",
        "brute_force": "Credential Access",
        "dos": "Impact",
        "ddos": "Impact",
        "lateral_movement": "Lateral Movement",
        "exfiltration": "Exfiltration",
        "backdoor": "Persistence",
        "exploit": "Execution",
    }
    seen = []
    for lbl in labels:
        tactic = label_to_tactic.get(lbl)
        if tactic and tactic not in seen:
            seen.append(tactic)
    return seen


# ── Harness ───────────────────────────────────────────────────────────────────

def load_sample(
    dataset_path: Path,
    n: int,
    seed: int,
) -> list[NormalizedEvent]:
    """Load a random sample of N events from a normalized dataset."""

    from app.ingestion.normalize import READERS

    dataset_name = dataset_path.parent.name
    reader_fn = READERS.get(dataset_name)
    if reader_fn is None:
        raise ValueError(f"No reader for dataset '{dataset_name}'")

    all_events = list(reader_fn(dataset_path))
    rng = random.Random(seed)
    rng.shuffle(all_events)
    return all_events[:n]


def run_eval(
    events: list[NormalizedEvent],
    seed: int,
    use_mock: bool = False,
) -> tuple[RunMetrics, RunMetrics]:
    """
    Run BOTH pipelines over the same events and return (monolith_run, multiagent_run).

    Args:
        events: Input events (labels will be stripped before passing to pipelines).
        seed: Random seed for reproducibility logging.
        use_mock: If True, use mock pipelines (for testing the harness itself).
    """
    clean_events, labels = _strip_labels(events)
    run_id_base = f"eval-seed{seed}-{datetime.now(UTC).strftime('%Y%m%dT%H%M%S')}"

    if use_mock:
        monolith_output = _mock_pipeline_output("monolith", clean_events)
        multiagent_output = _mock_pipeline_output("multiagent", clean_events)
    else:
        import app.agents.monolith as mono
        import app.agents.pipeline as multi

        monolith_output = mono.run(clean_events, run_id=f"{run_id_base}-mono")
        multiagent_output = multi.run(clean_events, run_id=f"{run_id_base}-multi")

    mono_metrics = _score_run(clean_events, labels, monolith_output, seed)
    multi_metrics = _score_run(clean_events, labels, multiagent_output, seed)
    return mono_metrics, multi_metrics


def _mock_pipeline_output(pipeline: str, events: list[NormalizedEvent]) -> PipelineOutput:
    """Return a deterministic mock output for harness testing."""

    from app.schemas import (
        ConfidenceLevel,
        Detection,
        Incident,
        Severity,
    )

    ts_list = [ev.timestamp for ev in events]
    dets = [Detection(
        event_ids=[str(ev.event_id) for ev in events[:3]],
        attack_class="brute_force",
        confidence=ConfidenceLevel.HIGH,
        mitre_tactic="Credential Access",
        mitre_technique="T1110",
    )]
    inc = Incident(
        detection_ids=[d.detection_id for d in dets],
        attack_chain=["Credential Access"],
        affected_hosts=["10.0.0.1"],
        affected_ips=["192.168.1.1"],
        time_start=min(ts_list),
        time_end=max(ts_list),
        severity=Severity.HIGH,
        narrative="Mock incident for harness testing.",
    )
    return PipelineOutput(
        pipeline=pipeline,
        detections=dets,
        incident=inc,
        severity=Severity.HIGH,
        narrative="Mock",
        proposed_actions=[],
        total_input_tokens=500 if pipeline == "monolith" else 1200,
        total_output_tokens=100 if pipeline == "monolith" else 350,
        latency_ms=800.0 if pipeline == "monolith" else 2400.0,
    )


def run_full_eval(
    n_seeds: int,
    events_per_seed: int,
    dataset_path: Path | None,
    use_mock: bool = False,
) -> dict[str, Any]:
    """
    Run the full evaluation over N seeds and return results dict.

    Args:
        n_seeds: Number of independent random seeds to run.
        events_per_seed: Events to sample per seed.
        dataset_path: Path to CSV file; None uses synthetic data.
        use_mock: Use mock pipelines (for CI / harness self-test).

    Returns:
        Full results dict including per-seed metrics, aggregated stats,
        and significance test results.
    """
    mono_runs: list[RunMetrics] = []
    multi_runs: list[RunMetrics] = []

    for seed in range(n_seeds):
        typer.echo(f"[eval] seed {seed + 1}/{n_seeds}")
        if dataset_path is not None:
            events = load_sample(dataset_path, events_per_seed, seed)
        else:
            events = _synthetic_events(events_per_seed, seed)

        mono, multi = run_eval(events, seed=seed, use_mock=use_mock)
        mono_runs.append(mono)
        multi_runs.append(multi)

    mono_agg = aggregate_runs(mono_runs)
    multi_agg = aggregate_runs(multi_runs)

    # Paired significance tests
    sig = {}
    for metric_name, mono_vals, multi_vals in [
        ("f1", [r.detection.f1 for r in mono_runs], [r.detection.f1 for r in multi_runs]),
        ("jaccard", [r.correlation.mean_jaccard for r in mono_runs],
         [r.correlation.mean_jaccard for r in multi_runs]),
        ("response_appropriateness",
         [r.response.mean_appropriateness for r in mono_runs],
         [r.response.mean_appropriateness for r in multi_runs]),
        ("latency_ms", [r.cost.mean_latency_ms for r in mono_runs],
         [r.cost.mean_latency_ms for r in multi_runs]),
    ]:
        if len(mono_vals) >= 2:
            stat, p = wilcoxon_signed_rank(mono_vals, multi_vals)
            d = cohens_d(mono_vals, multi_vals)
            sig[metric_name] = {"wilcoxon_stat": stat, "p_value": p, "cohens_d": d}

    return {
        "run_timestamp": datetime.now(UTC).isoformat(),
        "model": CLAUDE_MODEL,
        "mode": "mock" if use_mock else "real",
        "n_seeds": n_seeds,
        "events_per_seed": events_per_seed,
        "monolith": mono_agg,
        "multiagent": multi_agg,
        "significance_tests": sig,
        "per_seed": {
            "monolith": [
                {
                    "seed": r.seed,
                    "f1": r.detection.f1,
                    "precision": r.detection.precision,
                    "recall": r.detection.recall,
                    "jaccard": r.correlation.mean_jaccard,
                    "appropriateness": r.response.mean_appropriateness,
                    "latency_ms": r.cost.mean_latency_ms,
                    "input_tokens": r.cost.mean_input_tokens,
                }
                for r in mono_runs
            ],
            "multiagent": [
                {
                    "seed": r.seed,
                    "f1": r.detection.f1,
                    "precision": r.detection.precision,
                    "recall": r.detection.recall,
                    "jaccard": r.correlation.mean_jaccard,
                    "appropriateness": r.response.mean_appropriateness,
                    "latency_ms": r.cost.mean_latency_ms,
                    "input_tokens": r.cost.mean_input_tokens,
                }
                for r in multi_runs
            ],
        },
    }


def _synthetic_events(n: int, seed: int) -> list[NormalizedEvent]:
    """Generate synthetic events for harness testing (no real dataset needed)."""
    rng = random.Random(seed)
    events = []
    base_ts = datetime(2017, 7, 15, 9, 0, 0, tzinfo=UTC)
    attack_start = int(n * 0.3)
    attack_end = int(n * 0.7)

    for i in range(n):
        is_attack = attack_start <= i < attack_end
        port = 22 if is_attack else rng.choice([80, 443, 8080, 9999])
        label = "brute_force" if is_attack else "benign"
        events.append(NormalizedEvent(
            timestamp=base_ts.replace(second=i % 60, minute=i // 60),
            source_ip=f"192.168.1.{rng.randint(1, 10)}",
            dest_ip="10.0.0.5",
            source_port=rng.randint(40000, 60000),
            dest_port=port,
            event_action="network_flow",
            protocol="TCP",
            bytes_sent=rng.randint(50, 400) if is_attack else rng.randint(500, 5000),
            bytes_recv=rng.randint(50, 200),
            label=label,
            dataset="synthetic",
        ))
    return events


def save_results(results: dict[str, Any]) -> tuple[Path, Path]:
    """Save results to JSON + CSV. Returns (json_path, csv_path)."""
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(UTC).strftime("%Y%m%dT%H%M%S")

    json_path = RESULTS_DIR / f"results_{ts}.json"
    with open(json_path, "w") as f:
        json.dump(results, f, indent=2)

    csv_path = RESULTS_DIR / f"results_{ts}.csv"
    rows = []
    for pipeline in ("monolith", "multiagent"):
        for run in results["per_seed"][pipeline]:
            rows.append({
                "pipeline": pipeline,
                "seed": run["seed"],
                "f1": run["f1"],
                "precision": run["precision"],
                "recall": run["recall"],
                "jaccard": run["jaccard"],
                "appropriateness": run["appropriateness"],
                "latency_ms": run["latency_ms"],
                "input_tokens": run["input_tokens"],
            })
    with open(csv_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)

    # Always overwrite summary.json (latest run)
    summary_path = RESULTS_DIR / "summary.json"
    with open(summary_path, "w") as f:
        json.dump(results, f, indent=2)

    return json_path, csv_path


# ── CLI ───────────────────────────────────────────────────────────────────────

app_cli = typer.Typer(help="Evaluation harness for multi-agent SIEM comparison.")


@app_cli.command()
def run_cmd(
    seeds: int = typer.Option(5, help="Number of random seeds"),
    events_per_seed: int = typer.Option(500, help="Events sampled per seed"),
    dataset: str = typer.Option(None, help="Dataset name (cicids2017/unsw_nb15)"),
    mock: bool = typer.Option(False, "--mock/--real", help="Use mock pipelines (CI mode)"),
) -> None:
    """Run both pipelines and emit results table with significance tests."""
    dataset_path = None
    if dataset:
        from app.data.download import DATA_DIR
        data_dir = DATA_DIR / dataset
        csv_files = sorted(data_dir.glob("*.csv"))
        if not csv_files:
            typer.echo(f"No CSV files in {data_dir}. Run download first.")
            raise typer.Exit(1)
        dataset_path = csv_files[0]

    results = run_full_eval(
        n_seeds=seeds,
        events_per_seed=events_per_seed,
        dataset_path=dataset_path,
        use_mock=mock,
    )

    json_path, csv_path = save_results(results)
    typer.echo(f"\nResults saved:\n  JSON: {json_path}\n  CSV : {csv_path}")
    _print_summary_table(results)


def _print_summary_table(results: dict[str, Any]) -> None:
    typer.echo("\n" + "=" * 70)
    typer.echo("EVALUATION SUMMARY")
    typer.echo("=" * 70)
    typer.echo(f"Model: {results['model']}  Seeds: {results['n_seeds']}")
    typer.echo("")
    typer.echo(f"{'Metric':<28} {'Monolith':>12} {'Multi-Agent':>12}")
    typer.echo("-" * 55)

    def _fmt(agg: dict, *keys: str) -> str:
        node = agg
        for k in keys:
            node = node.get(k, {})
        m = node.get("mean", 0.0)
        s = node.get("std", 0.0)
        return f"{m:.3f}±{s:.3f}"

    m = results["monolith"]
    a = results["multiagent"]
    rows = [
        ("Detection F1",          _fmt(m, "detection", "f1"),       _fmt(a, "detection", "f1")),
        ("Precision",             _fmt(m, "detection", "precision"), _fmt(a, "detection", "precision")),
        ("Recall",                _fmt(m, "detection", "recall"),    _fmt(a, "detection", "recall")),
        ("ROC-AUC",               _fmt(m, "detection", "roc_auc"),   _fmt(a, "detection", "roc_auc")),
        ("Incident Jaccard",      _fmt(m, "correlation", "mean_jaccard"), _fmt(a, "correlation", "mean_jaccard")),
        ("Chain Accuracy",        _fmt(m, "correlation", "chain_accuracy"), _fmt(a, "correlation", "chain_accuracy")),
        ("Response Approp. (0-3)", _fmt(m, "response", "appropriateness"), _fmt(a, "response", "appropriateness")),
        ("Latency (ms)",          _fmt(m, "cost", "latency_ms"),     _fmt(a, "cost", "latency_ms")),
        ("Input Tokens",          _fmt(m, "cost", "input_tokens"),   _fmt(a, "cost", "input_tokens")),
        ("USD/1k Events",         _fmt(m, "cost", "usd_per_1k"),     _fmt(a, "cost", "usd_per_1k")),
    ]
    for label, mono_v, multi_v in rows:
        typer.echo(f"  {label:<26} {mono_v:>12} {multi_v:>12}")

    typer.echo("\nSignificance Tests (Wilcoxon signed-rank, α=0.05):")
    for metric, vals in results.get("significance_tests", {}).items():
        p = vals["p_value"]
        sig = "* p<0.05" if p < 0.05 else "n.s."
        typer.echo(f"  {metric:<20} p={p:.4f}  d={vals['cohens_d']:.3f}  {sig}")
    typer.echo("=" * 70)


if __name__ == "__main__":
    app_cli()
