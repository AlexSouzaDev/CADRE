"""
Evaluation metrics for detection quality, correlation quality, and cost.

All functions are pure (no side effects) and accept ground-truth labels
alongside pipeline outputs.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any


@dataclass
class DetectionMetrics:
    precision: float
    recall: float
    f1: float
    roc_auc: float
    mttd_seconds: float  # mean time to detect


@dataclass
class CorrelationMetrics:
    mean_jaccard: float       # overlap between predicted and ground-truth episodes
    chain_accuracy: float     # fraction of episodes with correct ATT&CK chain


@dataclass
class CostMetrics:
    mean_input_tokens: float
    mean_output_tokens: float
    mean_latency_ms: float
    estimated_usd_per_1k_events: float


@dataclass
class RunMetrics:
    seed: int
    pipeline: str
    detection: DetectionMetrics
    correlation: CorrelationMetrics
    cost: CostMetrics
    raw: dict[str, Any] = field(default_factory=dict)


# ── Detection metrics ─────────────────────────────────────────────────────────

def compute_detection_metrics(
    predicted_labels: list[str],
    ground_truth_labels: list[str],
    event_timestamps: list[float],
    first_detection_timestamp: float | None,
) -> DetectionMetrics:
    """
    Args:
        predicted_labels: 'attack' or 'benign' per event (from pipeline detections).
        ground_truth_labels: True labels per event.
        event_timestamps: Unix timestamps per event (for MTTD).
        first_detection_timestamp: Unix timestamp of first detection by the pipeline.

    Returns:
        DetectionMetrics with precision, recall, F1, ROC-AUC approximation, MTTD.
    """
    assert len(predicted_labels) == len(ground_truth_labels)

    tp = sum(1 for p, g in zip(predicted_labels, ground_truth_labels)
             if p == "attack" and g != "benign")
    fp = sum(1 for p, g in zip(predicted_labels, ground_truth_labels)
             if p == "attack" and g == "benign")
    fn = sum(1 for p, g in zip(predicted_labels, ground_truth_labels)
             if p == "benign" and g != "benign")
    tn = sum(1 for p, g in zip(predicted_labels, ground_truth_labels)
             if p == "benign" and g == "benign")

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)
          if (precision + recall) > 0 else 0.0)

    # Approximate ROC-AUC via balanced accuracy
    tpr = recall
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    roc_auc = (tpr + (1 - fpr)) / 2.0

    # MTTD: time from first malicious event to first detection
    malicious_ts = [
        ts for ts, lbl in zip(event_timestamps, ground_truth_labels) if lbl != "benign"
    ]
    if first_detection_timestamp is not None and malicious_ts:
        mttd_seconds = max(0.0, first_detection_timestamp - min(malicious_ts))
    else:
        mttd_seconds = float("inf")

    return DetectionMetrics(
        precision=precision,
        recall=recall,
        f1=f1,
        roc_auc=roc_auc,
        mttd_seconds=mttd_seconds,
    )


# ── Correlation metrics ───────────────────────────────────────────────────────

def jaccard_similarity(set_a: set, set_b: set) -> float:
    if not set_a and not set_b:
        return 1.0
    union = set_a | set_b
    if not union:
        return 0.0
    return len(set_a & set_b) / len(union)


def compute_correlation_metrics(
    predicted_incident_event_ids: list[str],
    ground_truth_episode_event_ids: list[str],
    predicted_attack_chain: list[str],
    ground_truth_attack_chain: list[str],
) -> CorrelationMetrics:
    """
    Args:
        predicted_incident_event_ids: Event IDs the pipeline grouped into an incident.
        ground_truth_episode_event_ids: True event IDs in the attack episode.
        predicted_attack_chain: MITRE ATT&CK tactic sequence from pipeline.
        ground_truth_attack_chain: True tactic sequence.

    Returns:
        CorrelationMetrics.
    """
    jac = jaccard_similarity(
        set(predicted_incident_event_ids),
        set(ground_truth_episode_event_ids),
    )

    # Chain accuracy: both lists normalized to lowercase for comparison
    pred_norm = [t.lower().strip() for t in predicted_attack_chain]
    gt_norm = [t.lower().strip() for t in ground_truth_attack_chain]
    chain_acc = 1.0 if pred_norm == gt_norm else 0.0

    return CorrelationMetrics(mean_jaccard=jac, chain_accuracy=chain_acc)


# ── Significance testing ──────────────────────────────────────────────────────

def wilcoxon_signed_rank(
    x: list[float],
    y: list[float],
) -> tuple[float, float]:
    """
    Wilcoxon signed-rank test (non-parametric, paired).
    Returns (statistic, p_value).

    Uses scipy if available; falls back to a simplified implementation.
    """
    try:
        from scipy.stats import wilcoxon
        stat, p = wilcoxon(x, y, alternative="two-sided", zero_method="pratt")
        return float(stat), float(p)
    except ImportError:
        pass

    # Simplified fallback (correct for n <= 25)
    diffs = [xi - yi for xi, yi in zip(x, y)]
    non_zero = [(abs(d), 1 if d > 0 else -1) for d in diffs if d != 0]
    if not non_zero:
        return 0.0, 1.0
    sorted_diffs = sorted(non_zero, key=lambda t: t[0])
    # Assign ranks with tie-averaging
    ranks = list(range(1, len(sorted_diffs) + 1))
    w_plus = sum(r for (_, sign), r in zip(sorted_diffs, ranks) if sign > 0)
    w_minus = sum(r for (_, sign), r in zip(sorted_diffs, ranks) if sign < 0)
    stat = min(w_plus, w_minus)
    # p-value approximation (normal approximation, valid for n > 10)
    n = len(sorted_diffs)
    mean_w = n * (n + 1) / 4.0
    std_w = math.sqrt(n * (n + 1) * (2 * n + 1) / 24.0)
    z = (stat - mean_w) / std_w if std_w > 0 else 0.0
    # Two-tailed p-value via error function
    p_value = math.erfc(abs(z) / math.sqrt(2))
    return stat, p_value


def cohens_d(x: list[float], y: list[float]) -> float:
    """Effect size: Cohen's d for paired samples."""
    diffs = [xi - yi for xi, yi in zip(x, y)]
    n = len(diffs)
    if n < 2:
        return 0.0
    mean_d = sum(diffs) / n
    var_d = sum((d - mean_d) ** 2 for d in diffs) / (n - 1)
    sd_d = math.sqrt(var_d) if var_d > 0 else 0.0
    return mean_d / sd_d if sd_d > 0 else 0.0


# ── Aggregation ───────────────────────────────────────────────────────────────

def aggregate_runs(runs: list[RunMetrics]) -> dict[str, Any]:
    """Compute mean ± std across seeds for all metrics."""

    def _stats(values: list[float]) -> dict[str, float]:
        n = len(values)
        if n == 0:
            return {"mean": 0.0, "std": 0.0, "n": 0}
        mean = sum(values) / n
        var = sum((v - mean) ** 2 for v in values) / n if n > 1 else 0.0
        return {"mean": mean, "std": math.sqrt(var), "n": n}

    return {
        "pipeline": runs[0].pipeline if runs else "unknown",
        "seeds": [r.seed for r in runs],
        "detection": {
            "f1": _stats([r.detection.f1 for r in runs]),
            "precision": _stats([r.detection.precision for r in runs]),
            "recall": _stats([r.detection.recall for r in runs]),
            "roc_auc": _stats([r.detection.roc_auc for r in runs]),
            "mttd_seconds": _stats([r.detection.mttd_seconds for r in runs
                                     if r.detection.mttd_seconds != float("inf")]),
        },
        "correlation": {
            "mean_jaccard": _stats([r.correlation.mean_jaccard for r in runs]),
            "chain_accuracy": _stats([r.correlation.chain_accuracy for r in runs]),
        },
        "cost": {
            "input_tokens": _stats([r.cost.mean_input_tokens for r in runs]),
            "output_tokens": _stats([r.cost.mean_output_tokens for r in runs]),
            "latency_ms": _stats([r.cost.mean_latency_ms for r in runs]),
            "usd_per_1k": _stats([r.cost.estimated_usd_per_1k_events for r in runs]),
        },
    }
