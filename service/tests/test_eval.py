"""
Tests for the evaluation harness and metrics.

Verifies:
- Detection metrics compute correctly for known inputs.
- Significance testing runs without crash for small samples.
- The harness produces a valid results dict over synthetic data with mock pipelines.
- Results include significance test outputs.
"""
from __future__ import annotations

import math

from app.eval.metrics import (
    CorrelationMetrics,
    CostMetrics,
    DetectionMetrics,
    RunMetrics,
    aggregate_runs,
    cohens_d,
    compute_correlation_metrics,
    compute_detection_metrics,
    compute_response_metrics,
    jaccard_similarity,
    score_action_appropriateness,
    wilcoxon_signed_rank,
)

# ── Detection metrics ─────────────────────────────────────────────────────────

def test_perfect_detection():
    pred = ["attack"] * 5 + ["benign"] * 5
    gt   = ["brute_force"] * 5 + ["benign"] * 5
    ts   = list(range(10))
    m = compute_detection_metrics(pred, gt, ts, first_detection_timestamp=0.0)
    assert m.precision == 1.0
    assert m.recall == 1.0
    assert math.isclose(m.f1, 1.0)


def test_zero_detection():
    pred = ["benign"] * 10
    gt   = ["brute_force"] * 5 + ["benign"] * 5
    ts   = list(range(10))
    m = compute_detection_metrics(pred, gt, ts, first_detection_timestamp=None)
    assert m.precision == 0.0
    assert m.recall == 0.0
    assert m.f1 == 0.0
    assert m.mttd_seconds == float("inf")


def test_mttd_calculation():
    pred = ["benign"] * 3 + ["attack"] * 3 + ["benign"] * 4
    gt   = ["benign"] * 3 + ["dos"] * 3 + ["benign"] * 4
    ts   = list(range(10))
    # First attack at ts=3, first detection at ts=5
    m = compute_detection_metrics(pred, gt, ts, first_detection_timestamp=5.0)
    assert math.isclose(m.mttd_seconds, 2.0)  # 5 - 3 = 2


def test_partial_detection():
    pred = ["attack"] * 3 + ["benign"] * 7
    gt   = ["brute_force"] * 5 + ["benign"] * 5
    ts   = list(range(10))
    m = compute_detection_metrics(pred, gt, ts, first_detection_timestamp=0.0)
    assert m.precision == 1.0          # 3 TP, 0 FP
    assert math.isclose(m.recall, 0.6) # 3/5 TP
    assert m.f1 > 0


# ── Jaccard / correlation metrics ─────────────────────────────────────────────

def test_jaccard_identical_sets():
    assert jaccard_similarity({"a", "b", "c"}, {"a", "b", "c"}) == 1.0


def test_jaccard_disjoint_sets():
    assert jaccard_similarity({"a", "b"}, {"c", "d"}) == 0.0


def test_jaccard_partial_overlap():
    j = jaccard_similarity({"a", "b", "c"}, {"b", "c", "d"})
    assert math.isclose(j, 2 / 4)


def test_jaccard_empty_sets():
    assert jaccard_similarity(set(), set()) == 1.0


def test_correlation_metrics_perfect():
    m = compute_correlation_metrics(
        ["e1", "e2", "e3"], ["e1", "e2", "e3"],
        ["Reconnaissance", "Credential Access"],
        ["Reconnaissance", "Credential Access"],
    )
    assert m.mean_jaccard == 1.0
    assert m.chain_accuracy == 1.0


def test_correlation_metrics_wrong_chain():
    m = compute_correlation_metrics(
        ["e1"], ["e1"],
        ["Credential Access"],
        ["Reconnaissance", "Credential Access"],
    )
    assert m.chain_accuracy == 0.0


# ── Response appropriateness ──────────────────────────────────────────────────

def test_response_correct_target_proportionate_scores_3():
    s = score_action_appropriateness(
        "1.2.3.4", malicious_targets={"1.2.3.4"}, involved_targets={"1.2.3.4", "10.0.0.5"},
        severity="high",
    )
    assert s == 3


def test_response_correct_target_low_severity_overreacts():
    s = score_action_appropriateness(
        "1.2.3.4", malicious_targets={"1.2.3.4"}, involved_targets={"1.2.3.4"},
        severity="info",
    )
    assert s == 1


def test_response_wrong_target_scores_0():
    s = score_action_appropriateness(
        "9.9.9.9", malicious_targets={"1.2.3.4"}, involved_targets={"1.2.3.4"},
        severity="high",
    )
    assert s == 0


def test_response_metrics_under_reaction_when_attack_unhandled():
    m = compute_response_metrics(
        action_targets=[], malicious_targets={"1.2.3.4"}, involved_targets={"1.2.3.4"},
        severity="high", attack_present=True,
    )
    assert m.applicable is True
    assert m.mean_appropriateness == 0.0


def test_response_metrics_benign_no_action_not_applicable():
    m = compute_response_metrics(
        action_targets=[], malicious_targets=set(), involved_targets={"10.0.0.5"},
        severity="info", attack_present=False,
    )
    assert m.applicable is False


def test_response_metrics_mean_over_actions():
    m = compute_response_metrics(
        action_targets=["1.2.3.4", "9.9.9.9"],   # one correct (3), one wrong (0)
        malicious_targets={"1.2.3.4"}, involved_targets={"1.2.3.4"},
        severity="high", attack_present=True,
    )
    assert m.n_actions == 2
    assert math.isclose(m.mean_appropriateness, 1.5)


# ── Statistical tests ─────────────────────────────────────────────────────────

def test_wilcoxon_no_difference():
    x = [0.5, 0.6, 0.7, 0.4, 0.5]
    y = [0.5, 0.6, 0.7, 0.4, 0.5]
    stat, p = wilcoxon_signed_rank(x, y)
    # Identical sequences → p should be high (no difference)
    assert p > 0.05


def test_wilcoxon_obvious_difference():
    x = [0.9, 0.85, 0.92, 0.88, 0.91]   # clearly better
    y = [0.3, 0.25, 0.28, 0.22, 0.31]   # clearly worse
    stat, p = wilcoxon_signed_rank(x, y)
    assert p < 0.1  # should detect significant difference


def test_cohens_d_zero_for_identical():
    x = [1.0, 2.0, 3.0]
    y = [1.0, 2.0, 3.0]
    assert cohens_d(x, y) == 0.0


def test_cohens_d_large_effect():
    x = [10.0, 11.0, 12.0, 9.0, 10.0]
    y = [1.0, 1.0, 1.0, 1.0, 1.0]
    d = cohens_d(x, y)
    assert d > 2.0  # very large effect size


# ── Aggregation ───────────────────────────────────────────────────────────────

def _make_run(seed: int, f1: float, jaccard: float, latency: float) -> RunMetrics:
    return RunMetrics(
        seed=seed,
        pipeline="monolith",
        detection=DetectionMetrics(
            precision=f1, recall=f1, f1=f1, roc_auc=f1, mttd_seconds=10.0
        ),
        correlation=CorrelationMetrics(mean_jaccard=jaccard, chain_accuracy=1.0),
        cost=CostMetrics(
            mean_input_tokens=500,
            mean_output_tokens=100,
            mean_latency_ms=latency,
            estimated_usd_per_1k_events=0.01,
        ),
    )


def test_aggregate_runs_mean():
    runs = [_make_run(i, 0.5 + i * 0.1, 0.7, 1000.0) for i in range(3)]
    agg = aggregate_runs(runs)
    assert math.isclose(agg["detection"]["f1"]["mean"], 0.6)
    assert agg["detection"]["f1"]["n"] == 3


# ── Harness end-to-end (mock pipelines) ──────────────────────────────────────

def test_harness_runs_with_mock_pipelines():
    """Full harness run using mock pipelines (no LLM calls)."""
    from app.eval.harness import run_full_eval
    results = run_full_eval(n_seeds=3, events_per_seed=50, dataset_path=None, use_mock=True)
    assert "monolith" in results
    assert "multiagent" in results
    assert results["n_seeds"] == 3
    assert len(results["per_seed"]["monolith"]) == 3
    assert len(results["per_seed"]["multiagent"]) == 3


def test_harness_significance_tests_present():
    from app.eval.harness import run_full_eval
    results = run_full_eval(n_seeds=3, events_per_seed=50, dataset_path=None, use_mock=True)
    assert "significance_tests" in results
    # With mock data (identical across seeds), p should be computed without crash
    for metric, vals in results["significance_tests"].items():
        assert "p_value" in vals
        assert "cohens_d" in vals


def test_harness_results_schema():
    from app.eval.harness import run_full_eval
    results = run_full_eval(n_seeds=2, events_per_seed=20, dataset_path=None, use_mock=True)
    # Check required top-level keys
    for key in ("run_timestamp", "model", "n_seeds", "monolith", "multiagent",
                "significance_tests", "per_seed"):
        assert key in results
    # Check per-seed records have required fields
    for pipeline in ("monolith", "multiagent"):
        for run in results["per_seed"][pipeline]:
            for field in ("seed", "f1", "precision", "recall", "jaccard", "latency_ms"):
                assert field in run
