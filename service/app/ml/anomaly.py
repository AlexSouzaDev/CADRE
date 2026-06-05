"""
Unsupervised anomaly scoring for network-flow events.

Primary scorer is a scikit-learn Isolation Forest fit per event batch; a
dependency-free statistical fallback (robust z-score over a composite feature)
is used when scikit-learn is unavailable. Scores are normalised to [0, 1] where
higher means more anomalous.

The score is consumed in two places by the multi-agent pipeline:
  - `Enrichment.baseline_deviation` — per-event anomaly score (context for the LLM)
  - `Detection.ml_score` — mean anomaly score over a detection's member events,
    and a source of detection candidates the Sigma rules miss.

Determinism: a fixed `random_state` makes scores reproducible for a given batch,
which the evaluation harness relies on.
"""
from __future__ import annotations

import math
from collections.abc import Iterable

from app.schemas import NormalizedEvent

# Anomaly score at/above this threshold makes an event an ML detection candidate.
ML_CANDIDATE_THRESHOLD = 0.85

# Isolation Forest needs a non-trivial sample to be meaningful; below this we
# still score events (for enrichment context) but do not raise ML candidates.
_MIN_SAMPLES_FOR_CANDIDATES = 20


def _features(ev: NormalizedEvent) -> list[float]:
    """Numeric feature vector for a single event."""
    return [
        float(ev.bytes_sent or 0),
        float(ev.bytes_recv or 0),
        float(ev.dest_port or 0),
        float(ev.source_port or 0),
    ]


def _normalise(values: list[float]) -> list[float]:
    """Min-max scale a list of raw anomaly scores into [0, 1]."""
    lo, hi = min(values), max(values)
    if math.isclose(hi, lo):
        return [0.0 for _ in values]
    return [(v - lo) / (hi - lo) for v in values]


def _isolation_forest_scores(matrix: list[list[float]], random_state: int) -> list[float] | None:
    """Return raw anomaly scores (higher = more anomalous) or None if sklearn missing."""
    try:
        from sklearn.ensemble import IsolationForest
    except ImportError:
        return None

    model = IsolationForest(
        n_estimators=100,
        contamination="auto",
        random_state=random_state,
    )
    model.fit(matrix)
    # score_samples: higher = more normal. Negate so higher = more anomalous.
    return [-s for s in model.score_samples(matrix)]


def _zscore_scores(matrix: list[list[float]]) -> list[float]:
    """Dependency-free fallback: max absolute robust z-score across features."""
    n = len(matrix)
    n_features = len(matrix[0]) if matrix else 0
    raw = [0.0] * n
    for j in range(n_features):
        col = [row[j] for row in matrix]
        mean = sum(col) / n
        var = sum((c - mean) ** 2 for c in col) / n if n > 1 else 0.0
        std = math.sqrt(var)
        if std == 0.0:
            continue
        for i, c in enumerate(col):
            raw[i] = max(raw[i], abs(c - mean) / std)
    return raw


def score_events(
    events: Iterable[NormalizedEvent],
    random_state: int = 0,
) -> dict[str, float]:
    """
    Score a batch of events for anomalousness.

    Returns:
        Mapping of str(event_id) -> anomaly score in [0, 1] (higher = more anomalous).
        An empty or single-element batch yields all-zero scores (no basis for
        relative anomaly).
    """
    events = list(events)
    if len(events) < 2:
        return {str(ev.event_id): 0.0 for ev in events}

    matrix = [_features(ev) for ev in events]
    raw = _isolation_forest_scores(matrix, random_state)
    if raw is None:
        raw = _zscore_scores(matrix)

    normalised = _normalise(raw)
    return {str(ev.event_id): score for ev, score in zip(events, normalised)}


def ml_candidate_event_ids(scores: dict[str, float], n_events: int) -> list[str]:
    """
    Event IDs whose anomaly score makes them ML-raised detection candidates.

    Returns an empty list for small batches (see `_MIN_SAMPLES_FOR_CANDIDATES`),
    where Isolation Forest scores are not reliable enough to act on.
    """
    if n_events < _MIN_SAMPLES_FOR_CANDIDATES:
        return []
    return [eid for eid, s in scores.items() if s >= ML_CANDIDATE_THRESHOLD]
