from __future__ import annotations

from collections import deque
from statistics import median
from typing import Deque, List


class AnomalyScorer:
    """
    Lightweight, unsupervised anomaly scorer using robust z-scores.

    Tracks rolling history for global traffic signals and computes an anomaly
    score based on the deviation from the rolling median scaled by MAD.
    No external ML dependencies required.
    """

    def __init__(self, window_size: int = 60) -> None:
        if window_size < 5:
            raise ValueError("window_size should be at least 5 for robust stats")
        self._window_size: int = window_size
        self._history_unique_sources: Deque[int] = deque(maxlen=window_size)
        self._history_total_connections: Deque[int] = deque(maxlen=window_size)

    def update_global(self, unique_sources: int, total_connections: int) -> float:
        """
        Update history with latest signals and return an anomaly score.

        Returns a non-negative float; values around 0-1 are normal, >=3 suggests
        a significant spike (robust z-score convention).
        """
        self._history_unique_sources.append(max(0, int(unique_sources)))
        self._history_total_connections.append(max(0, int(total_connections)))

        z_unique = self._robust_z(list(self._history_unique_sources))
        z_conn = self._robust_z(list(self._history_total_connections))

        # Combine signals conservatively by taking the larger deviation
        return max(abs(z_unique), abs(z_conn))

    def _robust_z(self, series: List[int]) -> float:
        # Need sufficient history for a meaningful estimate
        if len(series) < 5:
            return 0.0
        med = median(series)
        deviations = [abs(x - med) for x in series]
        mad = median(deviations) or 1.0  # avoid division by zero
        # 1.4826 scales MAD to match std dev for normal distribution
        scaled_mad = 1.4826 * mad
        latest = series[-1]
        return (latest - med) / scaled_mad


