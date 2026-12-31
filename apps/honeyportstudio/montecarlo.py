"""
HoneyPortStudio v0.1 — Vectorized Monte Carlo & Parametric Sensitivity Engine
Ejecuta barridos estocásticos reproducibles con NumPy para localizar umbrales físicos de ruptura.
"""

from __future__ import annotations

import numpy as np

SUITE_VERSION = "v0.1"


def run_monte_carlo_sweep(
    snr_min_db: float = -4.0,
    snr_max_db: float = 24.0,
    points: int = 25,
    trials_per_point: int = 200,
    seed: int = 42,
) -> dict:
    rng = np.random.default_rng(seed)
    axis_db = np.linspace(snr_min_db, snr_max_db, points)
    snr_lin = np.power(10.0, axis_db / 10.0)[:, None]

    # Canal con fading + ruido térmico gaussiano vectorizado (points x trials)
    fading = rng.rayleigh(scale=0.85, size=(points, trials_per_point))
    noise = np.abs(rng.normal(loc=0.0, scale=1.0, size=(points, trials_per_point)))
    effective_ebn0 = (snr_lin * (fading ** 2)) / np.maximum(0.08, noise)

    frame_success = (effective_ebn0 >= 2.45).astype(float)
    mean_delivery = np.mean(frame_success, axis=1) * 100.0
    p05_delivery = np.percentile(frame_success * 100.0, 5, axis=1)

    knee_indices = np.where(mean_delivery >= 90.0)[0]
    knee_db = float(round(axis_db[knee_indices[0]], 2)) if len(knee_indices) > 0 else float(snr_max_db)

    return {
        "version": SUITE_VERSION,
        "points": points,
        "trials_per_point": trials_per_point,
        "knee_90pct_db": knee_db,
        "curve": [
            {"x_db": round(float(x), 2), "success_pct": round(float(m), 2), "p05_pct": round(float(p), 2)}
            for x, m, p in zip(axis_db, mean_delivery, p05_delivery)
        ],
    }
