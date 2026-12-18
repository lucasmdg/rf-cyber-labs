from __future__ import annotations

import importlib.util
from pathlib import Path
import unittest
import numpy as np

ROOT = Path(__file__).resolve().parents[1]


def load_module(name: str, rel_path: str):
    path = ROOT / rel_path
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestRfAndCyberLabs(unittest.TestCase):
    def test_sdr_fm_demodulation_fidelity(self) -> None:
        sdr = load_module("sdr", "proyectos/01_sdr_fm_waterfall/simulador_sdr_fm.py")
        fs = 240_000.0
        t, msg, iq = sdr.generate_iq_capture(fs=fs, duration=0.15)
        demod = sdr.demodulate_fm_channel(iq, t, fs=fs, center_hz=40_000.0)
        delay = (129 - 1) // 2 + (101 - 1) // 2
        corr = float(np.corrcoef(msg[2000:-delay], demod[2000 + delay :])[0, 1])
        self.assertGreater(corr, 0.99)

    def test_blue_team_detector_alerts(self) -> None:
        det = load_module(
            "det", "proyectos/02_detector_anomalias_red_arp/auditor_red_defensivo.py"
        )
        self.assertAlmostEqual(det.shannon_entropy([443, 443, 443, 443]), 0.0)
        self.assertAlmostEqual(det.shannon_entropy([80, 443]), 1.0)

        telemetry = det.simulate_lab_telemetry(num_windows=60)
        report = det.evaluate_detections(telemetry)
        alert_types = {a["type"] for a in report["alerts"]}
        self.assertEqual(
            alert_types,
            {"PORT_SCAN_DETECTED", "WIFI_DEAUTH_FLOOD", "ARP_GATEWAY_SPOOFING"},
        )


if __name__ == "__main__":
    unittest.main()
