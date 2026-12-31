from __future__ import annotations

import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
APP_DIR = ROOT / 'apps/netconfigguard'


def load_from(filename: str, mod_name: str):
    spec = importlib.util.spec_from_file_location(mod_name, APP_DIR / filename)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestNetconfigguardV04(unittest.TestCase):
    def test_core_montecarlo_and_auditor_invariants(self) -> None:
        eng = load_from("netconfigguard_engine.py", "eng_netconfigguard_v0_4")
        mc = load_from("montecarlo.py", "mc_netconfigguard_v0_4")
        aud = load_from("auditor.py", "aud_netconfigguard_v0_4")

        res = eng.run_release_selfcheck()
        self.assertTrue(str(res.get("version", "")).startswith("v"))
        self.assertEqual(len(eng.hkdf_extract_expand(b"salt", b"ikm", b"info", 32)), 32)

        sweep = mc.run_monte_carlo_sweep(points=10, trials_per_point=80)
        self.assertEqual(len(sweep["curve"]), 10)
        self.assertGreaterEqual(sweep["curve"][-1]["success_pct"], sweep["curve"][0]["success_pct"])

        fuzz = aud.run_adversarial_fuzz_suite()
        self.assertTrue(fuzz["all_passed"])
        self.assertEqual(len(fuzz["integrity_sha256"]), 64)


if __name__ == "__main__":
    unittest.main()
