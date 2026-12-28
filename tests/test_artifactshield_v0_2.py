from __future__ import annotations

import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


def load_mod():
    spec = importlib.util.spec_from_file_location("mod_artifactshield_v0_2", ROOT / 'apps/artifactshield/artifactshield_engine.py')
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestArtifactshieldV02(unittest.TestCase):
    def test_engine_and_domain_algorithms(self) -> None:
        mod = load_mod()
        res = mod.run_release_selfcheck()
        self.assertIsInstance(res, dict)
        self.assertTrue(str(res.get("version", "")).startswith("v"))

        sonar = mod.simulate_fmcw_sonar([1.0, 2.5])
        self.assertEqual(sonar["targets_detected"], 2)
        mesh = mod.simulate_lora_mesh(num_nodes=7, failed_nodes=1)
        self.assertTrue(mesh["eu868_duty_ok"])
        proto = mod.dissect_binary_frames(["AA 55 01 10", "AA 55 02 20", "AA 55 03 30"])
        self.assertIn(0, proto["magic_byte_offsets"])
        self.assertIn(2, proto["counter_offsets"])


if __name__ == "__main__":
    unittest.main()
