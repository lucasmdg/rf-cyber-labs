from __future__ import annotations

import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


def load_mod():
    spec = importlib.util.spec_from_file_location("mod_v0_2", ROOT / 'apps/netconfigguard/netconfigguard_engine.py')
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestNetconfigguardV02(unittest.TestCase):
    def test_release_selfcheck_and_primitives(self) -> None:
        mod = load_mod()
        res = mod.run_release_selfcheck()
        self.assertIsInstance(res, dict)
        self.assertIn("version", res)

        # Verificar corrección de 1 bit con Hamming(7,4)
        cw = mod.hamming74_encode_nibble(0b1101) ^ 0b0001000
        nibble, fixed = mod.hamming74_decode_byte(cw)
        self.assertTrue(fixed)
        self.assertEqual(nibble, 0b1101)

        # Verificar auditoría IOS y presupuesto RF
        ios = mod.audit_cisco_ios_config("line vty 0 4\n transport input telnet")
        self.assertLess(ios["score"], 60)
        rf = mod.compute_rf_link_budget(868.0, 3.0)
        self.assertTrue(rf["viable"])


if __name__ == "__main__":
    unittest.main()
