from __future__ import annotations

import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


def load_mod():
    spec = importlib.util.spec_from_file_location("mod_tlshandshakeviz_v0_1", ROOT / 'apps/tlshandshakeviz/tlshandshakeviz_engine.py')
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestTlshandshakevizV01(unittest.TestCase):
    def test_engine_and_technical_invariants(self) -> None:
        mod = load_mod()
        res = mod.run_release_selfcheck()
        self.assertIsInstance(res, dict)
        self.assertTrue(str(res.get("version", "")).startswith("v"))

        otdr = mod.simulate_otdr_trace(5.0, 1550, 32)
        self.assertTrue(otdr["gpon_class_b_plus_ok"])
        rc_replay = mod.verify_rolling_code_window(500, 500)
        self.assertTrue(rc_replay["replay_blocked"])
        tls_dg = mod.inspect_tls13_downgrade_canary("00" * 24 + "444F574E47524401")
        self.assertTrue(tls_dg["downgrade_detected"])
        jwt_res = mod.audit_jwt_header_payload({"alg": "HS256"}, {"sub": "root"}, "RS256")
        self.assertFalse(jwt_res["safe"])


if __name__ == "__main__":
    unittest.main()
