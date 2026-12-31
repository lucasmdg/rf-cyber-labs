"""
CLI unificada de ingeniería para TlsHandshakeViz (v0.1).
Uso: python apps/tlshandshakeviz/cli.py [--simulate | --sweep | --fuzz]
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import tlshandshakeviz_engine as engine  # noqa: E402
import auditor  # noqa: E402
import montecarlo  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="TlsHandshakeViz v0.1 Engineering CLI")
    parser.add_argument("--simulate", action="store_true", help="Ejecutar autoverificación física/protocolo")
    parser.add_argument("--sweep", action="store_true", help="Ejecutar barrido Monte Carlo vectorizado")
    parser.add_argument("--fuzz", action="store_true", help="Ejecutar suite de fuzzing y firma SHA-256")
    args = parser.parse_args()

    if args.sweep:
        print(json.dumps(montecarlo.run_monte_carlo_sweep(points=12, trials_per_point=120), indent=2))
    elif args.fuzz:
        print(json.dumps(auditor.run_adversarial_fuzz_suite(), indent=2))
    else:
        print(json.dumps(engine.run_release_selfcheck(), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
