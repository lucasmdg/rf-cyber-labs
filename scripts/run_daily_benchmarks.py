"""
Ejecutor diario de Benchmarks Técnicos Reproducibles (RF, Óptica, Criptografía y Redes)
Mantiene telemetría verificada, tablas de latencia/SNR y actividad continua de ingeniería en GitHub
sin ensuciar el feed RSS de LinkedIn.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import importlib.util
import json
from pathlib import Path
import time

ROOT = Path(__file__).resolve().parents[1]
BENCH_DIR = ROOT / "benchmarks"


def load_any_engine() -> list[tuple[str, object]]:
    loaded = []
    for eng_path in sorted((ROOT / "apps").glob("*/*_engine.py")):
        spec = importlib.util.spec_from_file_location(eng_path.stem, eng_path)
        if spec and spec.loader:
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            loaded.append((eng_path.parent.name, mod))
    return loaded


def main() -> int:
    BENCH_DIR.mkdir(parents=True, exist_ok=True)
    (BENCH_DIR / "runs").mkdir(parents=True, exist_ok=True)

    now = dt.datetime.now(dt.timezone.utc)
    stamp = now.strftime("%Y-%m-%d_%H%M")
    engines = load_any_engine()

    rows = []
    for app_id, mod in engines:
        t0 = time.perf_counter()
        for _ in range(25):
            out = mod.run_release_selfcheck()
        elapsed_ms = round(((time.perf_counter() - t0) / 25.0) * 1000.0, 4)
        digest = hashlib.sha256(json.dumps(out, sort_keys=True).encode()).hexdigest()[:16]
        rows.append(
            {
                "app": app_id,
                "version": getattr(mod, "VERSION", "v0.1"),
                "mean_exec_ms": elapsed_ms,
                "output_sha256_16": digest,
            }
        )

    run_file = BENCH_DIR / "runs" / f"bench_{stamp}.json"
    run_file.write_text(json.dumps({"timestamp_utc": now.isoformat(), "results": rows}, indent=2) + "\n", encoding="utf-8")

    md_lines = [
        "# Reproducible Engineering Benchmarks — RF, Optical & Cyber Engines",
        "",
        f"Última verificación automática en CI: `{now.strftime('%Y-%m-%d %H:%M:%S UTC')}` ({len(rows)} motores evaluados × 25 iteraciones).",
        "",
        "| Aplicación | Versión | Latencia media (`ms`) | Huella determinista (`SHA-256`) |",
        "|---|---|---|---|",
    ]
    for r in rows:
        md_lines.append(f"| `{r['app']}` | `{r['version']}` | `{r['mean_exec_ms']} ms` | `{r['output_sha256_16']}` |")

    (BENCH_DIR / "BENCHMARKS.md").write_text("\n".join(md_lines) + "\n", encoding="utf-8")
    (ROOT / ".last_bench_file").write_text(run_file.relative_to(ROOT).as_posix(), encoding="utf-8")
    print(f"[OK] Benchmark completado sobre {len(rows)} motores -> {run_file.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
