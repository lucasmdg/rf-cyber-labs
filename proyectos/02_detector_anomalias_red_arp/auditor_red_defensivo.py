"""
Proyecto 02 — Detector Defensivo (Blue Team) de ARP Spoofing, Escaneo de Puertos y Ráfagas Deauth Wi-Fi
Autor: Laboratorio de aprendizaje (Ciclo Formativo - Redes y Ciberseguridad)

Qué hace este script:
1. Analiza telemetría de red de un laboratorio local (o dataset sintético reproducible):
   - Verifica consistencia de tabla ARP para detectar suplantación del Gateway (MITM / ARP Spoofing).
   - Calcula la Entropía de Shannon sobre puertos destino por ventana temporal para distinguir
     tráfico normal (HTTPS/DNS/SSH) de un escaneo SYN/nmap.
   - Monitoriza tramas de gestión 802.11 (deauthentication frames/s) para detectar ataques de
     desautenticación sobre enlaces inalámbricos.
2. Genera un informe JSON de alertas SOC y un panel visual listo para LinkedIn.
"""

from __future__ import annotations

import json
import math
from collections import Counter
from pathlib import Path
import numpy as np
import matplotlib.pyplot as plt

OUT_DIR = Path(__file__).resolve().parent
IMG_PATH = OUT_DIR / "reporte_deteccion_ciber.png"
REPORT_PATH = OUT_DIR / "alertas_soc_lab.json"


def shannon_entropy(values: list[int]) -> float:
    if not values:
        return 0.0
    counts = Counter(values)
    total = len(values)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def simulate_lab_telemetry(num_windows: int = 60) -> dict:
    rng = np.random.default_rng(7)
    normal_ports = [443, 443, 443, 80, 53, 53, 22, 8080]

    entropies: list[float] = []
    deauth_rate: list[int] = []
    arp_conflicts: list[int] = []

    for w in range(num_windows):
        # Entre t=20s y t=31s ocurre un escaneo de puertos desde un host de pruebas
        if 20 <= w <= 31:
            ports = list(rng.choice(normal_ports, size=30)) + list(
                rng.integers(1, 1025, size=95)
            )
        else:
            ports = list(rng.choice(normal_ports, size=80))
        entropies.append(shannon_entropy(ports))

        # Entre t=38s y t=46s ocurre una ráfaga de tramas 802.11 Deauth en el canal Wi-Fi
        if 38 <= w <= 46:
            deauth_rate.append(int(rng.integers(45, 88)))
        else:
            deauth_rate.append(int(rng.integers(0, 3)))

        # Entre t=48s y t=55s aparece una MAC duplicada anunciando la IP del gateway 192.168.1.1
        arp_conflicts.append(1 if 48 <= w <= 55 else 0)

    arp_observations = [
        {"ip": "192.168.1.1", "mac": "aa:bb:cc:00:01:01", "window": 10, "trusted": True},
        {"ip": "192.168.1.1", "mac": "de:ad:be:ef:99:13", "window": 48, "trusted": False},
    ]

    return {
        "windows": list(range(num_windows)),
        "port_entropy": entropies,
        "deauth_fps": deauth_rate,
        "arp_conflict_flag": arp_conflicts,
        "arp_observations": arp_observations,
    }


def evaluate_detections(telemetry: dict) -> dict:
    entropy_threshold = 3.6
    deauth_threshold = 15

    scan_windows = [
        w for w, h in zip(telemetry["windows"], telemetry["port_entropy"]) if h > entropy_threshold
    ]
    deauth_windows = [
        w for w, r in zip(telemetry["windows"], telemetry["deauth_fps"]) if r > deauth_threshold
    ]
    arp_windows = [
        w for w, f in zip(telemetry["windows"], telemetry["arp_conflict_flag"]) if f > 0
    ]

    gateway_macs = {
        obs["mac"] for obs in telemetry["arp_observations"] if obs["ip"] == "192.168.1.1"
    }

    report = {
        "summary": "Auditoría defensiva de red y enlace inalámbrico (Blue Team Lab)",
        "thresholds": {
            "shannon_port_entropy_bits": entropy_threshold,
            "wifi_deauth_frames_per_sec": deauth_threshold,
        },
        "alerts": [
            {
                "type": "PORT_SCAN_DETECTED",
                "severity": "MEDIUM",
                "windows_sec": [min(scan_windows), max(scan_windows)],
                "max_entropy_bits": round(max(telemetry["port_entropy"]), 2),
                "explanation": "Subida brusca de entropía de Shannon en puertos TCP destino (patrón compatible con escaneo SYN).",
            },
            {
                "type": "WIFI_DEAUTH_FLOOD",
                "severity": "HIGH",
                "windows_sec": [min(deauth_windows), max(deauth_windows)],
                "peak_fps": max(telemetry["deauth_fps"]),
                "explanation": "Ráfaga anómala de tramas de gestión 802.11 Deauthentication; recomendable activar 802.11w (PMF).",
            },
            {
                "type": "ARP_GATEWAY_SPOOFING",
                "severity": "CRITICAL",
                "windows_sec": [min(arp_windows), max(arp_windows)],
                "observed_gateway_macs": sorted(gateway_macs),
                "explanation": "La IP del gateway (192.168.1.1) cambió de dirección MAC; posible ataque Man-in-the-Middle ARP.",
            },
        ],
    }
    REPORT_PATH.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return report


def render_soc_chart(telemetry: dict, report: dict) -> None:
    plt.style.use("dark_background")
    fig, axes = plt.subplots(3, 1, figsize=(11.5, 8.0), dpi=160, sharex=True)
    fig.patch.set_facecolor("#090d16")
    t = np.array(telemetry["windows"])

    # 1) Entropía de Shannon de puertos destino
    ax1 = axes[0]
    ax1.set_facecolor("#111827")
    ent = np.array(telemetry["port_entropy"])
    ax1.plot(t, ent, color="#38bdf8", lw=2.0, label="Entropía de puertos destino (bits)")
    ax1.axhline(3.6, color="#f59e0b", ls="--", lw=1.2, label="Umbral alerta escaneo (3.6 bits)")
    ax1.fill_between(t, ent, 3.6, where=(ent > 3.6), color="#f59e0b", alpha=0.28)
    ax1.set_title("Laboratorio Blue Team en Python — Detección de Escaneos, Deauth Wi-Fi y ARP Spoofing", fontsize=12.5, fontweight="bold", pad=10)
    ax1.set_ylabel("Entropía (bits)")
    ax1.grid(True, alpha=0.18)
    ax1.legend(loc="upper left", facecolor="#1e293b", fontsize=8.5)

    # 2) Ráfagas 802.11 Deauthentication
    ax2 = axes[1]
    ax2.set_facecolor("#111827")
    deauth = np.array(telemetry["deauth_fps"])
    ax2.bar(t, deauth, color=np.where(deauth > 15, "#ef4444", "#334155"), width=0.75, label="Tramas 802.11 Deauth / seg")
    ax2.axhline(15, color="#ef4444", ls="--", lw=1.2, label="Umbral ataque inalámbrico (15 fps)")
    ax2.set_ylabel("Tramas / s")
    ax2.set_title("Monitorización RF / 802.11 — Detección de inundación Deauth (Mitigación: 802.11w PMF)", fontsize=10.5, fontweight="bold")
    ax2.grid(True, alpha=0.18)
    ax2.legend(loc="upper left", facecolor="#1e293b", fontsize=8.5)

    # 3) Conflicto en tabla ARP (Gateway MITM)
    ax3 = axes[2]
    ax3.set_facecolor("#111827")
    arp = np.array(telemetry["arp_conflict_flag"])
    ax3.step(t, arp, where="mid", color="#a855f7", lw=2.2, label="Conflicto MAC en Gateway 192.168.1.1")
    ax3.fill_between(t, 0, arp, step="mid", color="#a855f7", alpha=0.28)
    ax3.set_yticks([0, 1])
    ax3.set_yticklabels(["Normal", "ALERTA MITM"])
    ax3.set_xlabel("Tiempo de captura en laboratorio (segundos)")
    ax3.set_title("Integridad Capa 2 — Detección de ARP Spoofing (Mitigación: Dynamic ARP Inspection)", fontsize=10.5, fontweight="bold")
    ax3.grid(True, alpha=0.18)
    ax3.legend(loc="upper left", facecolor="#1e293b", fontsize=8.5)

    fig.tight_layout()
    fig.savefig(IMG_PATH, bbox_inches="tight", facecolor=fig.get_facecolor())
    plt.close(fig)


def main() -> None:
    telemetry = simulate_lab_telemetry()
    report = evaluate_detections(telemetry)
    render_soc_chart(telemetry, report)
    print(f"[OK] Informe SOC JSON generado en: {REPORT_PATH}")
    print(f"[OK] Panel visual Blue Team exportado en: {IMG_PATH}")
    print(f"[OK] Alertas detectadas: {len(report['alerts'])}")


if __name__ == "__main__":
    main()
