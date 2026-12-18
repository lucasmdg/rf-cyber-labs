"""
Generador de esquemas técnicos limpios de arquitectura para los laboratorios (SDR DDC y Blue Team Pipeline).
"""

from __future__ import annotations

from pathlib import Path
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

ROOT = Path(__file__).resolve().parents[1]


def draw_box(ax, x: float, y: float, w: float, h: float, title: str, subtitle: str, edge: str, fill: str = "#111827") -> None:
    patch = FancyBboxPatch(
        (x, y),
        w,
        h,
        boxstyle="round,pad=0.02,rounding_size=0.025",
        linewidth=1.8,
        edgecolor=edge,
        facecolor=fill,
    )
    ax.add_patch(patch)
    ax.text(x + w / 2, y + h * 0.64, title, color="#f8fafc", fontsize=10.5, fontweight="bold", ha="center", va="center")
    ax.text(x + w / 2, y + h * 0.30, subtitle, color="#94a3b8", fontsize=8.5, ha="center", va="center")


def draw_arrow(ax, x1: float, y1: float, x2: float, y2: float, color: str = "#64748b") -> None:
    ax.annotate(
        "",
        xy=(x2, y2),
        xytext=(x1, y1),
        arrowprops=dict(arrowstyle="-|>,head_width=0.35,head_length=0.55", lw=1.8, color=color),
    )


def build_sdr_diagram() -> Path:
    out = ROOT / "proyectos" / "01_sdr_fm_waterfall" / "arquitectura_ddc_sdr.png"
    fig, ax = plt.subplots(figsize=(11.5, 4.2), dpi=170)
    fig.patch.set_facecolor("#0b1120")
    ax.set_facecolor("#0b1120")
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")

    ax.text(
        0.03,
        0.90,
        "Arquitectura del Receptor SDR en Banda Base (DDC + Discriminador Polar FM)",
        color="#f8fafc",
        fontsize=13,
        fontweight="bold",
    )
    ax.text(
        0.03,
        0.82,
        "Flujo de procesado digital de señal implementado en Python (fs = 240 kHz)",
        color="#94a3b8",
        fontsize=9.5,
    )

    draw_box(ax, 0.03, 0.38, 0.16, 0.30, "Captura IQ", "FM (+40 kHz)\n2-FSK (-55 kHz) + AWGN", "#38bdf8")
    draw_box(ax, 0.23, 0.38, 0.17, 0.30, "Mezclador DDC", "iq · e^(-j·2π·fc·t)\nTraslación a 0 Hz", "#22c55e")
    draw_box(ax, 0.44, 0.38, 0.17, 0.30, "Filtro FIR Canal", "129 taps · LPF 14 kHz\nRechazo canal FSK", "#22c55e")
    draw_box(ax, 0.65, 0.38, 0.16, 0.30, "Demodulador IQ", "arg(z[n]·conj(z[n-1]))\nFase instantánea", "#f59e0b")
    draw_box(ax, 0.84, 0.38, 0.13, 0.30, "Audio LPF", "FIR 3 kHz\nr = 0.9996", "#a855f7")

    draw_arrow(ax, 0.19, 0.53, 0.23, 0.53, "#38bdf8")
    draw_arrow(ax, 0.40, 0.53, 0.44, 0.53, "#22c55e")
    draw_arrow(ax, 0.61, 0.53, 0.65, 0.53, "#22c55e")
    draw_arrow(ax, 0.81, 0.53, 0.84, 0.53, "#f59e0b")

    # Rama paralela de análisis espectral
    draw_box(ax, 0.23, 0.06, 0.38, 0.20, "Rama de Monitorización Espectral", "PSD de Welch (dB/Hz) + Espectrograma Waterfall (STFT)", "#38bdf8", "#0f172a")
    draw_arrow(ax, 0.11, 0.38, 0.11, 0.16, "#38bdf8")
    draw_arrow(ax, 0.11, 0.16, 0.23, 0.16, "#38bdf8")

    fig.savefig(out, bbox_inches="tight", facecolor=fig.get_facecolor())
    plt.close(fig)
    return out


def build_blue_team_diagram() -> Path:
    out = ROOT / "proyectos" / "02_detector_anomalias_red_arp" / "arquitectura_blue_team.png"
    fig, ax = plt.subplots(figsize=(11.5, 4.4), dpi=170)
    fig.patch.set_facecolor("#090d16")
    ax.set_facecolor("#090d16")
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")

    ax.text(
        0.03,
        0.90,
        "Pipeline Defensivo de Detección en Red Local y Enlace 802.11 (Blue Team)",
        color="#f8fafc",
        fontsize=13,
        fontweight="bold",
    )
    ax.text(
        0.03,
        0.82,
        "Correlación ligera por ventanas de 1 s sobre Capa 2 (ARP), Capa Física/MAC (802.11) y Capa 4 (TCP)",
        color="#94a3b8",
        fontsize=9.5,
    )

    draw_box(ax, 0.03, 0.26, 0.18, 0.42, "Telemetría Lab", "Ventanas Δt = 1 s\nPuertos TCP · ARP\nTramas 802.11 Mgmt", "#38bdf8")

    draw_box(ax, 0.28, 0.56, 0.38, 0.18, "Motor 1 · Entropía de Shannon H(X)", "Detecta dispersión anómala de puertos (H > 3.6 bits)", "#f59e0b")
    draw_box(ax, 0.28, 0.35, 0.38, 0.18, "Motor 2 · Monitor RF 802.11 Deauth", "Alerta ráfagas > 15 fps · Mitigación: 802.11w (PMF)", "#ef4444")
    draw_box(ax, 0.28, 0.14, 0.38, 0.18, "Motor 3 · Integridad ARP Gateway", "Detecta colisión MAC en 192.168.1.1 · Mitigación: DAI", "#a855f7")

    draw_box(ax, 0.74, 0.26, 0.23, 0.42, "Salida SOC", "alertas_soc_lab.json\nSeveridad + Evidencia\nPanel visual PNG", "#22c55e")

    for y_dst, col in [(0.65, "#f59e0b"), (0.44, "#ef4444"), (0.23, "#a855f7")]:
        draw_arrow(ax, 0.21, 0.47, 0.28, y_dst, col)
        draw_arrow(ax, 0.66, y_dst, 0.74, 0.47, col)

    fig.savefig(out, bbox_inches="tight", facecolor=fig.get_facecolor())
    plt.close(fig)
    return out


if __name__ == "__main__":
    p1 = build_sdr_diagram()
    p2 = build_blue_team_diagram()
    print(f"[OK] {p1}")
    print(f"[OK] {p2}")
