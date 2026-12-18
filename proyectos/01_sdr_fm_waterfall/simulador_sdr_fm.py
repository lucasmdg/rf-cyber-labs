"""
Proyecto 01 — Simulador de Espectro RF, Waterfall tipo RTL-SDR y Demodulación FM/FSK
Autor: Laboratorio de aprendizaje (Ciclo Formativo - Teleco / Redes / Ciberseguridad)

Qué hace este script:
1. Genera una captura IQ en banda base (fs = 240 kHz) con:
   - Una portadora modulada en FM en +40 kHz (tono compuesto de voz/telemetría).
   - Ráfagas digitales 2-FSK en -55 kHz (simulando un sensor/baliza de telemetría RF).
   - Piso de ruido térmico AWGN realista.
2. Calcula la Densidad Espectral de Potencia (PSD de Welch) y el espectrograma Waterfall.
3. Aplica un filtro paso bajo tras trasladar en frecuencia la emisora FM (+40 kHz -> 0 Hz)
   y demodula la señal con un discriminador de fase en cuadratura.
4. Exporta un panel visual oscuro estilo receptor SDR listo para adjuntar en LinkedIn.
"""

from __future__ import annotations

from pathlib import Path
import numpy as np
from scipy import signal
import matplotlib.pyplot as plt

OUT_DIR = Path(__file__).resolve().parent
IMG_PATH = OUT_DIR / "sdr_waterfall_analysis.png"


def generate_iq_capture(fs: float = 240_000.0, duration: float = 0.35) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    rng = np.random.default_rng(42)
    t = np.arange(0, duration, 1.0 / fs)

    # 1) Señal moduladora de audio/telemetría para la portadora FM en +40 kHz
    msg = (
        0.65 * np.sin(2 * np.pi * 400.0 * t)
        + 0.35 * np.sin(2 * np.pi * 1_100.0 * t)
    )
    kf = 6_500.0  # Desviación de frecuencia (Hz)
    phase_fm = 2 * np.pi * 40_000.0 * t + 2 * np.pi * kf * np.cumsum(msg) / fs
    iq_fm = 1.0 * np.exp(1j * phase_fm)

    # 2) Ráfagas digitales 2-FSK en -55 kHz (paquetes intermitentes tipo IoT/ISM)
    baud_rate = 1_200
    samples_per_sym = int(fs // baud_rate)
    num_syms = int(np.ceil(len(t) / samples_per_sym))
    bits = rng.integers(0, 2, size=num_syms) * 2 - 1  # -1 o +1
    fsk_dev = 3_500.0
    fsk_inst_freq = -55_000.0 + np.repeat(bits, samples_per_sym)[: len(t)] * fsk_dev

    # Máscara de ráfagas (3 paquetes transmitidos en distintos instantes)
    burst_mask = (
        ((t >= 0.04) & (t <= 0.11))
        | ((t >= 0.16) & (t <= 0.22))
        | ((t >= 0.27) & (t <= 0.33))
    ).astype(float)
    phase_fsk = 2 * np.pi * np.cumsum(fsk_inst_freq) / fs
    iq_fsk = 0.55 * burst_mask * np.exp(1j * phase_fsk)

    # 3) Piso de ruido térmico AWGN complejo
    noise_sigma = 0.14
    noise = noise_sigma * (rng.standard_normal(len(t)) + 1j * rng.standard_normal(len(t))) / np.sqrt(2)

    iq_total = iq_fm + iq_fsk + noise
    return t, msg, iq_total


def demodulate_fm_channel(iq: np.ndarray, t: np.ndarray, fs: float, center_hz: float) -> np.ndarray:
    # Traslación en frecuencia (DDC - Digital Down-Conversion) a banda base
    shifted = iq * np.exp(-1j * 2 * np.pi * center_hz * t)

    # Filtro FIR paso bajo de canal (corte a 14 kHz)
    taps = signal.firwin(129, cutoff=14_000.0, fs=fs)
    filtered = signal.lfilter(taps, 1.0, shifted)

    # Discriminador polar en cuadratura: arg(z[n] * conj(z[n-1]))
    demod = np.angle(filtered[1:] * np.conj(filtered[:-1])) * (fs / (2 * np.pi * 6_500.0))
    demod = np.concatenate([[demod[0]], demod])

    # Suavizado de audio (filtro de de-énfasis / audio LPF a 3 kHz)
    audio_taps = signal.firwin(101, cutoff=3_000.0, fs=fs)
    audio = signal.lfilter(audio_taps, 1.0, demod)
    return audio


def render_dashboard(t: np.ndarray, msg: np.ndarray, iq: np.ndarray, demod: np.ndarray, fs: float) -> None:
    plt.style.use("dark_background")
    fig = plt.figure(figsize=(11.5, 8.2), dpi=160)
    fig.patch.set_facecolor("#0b1120")
    gs = fig.add_gridspec(3, 1, height_ratios=[1.05, 1.35, 0.95], hspace=0.40)

    # Panel 1: Espectro PSD (Welch)
    ax_psd = fig.add_subplot(gs[0])
    ax_psd.set_facecolor("#111827")
    freqs, psd = signal.welch(iq, fs=fs, nperseg=1024, return_onesided=False)
    order = np.argsort(freqs)
    freqs_khz = freqs[order] / 1e3
    psd_db = 10 * np.log10(psd[order] + 1e-15)

    ax_psd.plot(freqs_khz, psd_db, color="#38bdf8", lw=1.4, label="PSD Banda Base IQ")
    ax_psd.fill_between(freqs_khz, psd_db, psd_db.min() - 5, color="#38bdf8", alpha=0.14)
    ax_psd.axvline(40, color="#22c55e", ls="--", lw=1.1, label="Canal FM (+40 kHz)")
    ax_psd.axvline(-55, color="#f59e0b", ls="--", lw=1.1, label="Ráfagas 2-FSK (-55 kHz)")
    ax_psd.set_title("Simulador SDR en Python — Espectro RF, Waterfall y Demodulación FM", fontsize=13, fontweight="bold", pad=10)
    ax_psd.set_ylabel("Potencia (dB/Hz)")
    ax_psd.set_xlim(-120, 120)
    ax_psd.grid(True, alpha=0.18)
    ax_psd.legend(loc="upper right", frameon=True, facecolor="#1e293b", fontsize=8.5)

    # Panel 2: Waterfall (Espectrograma tiempo-frecuencia)
    ax_wf = fig.add_subplot(gs[1])
    ax_wf.set_facecolor("#111827")
    f_spec, t_spec, sxx = signal.spectrogram(
        iq, fs=fs, nperseg=512, noverlap=384, return_onesided=False, mode="psd"
    )
    f_order = np.argsort(f_spec)
    sxx_db = 10 * np.log10(sxx[f_order, :] + 1e-15)
    im = ax_wf.pcolormesh(
        f_spec[f_order] / 1e3,
        t_spec * 1e3,
        sxx_db.T,
        shading="auto",
        cmap="turbo",
    )
    ax_wf.set_title("Cascada Espectral (Waterfall) — Emisora continua vs. paquetes FSK por ráfagas", fontsize=11, fontweight="bold")
    ax_wf.set_xlabel("Frecuencia relativa a portadora central (kHz)")
    ax_wf.set_ylabel("Tiempo (ms)")
    ax_wf.set_xlim(-120, 120)
    cbar = fig.colorbar(im, ax=ax_wf, pad=0.015)
    cbar.set_label("dB", fontsize=8.5)

    # Panel 3: Comparación Señal Original vs Demodulada FM
    ax_dem = fig.add_subplot(gs[2])
    ax_dem.set_facecolor("#111827")
    # Ventana de 15 ms una vez estabilizados los filtros FIR
    mask = (t >= 0.05) & (t <= 0.065)
    t_ms = t[mask] * 1e3
    ax_dem.plot(t_ms, msg[mask], color="#94a3b8", lw=1.6, ls="--", label="Señal original transmitida")
    ax_dem.plot(t_ms, demod[mask], color="#22c55e", lw=1.8, label="Señal recuperada (DDC + Discriminador IQ)")
    ax_dem.set_title("Demodulación FM en Banda Base (Recuperación de fase en cuadratura)", fontsize=11, fontweight="bold")
    ax_dem.set_xlabel("Tiempo (ms)")
    ax_dem.set_ylabel("Amplitud")
    ax_dem.grid(True, alpha=0.18)
    ax_dem.legend(loc="upper right", frameon=True, facecolor="#1e293b", fontsize=8.5)

    fig.savefig(IMG_PATH, bbox_inches="tight", facecolor=fig.get_facecolor())
    plt.close(fig)


def main() -> None:
    fs = 240_000.0
    t, msg, iq = generate_iq_capture(fs=fs)
    demod = demodulate_fm_channel(iq, t, fs=fs, center_hz=40_000.0)
    render_dashboard(t, msg, iq, demod, fs=fs)

    # Calcular correlación tras compensar retardo de grupo de los dos FIR
    delay = (129 - 1) // 2 + (101 - 1) // 2
    corr = np.corrcoef(msg[2000:-delay], demod[2000 + delay :])[0, 1]
    print(f"[OK] Gráfica SDR exportada en: {IMG_PATH}")
    print(f"[OK] Fidelidad de demodulación FM (correlación): {corr:.4f}")


if __name__ == "__main__":
    main()
