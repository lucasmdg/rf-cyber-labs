"""
SignalCraft v0.1 — Motor de Módem por Paquetes AFSK (Audio Frequency-Shift Keying) con CRC-16-CCITT
Autor: Lucas Méndez Díez (@lucasmdg)

Características de la v0.1:
- Empaquetado binario inspirado en enlaces de radio digital / APRS ligero:
  [PREÁMBULO 0xAA, 0xAA] + [SYNC 0x7E] + [LEN 1B] + [PAYLOAD UTF-8] + [CRC-16-CCITT 2B]
- Modulación BFSK/AFSK de fase continua (CPFSK) en banda de audio (Mark = 1200 Hz, Space = 2200 Hz)
  compatible con Web Audio, cables de audio a transceptores VHF/UHF o transmisión acústica.
- Demodulador digital basado en energía por ventana (algoritmo de Goertzel por símbolo) resistente a ruido AWGN.
- Exportación opcional a archivo .wav estándar para pruebas reales entre dispositivos.
"""

from __future__ import annotations

from pathlib import Path
import math
import wave
import numpy as np

PREAMBLE = bytes([0xAA, 0xAA, 0x7E])
MARK_HZ = 1200.0   # Bit 1
SPACE_HZ = 2200.0  # Bit 0


def crc16_ccitt(data: bytes, poly: int = 0x1021, init: int = 0xFFFF) -> int:
    crc = init
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ poly) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
    return crc


def build_frame(text: str) -> bytes:
    payload = text.encode("utf-8")
    if len(payload) > 240:
        raise ValueError("El payload supera los 240 bytes permitidos en v0.1")
    header_and_body = bytes([len(payload)]) + payload
    crc = crc16_ccitt(header_and_body)
    return PREAMBLE + header_and_body + crc.to_bytes(2, "big")


def bytes_to_bits(frame: bytes) -> list[int]:
    bits: list[int] = []
    for byte in frame:
        for shift in range(7, -1, -1):
            bits.append((byte >> shift) & 1)
    return bits


def bits_to_bytes(bits: list[int]) -> bytes:
    out = bytearray()
    for idx in range(0, len(bits) - 7, 8):
        val = 0
        for b in bits[idx : idx + 8]:
            val = (val << 1) | (b & 1)
        out.append(val)
    return bytes(out)


def modulate_afsk(frame: bytes, fs: int = 24_000, baud: int = 300) -> np.ndarray:
    bits = bytes_to_bits(frame)
    sps = fs // baud
    freqs = np.array([MARK_HZ if b == 1 else SPACE_HZ for b in bits], dtype=float)
    inst_freq = np.repeat(freqs, sps)
    # Fase continua (CPFSK) para evitar clics y espurios espectrales entre símbolos
    phase = 2.0 * np.pi * np.cumsum(inst_freq) / fs
    return 0.8 * np.sin(phase)


def goertzel_power(samples: np.ndarray, target_hz: float, fs: int) -> float:
    n = len(samples)
    k = int(0.5 + (n * target_hz) / fs)
    omega = (2.0 * math.pi * k) / n
    coeff = 2.0 * math.cos(omega)
    s_prev = 0.0
    s_prev2 = 0.0
    for x in samples:
        s = float(x) + coeff * s_prev - s_prev2
        s_prev2 = s_prev
        s_prev = s
    return s_prev2 * s_prev2 + s_prev * s_prev - coeff * s_prev * s_prev2


def demodulate_afsk(audio: np.ndarray, fs: int = 24_000, baud: int = 300) -> tuple[str, bool, int]:
    sps = fs // baud
    num_bits = len(audio) // sps
    bits: list[int] = []
    for i in range(num_bits):
        chunk = audio[i * sps : (i + 1) * sps]
        p_mark = goertzel_power(chunk, MARK_HZ, fs)
        p_space = goertzel_power(chunk, SPACE_HZ, fs)
        bits.append(1 if p_mark >= p_space else 0)

    raw = bits_to_bytes(bits)
    sync_idx = raw.find(PREAMBLE)
    if sync_idx == -1 or sync_idx + 4 > len(raw):
        return "", False, 0

    length = raw[sync_idx + 3]
    end_payload = sync_idx + 4 + length
    if end_payload + 2 > len(raw):
        return "", False, 0

    header_and_body = raw[sync_idx + 3 : end_payload]
    rx_crc = int.from_bytes(raw[end_payload : end_payload + 2], "big")
    calc_crc = crc16_ccitt(header_and_body)
    valid = rx_crc == calc_crc
    text = raw[sync_idx + 4 : end_payload].decode("utf-8", errors="replace")
    return text, valid, rx_crc


def save_wav(path: Path, audio: np.ndarray, fs: int = 24_000) -> None:
    pcm = np.clip(audio * 32767.0, -32768, 32767).astype(np.int16)
    with wave.open(str(path), "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(fs)
        wf.writeframes(pcm.tobytes())


def main() -> None:
    out_dir = Path(__file__).resolve().parent
    sample_msg = "CQ DE LUCASMDG :: SignalCraft v0.1 CRC16 OK"
    frame = build_frame(sample_msg)
    audio = modulate_afsk(frame)

    # Canal con ruido térmico moderado
    rng = np.random.default_rng(19)
    noisy = audio + 0.18 * rng.standard_normal(len(audio))

    wav_path = out_dir / "demo_packet_afsk.wav"
    save_wav(wav_path, audio)
    decoded, valid, crc_val = demodulate_afsk(noisy)

    print(f"[TX] Trama ({len(frame)} B): {frame.hex(' ').upper()}")
    print(f"[RX] Mensaje decodificado : {decoded!r}")
    print(f"[RX] Integridad CRC-16    : {'VALIDO' if valid else 'ERROR'} (0x{crc_val:04X})")
    print(f"[OK] Audio AFSK exportado : {wav_path}")


if __name__ == "__main__":
    main()
