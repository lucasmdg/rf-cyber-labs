# Changelog — SignalCraft

## v0.2 (2026-12-20) — Receptor acústico en vivo por micrófono (WebRTC) + espectrograma FFT
- Añadir captura de micrófono en tiempo real en la Web App con FFT/espectrograma Canvas, detector Goertzel deslizante en JS para decodificar tramas emitidas desde otro dispositivo por aire, y sincronización de bit en Python ante desfase de muestreo.

## v0.3 (2026-12-23) — FEC Hamming(7,4) + Interleaver anti-ráfagas + Comparador visual BER en tiempo real
- 1) Implementar corrección hacia adelante Hamming(7,4) capaz de curar bits dañados sin retransmitir; 2) Añadir entrelazador matricial (interleaver) contra ráfagas de ruido; 3) Añadir gráfica comparativa BER con y sin FEC en la Web App.

## v0.4 (2026-12-30) — Tramas AX.25 / APRS reales (NRZI + Bit-Stuffing HDLC) + Decodificador de balizas GPS
- 1) Codificación diferencial NRZI y bit-stuffing HDLC tras cinco unos seguidos; 2) Parser de coordenadas y telemetría APRS estándar; 3) Síntesis de audio Bell 202 lista para probar con receptores VHF.
