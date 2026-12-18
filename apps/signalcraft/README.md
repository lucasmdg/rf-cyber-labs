# SignalCraft — Audio / RF Packet Modem Studio (`v0.1`)

<p align="center">
  <img src="cover.jpg" alt="SignalCraft AFSK Packet Modem" width="820">
</p>

**Aplicación interactiva en vivo:** [https://lucasmdg.github.io/rf-cyber-labs/apps/signalcraft/](https://lucasmdg.github.io/rf-cyber-labs/apps/signalcraft/)

## Qué es SignalCraft

**SignalCraft** es una aplicación web y motor en Python para experimentar con **transmisión digital de datos por paquetes sobre audio y enlaces de radio (AFSK)**, siguiendo principios similares a APRS / AX.25 simplificado.

### Qué incluye la versión `v0.1` (MVP funcional)
- **Entramado binario completo:** Preámbulo de sincronización (`0xAA 0xAA`), bandera de inicio (`0x7E`), longitud de carga útil, payload UTF-8 y suma de verificación **`CRC-16-CCITT` (`0x1021`)**.
- **Modulador CPFSK (Continuous-Phase FSK):** Tonos `1200 Hz` (*Mark*) y `2200 Hz` (*Space*) con continuidad de fase entre símbolos para evitar clics y ensanchamiento espectral, tanto en Python (`.wav`) como en tiempo real en el navegador con **Web Audio API**.
- **Demodulador Goertzel + Verificación de integridad:** Decodificación por energía de símbolo bajo ruido térmico AWGN y rechazo inmediato de tramas alteradas al fallar el CRC-16.

## Roadmap de evolución (`Build in Public`)

- [x] **`v0.1`** — Empaquetado binario, CRC-16-CCITT, modulador CPFSK Web Audio + CLI Python y pruebas de corrupción de canal.
- [ ] **`v0.2`** — Receptor acústico en vivo mediante micrófono (`WebRTC / getUserMedia`) con sincronización automática de trama por aire.
- [ ] **`v0.3`** — Codificación de canal con corrección de errores **Hamming(7,4) FEC** para recuperar paquetes dañados sin retransmisión.
- [ ] **`v0.4`** — Modo de carga útil autenticada y cifrada con protección anti-replay por número de secuencia.

## Uso desde terminal

```bash
python apps/signalcraft/signalcraft_modem.py
```
