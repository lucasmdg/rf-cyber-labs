# SignalCraft (`v0.2`)

<p align="center"><img src="cover.png" width="820" alt="SignalCraft v0.2"></p>

**Web App en vivo:** [https://lucasmdg.github.io/rf-cyber-labs/apps/signalcraft/](https://lucasmdg.github.io/rf-cyber-labs/apps/signalcraft/)

## Qué aporta la versión `v0.2`
**Receptor acústico en vivo por micrófono (WebRTC) + espectrograma FFT** — Añadir captura de micrófono en tiempo real en la Web App con FFT/espectrograma Canvas, detector Goertzel deslizante en JS para decodificar tramas emitidas desde otro dispositivo por aire, y sincronización de bit en Python ante desfase de muestreo.

## Ejecución rápida
```bash
python apps/signalcraft/signalcraft_engine.py
```
