# EchoRadar (`v0.2`) — FMCW Chirp · CFAR Radar

<p align="center"><img src="cover.jpg" width="880" alt="EchoRadar v0.2"></p>

**Workbench interactivo multi-pestaña en vivo:** [https://lucasmdg.github.io/rf-cyber-labs/apps/echoradar/](https://lucasmdg.github.io/rf-cyber-labs/apps/echoradar/)

## Arquitectura del Paquete (`v0.2`)
- `echoradar_engine.py` — Motor físico, criptográfico (`HKDF-SHA256`) y de protocolo.
- `montecarlo.py` — Barrido paramétrico vectorizado en `NumPy` (250 ensayos/punto).
- `auditor.py` — Suite de fuzzing adversario + reporte firmado `SHA-256`.
- `cli.py` — CLI unificada (`--simulate`, `--sweep`, `--fuzz`).

## Fundamento Técnico
Emitiendo un barrido lineal de frecuencia (chirp FMCW de 16 a 20 kHz en 40 ms) y multiplicando el eco recibido por la señal transmitida, el retardo acústico de ida y vuelta se transforma directamente en una frecuencia de batido proporcional a la distancia, ganando más de 20 dB de relación señal-ruido frente a un pulso simple.

## Captura Retina del Workbench (`v0.2`)

<p align="center"><img src="screenshot_v0_2.png" width="840" alt="Workbench EchoRadar"></p>

## Uso por Línea de Comandos
```bash
python apps/echoradar/cli.py --simulate
python apps/echoradar/cli.py --sweep
python apps/echoradar/cli.py --fuzz
```
