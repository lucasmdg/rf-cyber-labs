# MeshSim (`v0.2`) — ETSI EN 300 220 · EU868

<p align="center"><img src="cover.jpg" width="880" alt="MeshSim v0.2"></p>

**Workbench interactivo multi-pestaña en vivo:** [https://lucasmdg.github.io/rf-cyber-labs/apps/meshsim/](https://lucasmdg.github.io/rf-cyber-labs/apps/meshsim/)

## Arquitectura del Paquete (`v0.2`)
- `meshsim_engine.py` — Motor físico, criptográfico (`HKDF-SHA256`) y de protocolo.
- `montecarlo.py` — Barrido paramétrico vectorizado en `NumPy` (250 ensayos/punto).
- `auditor.py` — Suite de fuzzing adversario + reporte firmado `SHA-256`.
- `cli.py` — CLI unificada (`--simulate`, `--sweep`, `--fuzz`).

## Fundamento Técnico
En la banda libre europea EU868 la normativa ETSI limita cada transmisor a ocupar el canal como máximo el 1 % del tiempo (36 segundos por hora): con Spreading Factor alto (SF10-SF12) cada paquete dura cientos de milisegundos en el aire, por lo que retransmitir a ciegas sin priorizar por SNR colapsa toda la red mallada.

## Captura Retina del Workbench (`v0.2`)

<p align="center"><img src="screenshot_v0_2.png" width="840" alt="Workbench MeshSim"></p>

## Uso por Línea de Comandos
```bash
python apps/meshsim/cli.py --simulate
python apps/meshsim/cli.py --sweep
python apps/meshsim/cli.py --fuzz
```
