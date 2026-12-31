# PacketLens (`v0.4`) — MITRE ATT&CK T1071/T1048

<p align="center"><img src="cover.jpg" width="880" alt="PacketLens v0.4"></p>

**Workbench interactivo multi-pestaña en vivo:** [https://lucasmdg.github.io/rf-cyber-labs/apps/packetlens/](https://lucasmdg.github.io/rf-cyber-labs/apps/packetlens/)

## Arquitectura del Paquete (`v0.4`)
- `packetlens_engine.py` — Motor físico, criptográfico (`HKDF-SHA256`) y de protocolo.
- `montecarlo.py` — Barrido paramétrico vectorizado en `NumPy` (250 ensayos/punto).
- `auditor.py` — Suite de fuzzing adversario + reporte firmado `SHA-256`.
- `cli.py` — CLI unificada (`--simulate`, `--sweep`, `--fuzz`).

## Fundamento Técnico
Los dominios humanos normales (api.ejemplo.es) rondan los 2.5-3.1 bits de entropía de Shannon, mientras que codificar datos robados en Base32/Hex dentro de subdominios dispara la entropía por encima de 4.2 bits y genera intervalos periódicos que resaltan como un pico limpio al aplicar una FFT sobre los tiempos entre paquetes.

## Captura Retina del Workbench (`v0.4`)

<p align="center"><img src="screenshot_v0_4.png" width="840" alt="Workbench PacketLens"></p>

## Uso por Línea de Comandos
```bash
python apps/packetlens/cli.py --simulate
python apps/packetlens/cli.py --sweep
python apps/packetlens/cli.py --fuzz
```
