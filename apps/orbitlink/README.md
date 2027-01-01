# OrbitLink (`v0.4`) — ITU-R P.526 · Friis/LEO

<p align="center"><img src="cover.jpg" width="880" alt="OrbitLink v0.4"></p>

**Workbench interactivo multi-pestaña en vivo:** [https://lucasmdg.github.io/rf-cyber-labs/apps/orbitlink/](https://lucasmdg.github.io/rf-cyber-labs/apps/orbitlink/)

## Arquitectura del Paquete (`v0.4`)
- `orbitlink_engine.py` — Motor físico, criptográfico (`HKDF-SHA256`) y de protocolo.
- `montecarlo.py` — Barrido paramétrico vectorizado en `NumPy` (250 ensayos/punto).
- `auditor.py` — Suite de fuzzing adversario + reporte firmado `SHA-256`.
- `cli.py` — CLI unificada (`--simulate`, `--sweep`, `--fuzz`).

## Fundamento Técnico
Las ondas de radio no viajan como un puntero láser infinito sino ocupando un volumen elipsoidal (zonas de Fresnel): si un edificio o colina invade más del 40 % del radio de la primera zona de Fresnel —aunque las antenas se vean entre sí—, las reflexiones desfasadas cancelan parcialmente la señal directa por difracción Knife-Edge.

## Captura Retina del Workbench (`v0.4`)

<p align="center"><img src="screenshot_v0_4.png" width="840" alt="Workbench OrbitLink"></p>

## Uso por Línea de Comandos
```bash
python apps/orbitlink/cli.py --simulate
python apps/orbitlink/cli.py --sweep
python apps/orbitlink/cli.py --fuzz
```
