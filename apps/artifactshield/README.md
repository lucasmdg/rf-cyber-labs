# ArtifactShield (`v0.3`) — Forense PE/ELF · Entropy

<p align="center"><img src="cover.jpg" width="880" alt="ArtifactShield v0.3"></p>

**Workbench interactivo multi-pestaña en vivo:** [https://lucasmdg.github.io/rf-cyber-labs/apps/artifactshield/](https://lucasmdg.github.io/rf-cyber-labs/apps/artifactshield/)

## Arquitectura del Paquete (`v0.3`)
- `artifactshield_engine.py` — Motor físico, criptográfico (`HKDF-SHA256`) y de protocolo.
- `montecarlo.py` — Barrido paramétrico vectorizado en `NumPy` (250 ensayos/punto).
- `auditor.py` — Suite de fuzzing adversario + reporte firmado `SHA-256`.
- `cli.py` — CLI unificada (`--simulate`, `--sweep`, `--fuzz`).

## Fundamento Técnico
Cambiar la extensión de un ejecutable `.exe` a `.pdf` engaña al icono del sistema, pero nunca a los primeros bytes del fichero (`4D 5A` de cabecera DOS/PE frente a `25 50 44 46` de PDF) ni al mapa de entropía por bloques, donde el código comprimido o cifrado roza los 7.95 bits por byte frente a los ~5.0 del texto normal.

## Captura Retina del Workbench (`v0.3`)

<p align="center"><img src="screenshot_v0_3.png" width="840" alt="Workbench ArtifactShield"></p>

## Uso por Línea de Comandos
```bash
python apps/artifactshield/cli.py --simulate
python apps/artifactshield/cli.py --sweep
python apps/artifactshield/cli.py --fuzz
```
