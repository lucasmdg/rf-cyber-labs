# ArtifactShield (`v0.1`)

<p align="center"><img src="cover.png" width="820" alt="ArtifactShield v0.1"></p>

**Web App en vivo:** [https://lucasmdg.github.io/rf-cyber-labs/apps/artifactshield/](https://lucasmdg.github.io/rf-cyber-labs/apps/artifactshield/)

## Qué aporta la versión `v0.1`
**MVP Inspector local de archivos: Magic Bytes vs extensión + Mapa de calor de entropía por bloques** — Analizar cualquier archivo en local (Python CLI + FileReader en navegador) identificando firmas mágicas reales (ELF, PE, PDF, ZIP, PNG...), discrepancias de extensión (masquerading) y dibujando la entropía de Shannon por bloques de 256B para localizar regiones cifradas o comprimidas.

## Ejecución rápida
```bash
python apps/artifactshield/artifactshield_engine.py
```
