# Changelog — ArtifactShield

## v0.1 (2026-12-19) — MVP Inspector local de archivos: Magic Bytes vs extensión + Mapa de calor de entropía por bloques
- Analizar cualquier archivo en local (Python CLI + FileReader en navegador) identificando firmas mágicas reales (ELF, PE, PDF, ZIP, PNG...), discrepancias de extensión (masquerading) y dibujando la entropía de Shannon por bloques de 256B para localizar regiones cifradas o comprimidas.

## v0.2 (2026-12-25) — Extractor forense de IOCs/Strings + Detector de secciones UPX/Packed + Huellas SHA-256
- 1) Extracción segura sin ejecución de URLs, IPs, rutas y APIs sensibles en binarios; 2) Heurística de empaquetado por saltos de entropía (>7.2 bits/byte); 3) Resumen criptográfico verificable.
