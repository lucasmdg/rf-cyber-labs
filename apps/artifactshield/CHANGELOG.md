# Changelog — ArtifactShield

## v0.1 (2026-12-19) — MVP Inspector local de archivos: Magic Bytes vs extensión + Mapa de calor de entropía por bloques
- Analizar cualquier archivo en local (Python CLI + FileReader en navegador) identificando firmas mágicas reales (ELF, PE, PDF, ZIP, PNG...), discrepancias de extensión (masquerading) y dibujando la entropía de Shannon por bloques de 256B para localizar regiones cifradas o comprimidas.

## v0.2 (2026-12-25) — Extractor forense de IOCs/Strings + Detector de secciones UPX/Packed + Huellas SHA-256
- 1) Extracción segura sin ejecución de URLs, IPs, rutas y APIs sensibles en binarios; 2) Heurística de empaquetado por saltos de entropía (>7.2 bits/byte); 3) Resumen criptográfico verificable.

## v0.3 (2027-01-01) — Escáner local de secretos filtrados + Auditor de JWT/KDF débiles + Guía de remediación
- 1) Detección combinada por entropía de Shannon y patrones de tokens API/claves privadas; 2) Análisis de cabeceras JWT inseguras (alg:none, HS256 débil) y parámetros PBKDF2/Argon2id; 3) Recomendaciones concretas de código seguro.
