# Engineering ADR & Deep-Dive — PacketLens `v0.4`

- **Fecha:** `2026-12-31`
- **Estándar normativo:** `MITRE ATT&CK T1071/T1048`
- **Hito:** Extractor automático de IOCs + Cadena de custodia SHA-256 + Detector de ARP/DHCP anómalo

## 1. Fundamento Físico y de Protocolo

Los dominios humanos normales (api.ejemplo.es) rondan los 2.5-3.1 bits de entropía de Shannon, mientras que codificar datos robados en Base32/Hex dentro de subdominios dispara la entropía por encima de 4.2 bits y genera intervalos periódicos que resaltan como un pico limpio al aplicar una FFT sobre los tiempos entre paquetes.

## 2. Arquitectura Modular Desplegada (`v0.4`)

- `packetlens_engine.py` — Primitivas físicas, criptográficas (`HKDF-SHA256`) y de protocolo.
- `montecarlo.py` — Simulación estocástica vectorizada en `NumPy` (250 ensayos/punto).
- `auditor.py` — Fuzzing determinista de bordes + manifiesto firmado `SHA-256`.
- `cli.py` — Interfaz `--simulate`, `--sweep`, `--fuzz` para integración CI/CD.

## 3. Especificación Verificada

1) Extracción limpia y deduplicada de IPs, dominios y puertos sospechosos; 2) Detección de respuestas DHCP/ARP suplantadas; 3) Exportación de paquete forense verificable con hash SHA-256.
