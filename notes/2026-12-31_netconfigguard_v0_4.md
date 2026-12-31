# Engineering ADR & Deep-Dive — NetConfigGuard `v0.4`

- **Fecha:** `2026-12-31`
- **Estándar normativo:** `CIS Cisco IOS Benchmark`
- **Hito:** Detector de Config Drift entre versiones + Scoring CIS Benchmark + Informe firmado SHA-256

## 1. Fundamento Físico y de Protocolo

La tabla ARP de cualquier sistema operativo acepta respuestas gratuitas sin autenticar: si el switch de acceso no cruza las tramas ARP contra la base de datos de concesiones legítimas (DHCP Snooping Binding Table) mediante Dynamic ARP Inspection, basta un paquete Capa 2 para redirigir todo el tráfico de la VLAN.

## 2. Arquitectura Modular Desplegada (`v0.4`)

- `netconfigguard_engine.py` — Primitivas físicas, criptográficas (`HKDF-SHA256`) y de protocolo.
- `montecarlo.py` — Simulación estocástica vectorizada en `NumPy` (250 ensayos/punto).
- `auditor.py` — Fuzzing determinista de bordes + manifiesto firmado `SHA-256`.
- `cli.py` — Interfaz `--simulate`, `--sweep`, `--fuzz` para integración CI/CD.

## 3. Especificación Verificada

1) Comparador diferencial entre dos snapshots running-config para cazar cambios no autorizados; 2) Desglose de puntuación por plano de control, gestión y datos; 3) Exportación JSON firmada con SHA-256.
