# Engineering ADR & Deep-Dive — ArtifactShield `v0.3`

- **Fecha:** `2027-01-01`
- **Estándar normativo:** `Forense PE/ELF · Entropy`
- **Hito:** Escáner local de secretos filtrados + Auditor de JWT/KDF débiles + Guía de remediación

## 1. Fundamento Físico y de Protocolo

Cambiar la extensión de un ejecutable `.exe` a `.pdf` engaña al icono del sistema, pero nunca a los primeros bytes del fichero (`4D 5A` de cabecera DOS/PE frente a `25 50 44 46` de PDF) ni al mapa de entropía por bloques, donde el código comprimido o cifrado roza los 7.95 bits por byte frente a los ~5.0 del texto normal.

## 2. Arquitectura Modular Desplegada (`v0.3`)

- `artifactshield_engine.py` — Primitivas físicas, criptográficas (`HKDF-SHA256`) y de protocolo.
- `montecarlo.py` — Simulación estocástica vectorizada en `NumPy` (250 ensayos/punto).
- `auditor.py` — Fuzzing determinista de bordes + manifiesto firmado `SHA-256`.
- `cli.py` — Interfaz `--simulate`, `--sweep`, `--fuzz` para integración CI/CD.

## 3. Especificación Verificada

1) Detección combinada por entropía de Shannon y patrones de tokens API/claves privadas; 2) Análisis de cabeceras JWT inseguras (alg:none, HS256 débil) y parámetros PBKDF2/Argon2id; 3) Recomendaciones concretas de código seguro.
