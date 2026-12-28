# Nota Técnica — SubGhzDecoder `v0.1`: Decodificador de trenes de pulsos OOK/Manchester + Comparador interactivo Código Fijo vs Rolling Code

**Fecha:** 2026-12-28 · **Área:** Seguridad RF Sub-GHz (433.92 / 868 MHz), OOK/Manchester & Rolling Codes

## Fundamento físico / criptográfico / de protocolo

En un mando OOK de 24 bits con PWM/Manchester fijo, capturar un solo pulso de 350 microsegundos basta para clonar la apertura, mientras que un Rolling Code cifra un contador sincronizado de 16 bits junto al número de serie: el receptor solo acepta códigos dentro de una ventana futura (ej. +256 pulsaciones) e invalida para siempre cualquier trama anterior.

## Qué se ha implementado en `v0.1`

1) Reconstructor de tiempos de pulso (µs) y decodificación Manchester/PWM sobre capturas simuladas de 433.92 MHz; 2) Simulador visual de ventana deslizante anti-replay de 16 bits; 3) Demostración defensiva de por qué fallan los contadores desincronizados o ataques tipo RollJam y cómo mitigarlos con Challenge-Response bidireccional.

- **Simulador Web Zero-Upload:** [https://lucasmdg.github.io/rf-cyber-labs/apps/subghzdecoder/](https://lucasmdg.github.io/rf-cyber-labs/apps/subghzdecoder/)
- **Código fuente:** [`apps/subghzdecoder`](../apps/subghzdecoder)
