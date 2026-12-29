# Nota Técnica — HoneyPortStudio `v0.1`: Diseñador de topología Deception por VLANs + Emulador de banners señuelo + Clasificador de escaneos internos

**Fecha:** 2026-12-29 · **Área:** Active Cyber Defense, Deception Engineering, Canary Tokens & SOC Triage

## Fundamento físico / criptográfico / de protocolo

Ningún usuario ni servicio legítimo tiene motivo para tocar una IP o puerto señuelo no anunciado en DNS (como un falso Redis 6379 o SMB 445 interno): el simple envío de un paquete TCP SYN revela al instante reconocimiento o movimiento lateral dentro de la red antes de que el atacante toque servidores críticos.

## Qué se ha implementado en `v0.1`

1) Simulador de despliegue estratégico de señuelos (SSH, SMB, RDP, Redis, Modbus OT) por subred con cálculo de tiempo medio de detección (MTTD); 2) Clasificador de huella del escáner (barrido horizontal vs vertical); 3) Generador de alertas SOC enriquecidas sin riesgo de pivote.

- **Simulador Web Zero-Upload:** [https://lucasmdg.github.io/rf-cyber-labs/apps/honeyportstudio/](https://lucasmdg.github.io/rf-cyber-labs/apps/honeyportstudio/)
- **Código fuente:** [`apps/honeyportstudio`](../apps/honeyportstudio)
