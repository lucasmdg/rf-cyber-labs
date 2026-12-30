# Nota Técnica — TempestLab `v0.1`: Espectro de armónicos de onda trapezoidal (Fourier) + Calculadora de efectividad de blindaje (Schelkunoff) en dB

**Fecha:** 2026-12-30 · **Área:** Compatibilidad Electromagnética (EMC), Emisiones Radiadas & Apantallamiento RF

## Fundamento físico / criptográfico / de protocolo

Por la serie de Fourier, una onda cuadrada de reloj con tiempo de subida tr de 1 nanosegundo concentra energía significativa hasta f = 1/(pi·tr) ≈ 318 MHz: cualquier cable sin retorno de masa limpio actúa como antena monopolo involuntaria, salvo que se filtre y se aplique apantallamiento conductivo (reflexión + absorción por efecto pelicular).

## Qué se ha implementado en `v0.1`

1) Cálculo espectral en dBµV/m de armónicos pares e impares según frecuencia de reloj y rise-time (ns); 2) Simulador de apantallamiento en cobre, aluminio y mu-metal (pérdidas por reflexión, absorción por skin-depth y penalización por ranuras de ventilación); 3) Comparativa frente a límites CISPR Class B.

- **Simulador Web Zero-Upload:** [https://lucasmdg.github.io/rf-cyber-labs/apps/tempestlab/](https://lucasmdg.github.io/rf-cyber-labs/apps/tempestlab/)
- **Código fuente:** [`apps/tempestlab`](../apps/tempestlab)
