# Nota Técnica — SignalCraft `v0.4`: Tramas AX.25 / APRS reales (NRZI + Bit-Stuffing HDLC) + Decodificador de balizas GPS

**Fecha:** 2026-12-30 · **Área:** Radiofrecuencia, DSP & Protocolos Binarios

## Fundamento físico / criptográfico / de protocolo

En enlaces de radio sin canal de retorno no puedes pedir retransmisión: al añadir 3 bits de paridad cruzada por cada 4 bits de datos con Hamming(7,4) y mezclar su orden con un interleaver matricial, una ráfaga de interferencia se reparte entre distintos bloques y el síndrome binario corrige cada bit invertido al vuelo.

## Qué se ha implementado en `v0.4`

1) Codificación diferencial NRZI y bit-stuffing HDLC tras cinco unos seguidos; 2) Parser de coordenadas y telemetría APRS estándar; 3) Síntesis de audio Bell 202 lista para probar con receptores VHF.

- **Simulador Web Zero-Upload:** [https://lucasmdg.github.io/rf-cyber-labs/apps/signalcraft/](https://lucasmdg.github.io/rf-cyber-labs/apps/signalcraft/)
- **Código fuente:** [`apps/signalcraft`](../apps/signalcraft)
