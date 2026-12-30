# SignalCraft (`v0.4`)

<p align="center"><img src="cover.jpg" width="860" alt="SignalCraft v0.4"></p>

**Simulador interactivo en directo:** [https://lucasmdg.github.io/rf-cyber-labs/apps/signalcraft/](https://lucasmdg.github.io/rf-cyber-labs/apps/signalcraft/)

## Fundamento Técnico
En enlaces de radio sin canal de retorno no puedes pedir retransmisión: al añadir 3 bits de paridad cruzada por cada 4 bits de datos con Hamming(7,4) y mezclar su orden con un interleaver matricial, una ráfaga de interferencia se reparte entre distintos bloques y el síndrome binario corrige cada bit invertido al vuelo.

## Novedades `v0.4` — Tramas AX.25 / APRS reales (NRZI + Bit-Stuffing HDLC) + Decodificador de balizas GPS
1) Codificación diferencial NRZI y bit-stuffing HDLC tras cinco unos seguidos; 2) Parser de coordenadas y telemetría APRS estándar; 3) Síntesis de audio Bell 202 lista para probar con receptores VHF.

## Captura Real (`v0.4`)

<p align="center"><img src="screenshot_v0_4.png" width="820" alt="UI SignalCraft"></p>
