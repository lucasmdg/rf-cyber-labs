# 01 — Simulador SDR en Banda Base: Espectro RF, Waterfall y Demodulación FM/FSK

<p align="center">
  <img src="cover.jpg" alt="SDR Lab Workstation" width="800">
</p>

## Objetivo técnico

Comprender desde dentro qué hace la cadena digital de un receptor **SDR (Software Defined Radio)** al sintonizar una porción de espectro donde conviven emisiones analógicas continuas y telemetría digital por paquetes:

1. **Síntesis IQ en banda base (`fs = 240 kHz`)**:
   - Portadora **FM continua** desplazada a `+40 kHz` modulada por una señal compuesta (`400 Hz + 1100 Hz`).
   - Ráfagas intermitentes **2-FSK** (`1200 baudios`, desviación `±3.5 kHz`) en `-55 kHz`, representativas de sensores/balizas ISM.
   - Piso de ruido complejo **AWGN** realista.
2. **Análisis tiempo-frecuencia**:
   - Estimación de Densidad Espectral de Potencia mediante el método de **Welch**.
   - Espectrograma **Waterfall** que permite distinguir visualmente portadoras continuas frente a transmisiones por ráfagas.
3. **Digital Down-Conversion (DDC) y demodulación**:
   - Traslación compleja a `0 Hz` (`iq * exp(-j·2π·fc·t)`), filtrado FIR paso bajo de canal (`14 kHz`) y **discriminador polar en cuadratura** (`arg(z[n] · conj(z[n-1]))`), logrando una correlación de **`0.9996`** con la señal moduladora original.

## Esquema de arquitectura DDC

<p align="center">
  <img src="arquitectura_ddc_sdr.png" alt="Arquitectura DDC SDR" width="800">
</p>

## Salida del laboratorio

<p align="center">
  <img src="sdr_waterfall_analysis.png" alt="SDR Waterfall and FM Demodulation" width="800">
</p>

## Ejecución

```bash
python simulador_sdr_fm.py
```
