# EchoRadar (`v0.1`)

<p align="center"><img src="cover.jpg" width="860" alt="EchoRadar v0.1 Hero"></p>

**Probar Web App interactiva en directo:** [https://lucasmdg.github.io/rf-cyber-labs/apps/echoradar/](https://lucasmdg.github.io/rf-cyber-labs/apps/echoradar/)

## Novedades de `v0.1` — MVP Generador de chirps lineales FMCW (16–20 kHz) + Compresión de pulso + Pantalla Radar PPI
1) Síntesis de barridos en frecuencia (chirps FMCW) con ventana Hann en Python y Web Audio; 2) Compresión de pulso por correlación cruzada para estimar distancia en centímetros a múltiples ecos; 3) Pantalla radar circular PPI e histograma rango-amplitud en Canvas.

## Captura real de la interfaz (`v0.1`)

<p align="center"><img src="screenshot_v0_1.png" width="820" alt="Captura UI EchoRadar v0.1"></p>

## Ejecución del motor en Python
```bash
python apps/echoradar/echoradar_engine.py
```
