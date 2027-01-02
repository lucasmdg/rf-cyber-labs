# Changelog — EchoRadar

## v0.1 (2026-12-22) — MVP Generador de chirps lineales FMCW (16–20 kHz) + Compresión de pulso + Pantalla Radar PPI
- 1) Síntesis de barridos en frecuencia (chirps FMCW) con ventana Hann en Python y Web Audio; 2) Compresión de pulso por correlación cruzada para estimar distancia en centímetros a múltiples ecos; 3) Pantalla radar circular PPI e histograma rango-amplitud en Canvas.

## v0.2 (2027-01-02) — Estimador de velocidad por desplazamiento Doppler + Cancelador de clutter estático (MTI)
- 1) Filtrado Moving Target Indication (MTI) restando barridos consecutivos para anular ecos fijos de muebles/paredes; 2) Mapa Rango-Doppler 2D para medir velocidad radial de objetos en movimiento; 3) Calibración por temperatura ambiente de la velocidad del sonido.
