# Changelog — OrbitLink

## v0.1 (2026-12-19) — MVP Calculadora interactiva de radioenlace LoRa/UHF + visualizador de elipse de Fresnel
- Calcular presupuesto completo de enlace (EIRP, pérdidas de espacio libre Friis, sensibilidad LoRa SF7-SF12, margen de desvanecimiento y bitrate útil) dibujando en Canvas el perfil entre dos estaciones y el despejamiento del 60% de la primera zona de Fresnel.

## v0.2 (2026-12-22) — Pérdidas por difracción en filo de cuchillo (Knife-Edge) con obstáculos editables
- Permitir colocar obstáculos y curvatura terrestre (k=4/3) en el perfil del enlace, calculando el parámetro v de Fresnel-Kirchhoff y la atenuación adicional por difracción en dB.

## v0.3 (2026-12-24) — Simulador de pases satelitales LEO (NOAA/ISS) + Curva Doppler SDR + Atenuación por lluvia
- 1) Cálculo de elevación y distancia slant-range en pases orbitales LEO (137/437 MHz); 2) Gráfica de desplazamiento Doppler instantáneo (±kHz) para corrección SDR; 3) Margen adicional por lluvia y gases.

## v0.4 (2027-01-01) — Dimensionador físico de antenas (Dipolo, Yagi-Uda, Helical) + Diagrama polar interactivo
- 1) Cálculo exacto en milímetros de elementos radiantes, reflector y directores según frecuencia; 2) Renderizado en Canvas del diagrama polar de ganancia y ancho de haz; 3) Integración directa en el presupuesto de enlace.
