# FiberBudget (`v0.1`)

<p align="center"><img src="cover.jpg" width="860" alt="FiberBudget v0.1"></p>

**Simulador interactivo en directo:** [https://lucasmdg.github.io/rf-cyber-labs/apps/fiberbudget/](https://lucasmdg.github.io/rf-cyber-labs/apps/fiberbudget/)

## Fundamento Técnico
En una fibra monomodo G.652D la luz sufre retrodispersión de Rayleigh continua (~0.20 dB/km a 1550 nm): un empalme por fusión apenas deja un escalón limpio sin pico, mientras que un conector sucio o un corte aire-vidrio provoca una reflexión de Fresnel de más de -35 dB que ciega el fotodiodo receptor y crea una zona muerta de varios metros.

## Novedades `v0.1` — Traza OTDR interactiva (Rayleigh + Fresnel) + Presupuesto óptico GPON Clase B+/C+ con splitters 1:32 y 1:64
1) Simulador físico de curva OTDR en dB frente a distancia con empalmes de fusión (0.05 dB), conectores SC/APC, macrocurvaturas y corte final; 2) Cálculo de margen de potencia OLT-ONT en 1490 nm / 1310 nm con splitters ópticos; 3) Diagnóstico automático de zonas muertas de evento y atenuación.

## Captura Real (`v0.1`)

<p align="center"><img src="screenshot_v0_1.png" width="820" alt="UI FiberBudget"></p>
