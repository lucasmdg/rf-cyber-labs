# Nota Técnica — FiberBudget `v0.1`: Traza OTDR interactiva (Rayleigh + Fresnel) + Presupuesto óptico GPON Clase B+/C+ con splitters 1:32 y 1:64

**Fecha:** 2026-12-28 · **Área:** Comunicaciones Ópticas FTTH/GPON, Reflectometría OTDR & Fotónica

## Fundamento físico / criptográfico / de protocolo

En una fibra monomodo G.652D la luz sufre retrodispersión de Rayleigh continua (~0.20 dB/km a 1550 nm): un empalme por fusión apenas deja un escalón limpio sin pico, mientras que un conector sucio o un corte aire-vidrio provoca una reflexión de Fresnel de más de -35 dB que ciega el fotodiodo receptor y crea una zona muerta de varios metros.

## Qué se ha implementado en `v0.1`

1) Simulador físico de curva OTDR en dB frente a distancia con empalmes de fusión (0.05 dB), conectores SC/APC, macrocurvaturas y corte final; 2) Cálculo de margen de potencia OLT-ONT en 1490 nm / 1310 nm con splitters ópticos; 3) Diagnóstico automático de zonas muertas de evento y atenuación.

- **Simulador Web Zero-Upload:** [https://lucasmdg.github.io/rf-cyber-labs/apps/fiberbudget/](https://lucasmdg.github.io/rf-cyber-labs/apps/fiberbudget/)
- **Código fuente:** [`apps/fiberbudget`](../apps/fiberbudget)
