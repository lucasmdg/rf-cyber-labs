# MeshSim (`v0.1`)

<p align="center"><img src="cover.jpg" width="860" alt="MeshSim v0.1 Hero"></p>

**Probar Web App interactiva en directo:** [https://lucasmdg.github.io/rf-cyber-labs/apps/meshsim/](https://lucasmdg.github.io/rf-cyber-labs/apps/meshsim/)

## Novedades de `v0.1` — MVP Simulador de enrutamiento Managed Flooding + Caída de nodos en vivo + Cálculo Duty-Cycle EU868
1) Grafo interactivo en Canvas donde puedes apagar nodos repetidores o moverlos y ver cómo se reencaminan los paquetes por inundación controlada (hop-limit y caché de duplicados); 2) Cálculo de tiempo en aire (Time-on-Air) y límite legal del 1 % Duty-Cycle en 868 MHz; 3) Métricas de entrega y latencia.

## Captura real de la interfaz (`v0.1`)

<p align="center"><img src="screenshot_v0_1.png" width="820" alt="Captura UI MeshSim v0.1"></p>

## Ejecución del motor en Python
```bash
python apps/meshsim/meshsim_engine.py
```
