# Changelog — MeshSim

## v0.1 (2026-12-22) — MVP Simulador de enrutamiento Managed Flooding + Caída de nodos en vivo + Cálculo Duty-Cycle EU868
- 1) Grafo interactivo en Canvas donde puedes apagar nodos repetidores o moverlos y ver cómo se reencaminan los paquetes por inundación controlada (hop-limit y caché de duplicados); 2) Cálculo de tiempo en aire (Time-on-Air) y límite legal del 1 % Duty-Cycle en 868 MHz; 3) Métricas de entrega y latencia.

## v0.2 (2027-01-02) — Simulación de colisiones de paquete oculto (Hidden Node) + Priorización SNR de repetidores
- 1) Modelar colisiones RF cuando dos nodos fuera de alcance mutuo transmiten a la vez hacia un repetidor central; 2) Algoritmo de espera proporcional inversa al SNR para que retransmitan primero los nodos mejor situados; 3) Comparativa visual de paquetes salvados.
