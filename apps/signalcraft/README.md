# SignalCraft (`v0.3`)

<p align="center"><img src="cover.jpg" width="860" alt="SignalCraft v0.3 Hero"></p>

**Probar Web App interactiva en directo:** [https://lucasmdg.github.io/rf-cyber-labs/apps/signalcraft/](https://lucasmdg.github.io/rf-cyber-labs/apps/signalcraft/)

## Novedades de `v0.3` — FEC Hamming(7,4) + Interleaver anti-ráfagas + Comparador visual BER en tiempo real
1) Implementar corrección hacia adelante Hamming(7,4) capaz de curar bits dañados sin retransmitir; 2) Añadir entrelazador matricial (interleaver) contra ráfagas de ruido; 3) Añadir gráfica comparativa BER con y sin FEC en la Web App.

## Captura real de la interfaz (`v0.3`)

<p align="center"><img src="screenshot_v0_3.png" width="820" alt="Captura UI SignalCraft v0.3"></p>

## Ejecución del motor en Python
```bash
python apps/signalcraft/signalcraft_engine.py
```
