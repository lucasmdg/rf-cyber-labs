# ProtoScope (`v0.1`)

<p align="center"><img src="cover.jpg" width="860" alt="ProtoScope v0.1 Hero"></p>

**Probar Web App interactiva en directo:** [https://lucasmdg.github.io/rf-cyber-labs/apps/protoscope/](https://lucasmdg.github.io/rf-cyber-labs/apps/protoscope/)

## Novedades de `v0.1` — MVP Disector diferencial de capturas hexadecimales + Inferencia automática de campos fijos, contadores y CRC
1) Alinear múltiples tramas hexadecimales capturadas (UART/RF/IoT) coloreando automáticamente magic bytes constantes, contadores incrementales, campos de longitud correlacionados y posibles checksums (XOR, Sum8, CRC-16); 2) Vista visual byte a byte en navegador; 3) Exportación de especificación del protocolo.

## Captura real de la interfaz (`v0.1`)

<p align="center"><img src="screenshot_v0_1.png" width="820" alt="Captura UI ProtoScope v0.1"></p>

## Ejecución del motor en Python
```bash
python apps/protoscope/protoscope_engine.py
```
