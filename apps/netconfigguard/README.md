# NetConfigGuard (`v0.1`)

<p align="center"><img src="cover.png" width="820" alt="NetConfigGuard v0.1"></p>

**Web App en vivo:** [https://lucasmdg.github.io/rf-cyber-labs/apps/netconfigguard/](https://lucasmdg.github.io/rf-cyber-labs/apps/netconfigguard/)

## Qué aporta la versión `v0.1`
**MVP Parser de configuraciones Cisco IOS + 10 reglas de auditoría Capa 2/Management + Web App** — Construir parser estructurado de bloques running-config en Python y JS (interfaces, líneas VTY, VLANs, servicios globales) que detecte Telnet abierto, falta de service password-encryption, ausencia de DHCP Snooping, Dynamic ARP Inspection, Port-Security y BPDU Guard, con puntuación 0-100 y presets de laboratorio.

## Ejecución rápida
```bash
python apps/netconfigguard/netconfigguard_engine.py
```
