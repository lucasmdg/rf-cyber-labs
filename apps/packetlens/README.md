# PacketLens (`v0.1`)

<p align="center"><img src="cover.png" width="820" alt="PacketLens v0.1"></p>

**Web App en vivo:** [https://lucasmdg.github.io/rf-cyber-labs/apps/packetlens/](https://lucasmdg.github.io/rf-cyber-labs/apps/packetlens/)

## Qué aporta la versión `v0.1`
**MVP Lector binario .pcap puro (Python + JS ArrayBuffer) y detector de anomalías TCP/DNS** — Implementar lector binario del formato clásico libpcap (.pcap) sin subir archivos a ningún servidor, extrayendo cabeceras Ethernet/IPv4/TCP/UDP/DNS y detectando escaneos SYN y subdominios de alta entropía sospechosos de exfiltración DNS.

## Ejecución rápida
```bash
python apps/packetlens/packetlens_engine.py
```
