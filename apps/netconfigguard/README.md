# NetConfigGuard (`v0.4`) — CIS Cisco IOS Benchmark

<p align="center"><img src="cover.jpg" width="880" alt="NetConfigGuard v0.4"></p>

**Workbench interactivo multi-pestaña en vivo:** [https://lucasmdg.github.io/rf-cyber-labs/apps/netconfigguard/](https://lucasmdg.github.io/rf-cyber-labs/apps/netconfigguard/)

## Arquitectura del Paquete (`v0.4`)
- `netconfigguard_engine.py` — Motor físico, criptográfico (`HKDF-SHA256`) y de protocolo.
- `montecarlo.py` — Barrido paramétrico vectorizado en `NumPy` (250 ensayos/punto).
- `auditor.py` — Suite de fuzzing adversario + reporte firmado `SHA-256`.
- `cli.py` — CLI unificada (`--simulate`, `--sweep`, `--fuzz`).

## Fundamento Técnico
La tabla ARP de cualquier sistema operativo acepta respuestas gratuitas sin autenticar: si el switch de acceso no cruza las tramas ARP contra la base de datos de concesiones legítimas (DHCP Snooping Binding Table) mediante Dynamic ARP Inspection, basta un paquete Capa 2 para redirigir todo el tráfico de la VLAN.

## Captura Retina del Workbench (`v0.4`)

<p align="center"><img src="screenshot_v0_4.png" width="840" alt="Workbench NetConfigGuard"></p>

## Uso por Línea de Comandos
```bash
python apps/netconfigguard/cli.py --simulate
python apps/netconfigguard/cli.py --sweep
python apps/netconfigguard/cli.py --fuzz
```
