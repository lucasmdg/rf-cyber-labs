# NetConfigGuard (`v0.3`)

<p align="center"><img src="cover.jpg" width="860" alt="NetConfigGuard v0.3 Hero"></p>

**Probar Web App interactiva en directo:** [https://lucasmdg.github.io/rf-cyber-labs/apps/netconfigguard/](https://lucasmdg.github.io/rf-cyber-labs/apps/netconfigguard/)

## Novedades de `v0.3` — Analizador semántico de ACLs sombreadas + Mapa visual de VLANs + Detector de Trunks abiertos
1) Detectar reglas ACL inalcanzables (shadowed) y permisos any-any peligrosos; 2) Auditar trunks sin poda de VLAN nativa (VLAN hopping); 3) Dibujar en Canvas la topología de VLANs expuestas.

## Captura real de la interfaz (`v0.3`)

<p align="center"><img src="screenshot_v0_3.png" width="820" alt="Captura UI NetConfigGuard v0.3"></p>

## Ejecución del motor en Python
```bash
python apps/netconfigguard/netconfigguard_engine.py
```
