"""
Shell compartido y despachador de las 14 Aplicaciones Web 100% Funcionales (@lucasmdg).
Cada aplicación posee su propio motor real en cliente (DSP, WebAudio, WebCrypto, parsers binarios,
física RF/Óptica/EMC, simulador interactivo de topología, auditoría Cisco IOS y JWT/TLS).
"""

from __future__ import annotations

import json
from webapps_part1 import PART1_BUILDERS
from webapps_part2 import PART2_BUILDERS

ALL_APP_BUILDERS = {**PART1_BUILDERS, **PART2_BUILDERS}

THEME_PALETTES = {
    "phosphor": {"bg": "#040907", "card": "#09140f", "card2": "#0f2018", "border": "#1b3d2c", "acc": "#10b981", "acc2": "#f59e0b", "grid": "rgba(16,185,129,0.12)"},
    "soc": {"bg": "#070910", "card": "#101421", "card2": "#171d30", "border": "#2a3352", "acc": "#f43f5e", "acc2": "#38bdf8", "grid": "rgba(244,63,94,0.11)"},
    "photonic": {"bg": "#050917", "card": "#0b142b", "card2": "#111f42", "border": "#1f366d", "acc": "#38bdf8", "acc2": "#fbbf24", "grid": "rgba(56,189,248,0.12)"},
    "crypto": {"bg": "#080711", "card": "#121024", "card2": "#1a1735", "border": "#322c5c", "acc": "#a855f7", "acc2": "#34d399", "grid": "rgba(168,85,247,0.12)"},
}

APP_META_STYLE = {
    "signalcraft": ("phosphor", "AX.25 / Bell 202 AFSK · Hamming(7,4) FEC"),
    "echoradar": ("phosphor", "FMCW Acoustic Radar · CA-CFAR DSP"),
    "tempestlab": ("phosphor", "CISPR 32 Class B · EMC Shielding"),
    "subghzdecoder": ("phosphor", "433.92 MHz OOK/Manchester · Rolling-Code"),
    "packetlens": ("soc", "Libpcap Binary · Shannon Entropy & DFT"),
    "honeyportstudio": ("soc", "Active Defense · TCP Canary & Tarpit"),
    "artifactshield": ("soc", "Zero-Upload Binary Forensics · Entropy & IOCs"),
    "fiberbudget": ("photonic", "ITU-T G.984 / G.652D · OTDR Reflectometry"),
    "orbitlink": ("photonic", "ITU-R P.526 · Fresnel & Knife-Edge RF"),
    "meshsim": ("photonic", "ETSI EN 300 220 · LoRa Mesh Topology"),
    "tlshandshakeviz": ("crypto", "RFC 8446 TLS 1.3 · WebCrypto HKDF"),
    "zerotrustjwt": ("crypto", "RFC 8725 JWT BCP · Live HMAC & Attack Lab"),
    "protoscope": ("crypto", "Binary Protocol Dissector · CRC Cracker"),
    "netconfigguard": ("crypto", "CIS Cisco IOS Benchmark · Auto-Remediation"),
}


def render_functional_webapp(prod: dict, ver: str, upgrade_title: str) -> str:
    pid = prod["id"]
    theme_key, std_label = APP_META_STYLE.get(pid, ("photonic", "Engineering Standard"))
    pal = THEME_PALETTES[theme_key]

    if pid not in ALL_APP_BUILDERS:
        raise KeyError(f"No existe builder funcional para '{pid}'")

    body_html, app_js = ALL_APP_BUILDERS[pid](prod, ver)

    completed = prod.get("completed", [])
    if upgrade_title and not any(ver in c for c in completed):
        completed = [*completed, f"{ver}: {upgrade_title}"]
    history_items = "".join(
        f"<div class='hist-row'><span class='hv'>{c.split(':')[0]}</span><span>{c.split(':', 1)[1].strip() if ':' in c else c}</span></div>"
        for c in completed[-6:]
    )

    return f"""<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>{prod['name']} {ver} — Herramienta Funcional | @lucasmdg</title>
  <style>
    :root {{
      --bg:{pal['bg']}; --card:{pal['card']}; --card2:{pal['card2']}; --border:{pal['border']};
      --acc:{pal['acc']}; --acc2:{pal['acc2']}; --grid:{pal['grid']};
      --text:#f8fafc; --muted:#94a3b8; --ok:#10b981; --warn:#f59e0b; --err:#f43f5e;
    }}
    * {{ box-sizing:border-box; margin:0; padding:0; }}
    body {{
      font-family:Inter,-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;
      background:radial-gradient(circle at 14% 0%, var(--card2) 0%, var(--bg) 64%);
      color:var(--text); min-height:100vh; line-height:1.5;
    }}
    .wrap {{ max-width:1260px; margin:0 auto; padding:20px 18px 56px; }}
    .hdr {{
      display:flex; justify-content:space-between; align-items:flex-start; flex-wrap:wrap;
      gap:14px; padding-bottom:15px; border-bottom:1px solid var(--border); margin-bottom:18px;
    }}
    .pill {{
      display:inline-flex; align-items:center; gap:8px; font-size:0.74rem; font-weight:700;
      padding:4px 12px; border-radius:999px; background:rgba(255,255,255,0.05);
      color:var(--acc); border:1px solid var(--acc); letter-spacing:0.04em;
    }}
    h1 {{ font-size:1.45rem; margin-top:6px; letter-spacing:-0.02em; }}
    .sub {{ color:var(--muted); font-size:0.86rem; max-width:800px; margin-top:3px; }}
    .actions {{ display:flex; gap:8px; flex-wrap:wrap; align-items:center; }}
    .btn {{
      display:inline-flex; align-items:center; justify-content:center; gap:6px; padding:8px 13px;
      border-radius:8px; font-size:0.81rem; font-weight:600; text-decoration:none;
      border:1px solid var(--border); background:var(--card); color:var(--text); cursor:pointer;
      transition:border-color 0.15s, transform 0.08s;
    }}
    .btn:hover {{ border-color:var(--acc); }}
    .btn:active {{ transform:translateY(1px); }}
    .btn.primary {{ background:var(--acc); border-color:var(--acc); color:#040810; font-weight:700; }}
    .btn.accent2 {{ background:var(--acc2); border-color:var(--acc2); color:#040810; font-weight:700; }}
    .btn.sm {{ padding:5px 10px; font-size:0.76rem; }}

    .layout {{ display:grid; grid-template-columns:390px 1fr; gap:18px; align-items:start; }}
    @media(max-width:960px){{ .layout {{ grid-template-columns:1fr; }} }}
    .card {{ background:var(--card); border:1px solid var(--border); border-radius:13px; padding:16px; }}
    .card h2 {{
      font-size:0.82rem; text-transform:uppercase; letter-spacing:0.05em;
      color:var(--muted); margin-bottom:11px; display:flex; justify-content:space-between; align-items:center;
    }}
    .field {{ margin-bottom:11px; }}
    .field label {{
      display:flex; justify-content:space-between; font-size:0.8rem;
      color:#cbd5e1; margin-bottom:4px; font-weight:500;
    }}
    .field label span.val {{ font-family:ui-monospace,monospace; color:var(--acc); font-weight:700; }}
    input[type=range] {{ width:100%; accent-color:var(--acc); cursor:pointer; }}
    input[type=text], input[type=number], select, textarea {{
      width:100%; background:#04070e; color:var(--text); border:1px solid var(--border);
      border-radius:8px; padding:8px 10px; font-family:ui-monospace,monospace; font-size:0.8rem;
    }}
    input:focus, select:focus, textarea:focus {{ outline:none; border-color:var(--acc); }}
    textarea {{ min-height:130px; resize:vertical; line-height:1.42; }}
    .row2 {{ display:grid; grid-template-columns:1fr 1fr; gap:9px; }}
    .row3 {{ display:grid; grid-template-columns:1fr 1fr 1fr; gap:8px; }}

    .kpis {{ display:grid; grid-template-columns:repeat(4,1fr); gap:10px; margin-bottom:13px; }}
    @media(max-width:700px){{ .kpis {{ grid-template-columns:repeat(2,1fr); }} }}
    .kpi {{ background:var(--card2); border:1px solid var(--border); border-radius:9px; padding:9px 11px; }}
    .kpi .k {{ font-size:0.69rem; color:var(--muted); text-transform:uppercase; letter-spacing:0.03em; }}
    .kpi .v {{ font-size:1.02rem; font-weight:700; font-family:ui-monospace,monospace; margin-top:3px; color:var(--acc); }}

    canvas {{
      width:100%; background:#03060c; border:1px solid var(--border);
      border-radius:10px; margin-bottom:11px; display:block;
    }}
    pre {{
      background:#04070e; border:1px solid var(--border); border-radius:9px; padding:11px;
      font-family:ui-monospace,monospace; font-size:0.77rem; color:#cbd5e1;
      white-space:pre-wrap; word-break:break-word; max-height:230px; overflow:auto;
    }}
    table {{ width:100%; border-collapse:collapse; font-size:0.79rem; margin-bottom:11px; }}
    th, td {{ text-align:left; padding:7px 9px; border-bottom:1px solid var(--border); }}
    th {{ color:var(--muted); font-size:0.71rem; text-transform:uppercase; }}
    .tag-ok {{ color:#10b981; font-weight:700; }}
    .tag-warn {{ color:#f59e0b; font-weight:700; }}
    .tag-err {{ color:#f43f5e; font-weight:700; }}
    .dropzone {{
      display:block; width:100%; border:2px dashed var(--border); border-radius:10px; padding:15px; text-align:center;
      background:rgba(255,255,255,0.02); cursor:pointer; margin-bottom:11px; font-size:0.81rem; color:var(--muted);
    }}
    .dropzone:hover {{ border-color:var(--acc); color:var(--text); }}
    details.hist {{ margin-top:16px; background:var(--card); border:1px solid var(--border); border-radius:11px; padding:11px 15px; }}
    details.hist summary {{ cursor:pointer; font-size:0.81rem; font-weight:600; color:var(--muted); }}
    .hist-row {{ display:flex; gap:10px; font-size:0.78rem; color:var(--muted); margin-top:8px; }}
    .hist-row .hv {{ font-family:ui-monospace,monospace; color:var(--acc2); font-weight:700; min-width:42px; }}
  </style>
</head>
<body>
  <div class="wrap">
    <div class="hdr">
      <div>
        <span class="pill">{prod['name'].upper()} {ver.upper()} · {std_label} · 100% FUNCIONAL EN NAVEGADOR</span>
        <h1>{prod['name']} — {prod['tagline']}</h1>
        <p class="sub">{upgrade_title}</p>
      </div>
      <div class="actions">
        <a class="btn" href="../../index.html">← Hub (14 Apps)</a>
        <button class="btn" onclick="exportAppReport()">⬇ Exportar JSON SHA-256</button>
        <a class="btn primary" href="{prod['github_url']}" target="_blank" rel="noopener">Código Python + CLI</a>
      </div>
    </div>

    {body_html}

    <details class="hist">
      <summary>Historial evolutivo de ingeniería ({len(completed)} versiones desplegadas) y comando CLI Python reproducible</summary>
      {history_items}
      <div class="hist-row"><span class="hv">CLI</span><span><code>python apps/{pid}/cli.py --simulate --sweep --fuzz</code></span></div>
    </details>
  </div>

  <script>
    const APP_ID = {json.dumps(pid)};
    const APP_VER = {json.dumps(ver)};
    const THEME_ACC = {json.dumps(pal['acc'])};
    const THEME_ACC2 = {json.dumps(pal['acc2'])};
    const THEME_GRID = {json.dumps(pal['grid'])};
    window.__APP_REPORT__ = {{ app: APP_ID, version: APP_VER }};

    function clearGridCanvas(id) {{
      const cv = document.getElementById(id);
      const ctx = cv.getContext('2d');
      const W = cv.width, H = cv.height;
      ctx.fillStyle = '#03060c';
      ctx.fillRect(0, 0, W, H);
      ctx.strokeStyle = THEME_GRID;
      ctx.lineWidth = 1;
      for (let x = 0; x < W; x += 44) {{ ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, H); ctx.stroke(); }}
      for (let y = 0; y < H; y += 36) {{ ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(W, y); ctx.stroke(); }}
      return {{ cv, ctx, W, H }};
    }}

    async function sha256HexBytes(uint8) {{
      const digest = await crypto.subtle.digest('SHA-256', uint8);
      return Array.from(new Uint8Array(digest)).map(b => b.toString(16).padStart(2, '0')).join('');
    }}

    async function exportAppReport() {{
      const payload = {{ ...window.__APP_REPORT__, exported_utc: new Date().toISOString() }};
      const enc = new TextEncoder().encode(JSON.stringify(payload));
      payload.integrity_sha256 = await sha256HexBytes(enc);
      const blob = new Blob([JSON.stringify(payload, null, 2)], {{ type: 'application/json' }});
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = `${{APP_ID}}_${{APP_VER}}_report.json`;
      a.click();
    }}

    {app_js}
  </script>
</body>
</html>
"""
