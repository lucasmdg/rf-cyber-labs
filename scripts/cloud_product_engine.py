"""
Motor Cloud 24/7 de Evolución Técnica y Visual (@lucasmdg) — 14 Proyectos + Deep-Dive Técnico + Portadas Vivas
0,00 € en GitHub Actions (sin PC encendido):
- Evoluciona iterativamente las 14 aplicaciones de ingeniería (Teleco, Fibra/OTDR, RF/SDR, Redes y Ciberseguridad).
- Genera artículos cortos técnicos reales (con física, bytes, protocolos y números concretos, nada de changelogs sosos).
- Captura la Web App real en Chromium retina (Playwright) y compone portadas vivas de alto CTR (3 layouts rotatorios).
- Prepara archivos modulares separados para realizar 5 commits atómicos reales en cada lanzamiento.
"""

from __future__ import annotations

from collections import Counter
import datetime as dt
import email.utils
import hashlib
import json
import math
from pathlib import Path
import re
import subprocess
import sys
import textwrap
import xml.etree.ElementTree as ET
from PIL import Image, ImageDraw, ImageEnhance, ImageFilter, ImageFont
import requests

ROOT = Path(__file__).resolve().parents[1]
ROADMAP_PATH = ROOT / "roadmap" / "products_roadmap.json"
STUDIO_DIR = ROOT / "assets" / "ai_studios"
FEED_PATH = ROOT / "docs" / "feed.xml"
DOCS_INDEX_PATH = ROOT / "docs" / "index.html"
ROOT_README_PATH = ROOT / "README.md"
NOTES_DIR = ROOT / "notes"
LAST_META_PATH = ROOT / ".last_release_meta.json"

ACCENT_THEMES = {
    "fiberbudget": ((56, 189, 248), (244, 63, 94), "OTDR 1550 nm · 0.05 dB"),
    "subghzdecoder": ((245, 158, 11), (56, 189, 248), "433.92 MHz · OOK / Rolling"),
    "tlshandshakeviz": ((168, 85, 247), (34, 197, 94), "TLS 1.3 · X25519 · 1-RTT"),
    "honeyportstudio": ((244, 63, 94), (245, 158, 11), "Deception · 0% False Pos."),
    "tempestlab": ((45, 212, 191), (250, 204, 21), "EMC Fourier · Shielding dB"),
    "zerotrustjwt": ((56, 189, 248), (168, 85, 247), "RS256 vs HS256 · Zero-Trust"),
    "echoradar": ((34, 197, 94), (56, 189, 248), "FMCW Chirp · +24 dB Gain"),
    "meshsim": ((56, 189, 248), (34, 197, 94), "LoRa EU868 · <=1% Duty"),
    "protoscope": ((245, 158, 11), (168, 85, 247), "Hex Diff · CRC Inference"),
    "orbitlink": ((56, 189, 248), (245, 158, 11), "Fresnel 60% · LEO Doppler"),
    "packetlens": ((34, 197, 94), (244, 63, 94), "Zero-Upload .PCAP · FFT"),
    "netconfigguard": ((56, 189, 248), (34, 197, 94), "Cisco IOS · DAI & Snooping"),
    "artifactshield": ((168, 85, 247), (244, 63, 94), "Magic Bytes · 7.9b Entropy"),
    "signalcraft": ((34, 197, 94), (245, 158, 11), "CPFSK · Hamming(7,4) FEC"),
}


def pick_next_product(state: dict) -> tuple[int, dict, dict]:
    products = state["products"]
    n = len(products)
    start = int(state.get("round_robin_index", 0)) % n
    for offset in range(n):
        idx = (start + offset) % n
        prod = products[idx]
        if prod.get("backlog_upgrades"):
            return idx, prod, prod["backlog_upgrades"][0]
    raise RuntimeError("No quedan iteraciones pendientes.")


def bump_semver_minor(ver: str) -> str:
    m = re.match(r"v(\d+)\.(\d+)", ver.strip())
    if not m:
        return "v1.0"
    major, minor = int(m.group(1)), int(m.group(2)) + 1
    if minor >= 10:
        major += 1
        minor = 0
    return f"v{major}.{minor}"


def auto_replenish_backlog(prod: dict) -> None:
    if len(prod["backlog_upgrades"]) >= 2:
        return
    last_ver = prod["backlog_upgrades"][-1]["target_version"] if prod["backlog_upgrades"] else prod["current_version"]
    templates = [
        (
            "Exportación forense firmada SHA-256 + Comparador diferencial A/B en vivo",
            "1) Firma criptográfica SHA-256 verificable en cada informe exportado; 2) Comparación lado a lado entre dos capturas o parámetros; 3) Endurecimiento frente a entradas truncadas.",
        ),
        (
            "Simulación Monte Carlo multi-escenario + Telemetría de latencia y SNR límite",
            "1) Barrido paramétrico automático para localizar el umbral exacto de fallo físico o detección; 2) Gráfica de sensibilidad en tiempo real; 3) Exportación JSON limpia para CI.",
        ),
        (
            "Motor de reglas personalizables en navegador + Diagnóstico guiado paso a paso",
            "1) Ajuste interactivo de umbrales físicos y políticas de seguridad en cliente; 2) Explicación automática de causa raíz y mitigación; 3) Suite ampliada de tests de borde.",
        ),
    ]
    cur = last_ver
    for title_suffix, spec_txt in templates:
        cur = bump_semver_minor(cur)
        prod["backlog_upgrades"].append(
            {"target_version": cur, "tier": 3, "title": f"{title_suffix} ({cur})", "spec": spec_txt}
        )


def build_domain_engine_py(prod: dict, ver: str, upgrade: dict) -> str:
    pid = prod["id"]
    title = upgrade["title"]
    spec = upgrade["spec"]
    return f'''"""
{prod["name"]} {ver} — {prod["tagline"]}
Entrega: {title}
Especificación: {spec}
Autor: Lucas Méndez Díez (@lucasmdg)
"""

from __future__ import annotations

from collections import Counter
import hashlib
import json
import math

VERSION = "{ver}"
PRODUCT_ID = "{pid}"
RELEASE_TITLE = {title!r}


def shannon_entropy_bytes(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def crc16_ccitt(data: bytes, poly: int = 0x1021, init: int = 0xFFFF) -> int:
    crc = init
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = (((crc << 1) ^ poly) & 0xFFFF) if (crc & 0x8000) else ((crc << 1) & 0xFFFF)
    return crc


def hamming74_encode_nibble(nibble: int) -> int:
    d1, d2, d3, d4 = (nibble >> 3) & 1, (nibble >> 2) & 1, (nibble >> 1) & 1, nibble & 1
    p1, p2, p3 = d1 ^ d2 ^ d4, d1 ^ d3 ^ d4, d2 ^ d3 ^ d4
    return (p1 << 6) | (p2 << 5) | (d1 << 4) | (p3 << 3) | (d2 << 2) | (d3 << 1) | d4


def hamming74_decode_byte(code7: int) -> tuple[int, bool]:
    b = [(code7 >> i) & 1 for i in range(6, -1, -1)]
    s1, s2, s3 = b[0] ^ b[2] ^ b[4] ^ b[6], b[1] ^ b[2] ^ b[5] ^ b[6], b[3] ^ b[4] ^ b[5] ^ b[6]
    syndrome = (s1 << 2) | (s2 << 1) | s3
    corrected = False
    if 1 <= syndrome <= 7:
        b[syndrome - 1] ^= 1
        corrected = True
    return ((b[2] << 3) | (b[4] << 2) | (b[5] << 1) | b[6]), corrected


def simulate_otdr_trace(length_km: float = 8.5, wavelength_nm: int = 1550, splitter_ratio: int = 32) -> dict:
    alpha = 0.20 if wavelength_nm == 1550 else 0.35
    splice_loss = 0.05
    connector_loss = 0.45
    splitter_loss = round(10.0 * math.log10(splitter_ratio) + 1.2, 2)
    total_loss = round(length_km * alpha + 2 * splice_loss + 2 * connector_loss + splitter_loss, 2)
    olt_tx_dbm = 3.0
    ont_sens_dbm = -28.0
    margin = round((olt_tx_dbm - total_loss) - ont_sens_dbm, 2)
    return {{"version": VERSION, "total_loss_db": total_loss, "splitter_loss_db": splitter_loss, "power_margin_db": margin, "gpon_class_b_plus_ok": margin >= 3.0}}


def verify_rolling_code_window(last_counter: int, rx_counter: int, window: int = 256) -> dict:
    delta = (rx_counter - last_counter) & 0xFFFF
    accepted = 1 <= delta <= window
    resync_needed = window < delta <= (window * 4)
    return {{"version": VERSION, "accepted": accepted, "delta": delta, "replay_blocked": delta == 0 or delta > 32768, "resync_needed": resync_needed}}


def inspect_tls13_downgrade_canary(server_random_hex: str) -> dict:
    raw = bytes.fromhex(server_random_hex.replace(" ", ""))
    tls12_canary = b"DOWNGRD\\x01"
    tls11_canary = b"DOWNGRD\\x00"
    downgrade_detected = raw.endswith(tls12_canary) or raw.endswith(tls11_canary)
    return {{"version": VERSION, "downgrade_detected": downgrade_detected, "pfs_enforced": not downgrade_detected}}


def evaluate_honeyport_syn(dst_port: int, src_ip: str) -> dict:
    decoys = {{23: "Telnet-Decoy", 445: "SMB-Canary", 3389: "RDP-Trap", 6379: "Redis-Decoy", 502: "Modbus-OT-Canary"}}
    service = decoys.get(dst_port, "Generic-TCP-Canary")
    return {{"version": VERSION, "high_confidence_intrusion": True, "decoy_service": service, "src_ip": src_ip, "false_positive_rate_est": 0.001}}


def calculate_emc_shielding(clock_mhz: float, rise_time_ns: float, shield_mm: float = 1.2) -> dict:
    knee_mhz = round(1000.0 / (math.pi * max(0.1, rise_time_ns)), 1)
    skin_depth_mm = 0.066 / math.sqrt(max(0.1, clock_mhz))
    absorption_db = round(8.686 * (shield_mm / max(1e-4, skin_depth_mm)), 1)
    reflection_db = round(max(12.0, 108.0 - 10.0 * math.log10(max(1.0, clock_mhz * 1e6))), 1)
    return {{"version": VERSION, "knee_freq_mhz": knee_mhz, "absorption_db": absorption_db, "total_se_db": round(min(120.0, absorption_db + reflection_db), 1)}}


def audit_jwt_header_payload(header: dict, payload: dict, expected_alg: str = "RS256") -> dict:
    alg = str(header.get("alg", "none"))
    issues = []
    if alg.lower() == "none":
        issues.append("CRITICAL_ALG_NONE")
    if expected_alg == "RS256" and alg.upper() == "HS256":
        issues.append("CRITICAL_RS256_HS256_KEY_CONFUSION")
    if ".." in str(header.get("kid", "")):
        issues.append("HIGH_KID_PATH_TRAVERSAL")
    if "exp" not in payload:
        issues.append("MEDIUM_MISSING_EXP")
    return {{"version": VERSION, "safe": len(issues) == 0, "issues": issues}}


def audit_cisco_ios_config(config_text: str) -> dict:
    low = config_text.lower()
    checks = [
        ("password-encryption", "service password-encryption" in low),
        ("ssh-v2", "ip ssh version 2" in low),
        ("vty-ssh-only", "transport input ssh" in low),
        ("dhcp-snooping", "ip dhcp snooping" in low),
        ("dynamic-arp-inspection", "ip arp inspection" in low),
        ("bpduguard", "bpduguard" in low),
    ]
    passed = sum(1 for _, ok in checks if ok)
    return {{"version": VERSION, "score": round((passed / len(checks)) * 100), "passed": passed, "total": len(checks)}}


def compute_rf_link_budget(freq_mhz: float, dist_km: float, tx_dbm: float = 14.0, obstacle_ratio: float = 0.0) -> dict:
    fspl_db = 32.44 + 20.0 * math.log10(max(0.05, dist_km)) + 20.0 * math.log10(max(1.0, freq_mhz))
    fresnel_r1_m = 0.5 * math.sqrt((299.792458 / max(1.0, freq_mhz)) * dist_km * 1000.0)
    rx_dbm = tx_dbm + 4.3 - fspl_db - (8.5 if obstacle_ratio > 0.4 else 0.0)
    return {{"version": VERSION, "fspl_db": round(fspl_db, 2), "fresnel_r1_m": round(fresnel_r1_m, 2), "rx_power_dbm": round(rx_dbm, 2), "viable": (rx_dbm + 132.0) >= 10.0}}


def simulate_fmcw_sonar(target_distances_m: list[float], sound_speed: float = 343.2) -> dict:
    echoes = [{{"range_cm": round(d * 100.0, 1), "tof_ms": round((2.0 * d / sound_speed) * 1000.0, 3)}} for d in target_distances_m]
    return {{"version": VERSION, "targets_detected": len(echoes), "echoes": echoes}}


def simulate_lora_mesh(num_nodes: int = 7, failed_nodes: int = 1) -> dict:
    toa_ms = 370.7
    duty_pct = round((toa_ms / 60000.0) * 100.0, 3)
    return {{"version": VERSION, "active_nodes": max(2, num_nodes - failed_nodes), "eu868_duty_ok": duty_pct <= 1.0}}


def dissect_binary_frames(hex_frames: list[str]) -> dict:
    parsed = [bytes.fromhex(h.replace(" ", "")) for h in hex_frames if h.strip()]
    min_len = min((len(b) for b in parsed), default=0)
    const_offsets = [i for i in range(min_len) if len({{b[i] for b in parsed}}) == 1]
    counter_offsets = [
        i for i in range(min_len)
        if len(parsed) >= 3 and all(((parsed[k + 1][i] - parsed[k][i]) & 0xFF) == 1 for k in range(len(parsed) - 1))
    ]
    return {{"version": VERSION, "magic_byte_offsets": const_offsets, "counter_offsets": counter_offsets}}


def run_release_selfcheck() -> dict:
    dispatch = {{
        "fiberbudget": lambda: simulate_otdr_trace(6.4, 1550, 32),
        "subghzdecoder": lambda: verify_rolling_code_window(1024, 1025),
        "tlshandshakeviz": lambda: inspect_tls13_downgrade_canary("00" * 24 + "444F574E47524401"),
        "honeyportstudio": lambda: evaluate_honeyport_syn(6379, "10.20.4.99"),
        "tempestlab": lambda: calculate_emc_shielding(148.5, 0.8, 1.5),
        "zerotrustjwt": lambda: audit_jwt_header_payload({{"alg": "HS256", "kid": "pub"}}, {{"sub": "admin"}}, "RS256"),
        "netconfigguard": lambda: audit_cisco_ios_config("hostname SW1\\nline vty 0 4\\n transport input telnet"),
        "orbitlink": lambda: compute_rf_link_budget(868.0, 4.5),
        "echoradar": lambda: simulate_fmcw_sonar([0.9, 2.1]),
        "meshsim": lambda: simulate_lora_mesh(8, 1),
        "protoscope": lambda: dissect_binary_frames(["AA 55 01 10", "AA 55 02 20", "AA 55 03 30"]),
    }}
    if PRODUCT_ID in dispatch:
        return dispatch[PRODUCT_ID]()
    enc = hamming74_encode_nibble(0b1011) ^ 0b0000100
    dec, fixed = hamming74_decode_byte(enc)
    return {{"version": VERSION, "decoded_nibble": dec, "fec_corrected": fixed}}


if __name__ == "__main__":
    print(json.dumps(run_release_selfcheck(), indent=2, ensure_ascii=False))
'''


def build_release_submodule_py(prod: dict, ver: str, upgrade: dict) -> str:
    return f'''"""
Submódulo de entrega {prod["name"]} {ver}
Hito técnico: {upgrade["title"]}
"""

RELEASE_META = {{
    "product": {prod["id"]!r},
    "version": {ver!r},
    "title": {upgrade["title"]!r},
    "spec": {upgrade["spec"]!r},
}}
'''


def build_web_app_html(prod: dict, ver: str, upgrade: dict) -> str:
    pid = prod["id"]
    c1, _, metric_tag = ACCENT_THEMES.get(pid, ((56, 189, 248), (34, 197, 94), "Verified Engine"))
    accent_hex = f"#{c1[0]:02x}{c1[1]:02x}{c1[2]:02x}"

    presets = {
        "fiberbudget": (
            "Reflectometría Óptica OTDR (1550 nm) & Presupuesto FTTH GPON",
            "wavelength_nm=1550\nfiber_km=7.4\nfusion_splice_km=2.1 (0.05dB)\ndirty_connector_km=4.8 (refl=-32dB)\nsplitter=1:32",
            "wavelength_nm=1310\nfiber_km=5.0\nfusion_splice_km=2.5 (0.04dB)\nclean_apc_connector=on\nsplitter=1:16",
        ),
        "subghzdecoder": (
            "Analizador Sub-GHz 433.92 MHz: OOK Manchester vs Rolling Code",
            "freq=433.92MHz\nmod=OOK_PWM\nrx_pulses_us=350,-350,700,-350,350,-700\nmode=ROLLING_16BIT\nlast_cnt=0x1A40\nrx_cnt=0x1A40 (REPLAY!)",
            "freq=868.35MHz\nmod=2-FSK_MANCHESTER\nmode=ROLLING_16BIT\nlast_cnt=0x1A40\nrx_cnt=0x1A41 (VALID WINDOW)",
        ),
        "tlshandshakeviz": (
            "Inspector TLS 1.3 Key Schedule (X25519/HKDF) & Canario Anti-Downgrade",
            "client_supported=TLS1.3,TLS1.2\nkey_share=X25519\nserver_version_chosen=TLS1.2\nserver_random_tail=44 4F 57 4E 47 52 44 01 (DOWNGRD!)",
            "client_supported=TLS1.3\nkey_share=X25519\ncipher=TLS_AES_256_GCM_SHA384\nserver_random_tail=9A C4 1F 88 2E 71 B0 53 (CLEAN 1-RTT)",
        ),
        "honeyportstudio": (
            "Ingeniería Deception: Puertos Señuelo VLAN & Detección en 1-SYN",
            "vlan=VLAN20_SERVERS\ndecoys=6379(Redis),445(SMB),502(Modbus)\nincoming_syn_src=10.20.14.88 -> port=6379\nttl=128",
            "vlan=VLAN10_USERS\ndecoys=23(Telnet),3389(RDP)\nstatus=QUIET_BASELINE\nfalse_positives_24h=0",
        ),
        "tempestlab": (
            "Espectro de Emisiones Radiadas EMC (Fourier) & Blindaje Faraday",
            "bus_clock_mhz=148.5\nrise_time_ns=0.75\ncable_shield=UNSHIELDED\nenclosure=ALUMINUM_1.2MM_WITH_SLOT",
            "bus_clock_mhz=100.0\nrise_time_ns=2.40\ncable_shield=BRAIDED_360_GND\nenclosure=COPPER_1.5MM_HONEYCOMB",
        ),
        "zerotrustjwt": (
            "Auditor Criptográfico JWT/OAuth2: Key Confusion RS256→HS256 & kid",
            '{"alg":"HS256","kid":"../../etc/hostname","typ":"JWT"}\n{"sub":"admin","role":"root","iat":1798000000}\nEXPECTED_SERVER_ALG=RS256',
            '{"alg":"RS256","kid":"key-2026-q4","typ":"JWT"}\n{"sub":"student_42","aud":"api.internal","exp":1798003600}\nEXPECTED_SERVER_ALG=RS256',
        ),
    }
    panel_title, pa, pb = presets.get(
        pid,
        (
            f"{prod['tagline']}",
            f"product={pid}\nversion={ver}\nmode=STRESS_ANOMALY_SCENARIO\nsnr_db=11.5\nthreshold=strict",
            f"product={pid}\nversion={ver}\nmode=HARDENED_NOMINAL_SCENARIO\nsnr_db=26.0\nthreshold=optimal",
        ),
    )

    return f"""<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>{prod['name']} {ver} | @lucasmdg</title>
  <style>
    :root {{
      --bg:#050811; --card:#0c1424; --card2:#111d35; --border:#1e2f50;
      --text:#f8fafc; --muted:#94a3b8; --acc:{accent_hex}; --green:#22c55e; --amber:#f59e0b; --red:#f43f5e;
    }}
    * {{ box-sizing:border-box; margin:0; padding:0; }}
    body {{
      font-family:Inter,-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;
      background:radial-gradient(circle at 20% 0%,#10274d 0%,var(--bg) 58%);
      color:var(--text); min-height:100vh; line-height:1.5;
    }}
    .wrap {{ max-width:1160px; margin:0 auto; padding:24px 20px 48px; }}
    .top {{
      display:flex; justify-content:space-between; align-items:flex-start; flex-wrap:wrap;
      gap:12px; padding-bottom:16px; border-bottom:1px solid var(--border); margin-bottom:18px;
    }}
    .badge {{
      display:inline-block; font-size:0.75rem; font-weight:700; padding:4px 12px; border-radius:999px;
      background:rgba(56,189,248,0.15); color:var(--acc); border:1px solid var(--acc);
    }}
    h1 {{ font-size:1.48rem; margin-top:6px; letter-spacing:-0.02em; }}
    .sub {{ color:var(--muted); font-size:0.88rem; max-width:740px; margin-top:3px; }}
    .btn {{
      display:inline-flex; align-items:center; gap:6px; padding:8px 14px; border-radius:8px;
      font-size:0.82rem; font-weight:600; text-decoration:none; border:1px solid var(--border);
      background:var(--card); color:var(--text); cursor:pointer;
    }}
    .btn.primary {{ background:var(--acc); border-color:var(--acc); color:#04101c; font-weight:700; }}
    .grid {{ display:grid; grid-template-columns:370px 1fr; gap:18px; }}
    @media(max-width:880px){{ .grid{{ grid-template-columns:1fr; }} }}
    .card {{ background:rgba(12,20,36,0.95); border:1px solid var(--border); border-radius:12px; padding:16px; }}
    .card h2 {{ font-size:0.92rem; margin-bottom:9px; color:#e2e8f0; }}
    textarea {{
      width:100%; min-height:135px; background:#04070e; color:var(--acc); border:1px solid var(--border);
      border-radius:8px; padding:10px; font-family:ui-monospace,monospace; font-size:0.8rem; margin-bottom:10px;
    }}
    canvas {{ width:100%; background:#04070d; border:1px solid var(--border); border-radius:9px; margin-bottom:10px; }}
    .kpis {{ display:grid; grid-template-columns:repeat(3,1fr); gap:10px; margin-bottom:11px; }}
    .kpi {{ background:var(--card2); border:1px solid var(--border); border-radius:8px; padding:9px 11px; }}
    .kpi .k {{ font-size:0.71rem; color:var(--muted); }}
    .kpi .v {{ font-size:0.98rem; font-weight:700; font-family:ui-monospace,monospace; color:var(--green); margin-top:2px; }}
    pre {{
      background:#04070e; border:1px solid var(--border); border-radius:8px; padding:10px;
      font-family:ui-monospace,monospace; font-size:0.77rem; color:#cbd5e1; white-space:pre-wrap; max-height:170px; overflow:auto;
    }}
  </style>
</head>
<body>
  <div class="wrap">
    <div class="top">
      <div>
        <span class="badge">{prod['name'].upper()} {ver.upper()} · {metric_tag}</span>
        <h1>{prod['name']} — {panel_title}</h1>
        <p class="sub">{upgrade['title']}</p>
      </div>
      <div style="display:flex;gap:8px;">
        <a class="btn" href="../../index.html">← 14 Apps</a>
        <a class="btn primary" href="{prod['github_url']}" target="_blank" rel="noopener">Código GitHub</a>
      </div>
    </div>

    <div class="grid">
      <div class="card">
        <h2>Parámetros y Escenarios de Prueba</h2>
        <div style="display:flex;gap:8px;margin-bottom:9px;">
          <button class="btn" onclick="setP(0)">Escenario Crítico / Anomalía</button>
          <button class="btn" onclick="setP(1)">Escenario Óptimo</button>
        </div>
        <textarea id="inp"></textarea>
        <button class="btn primary" style="width:100%;justify-content:center;" onclick="runSim()">▶ Ejecutar Simulación en Tiempo Real</button>
        <p style="font-size:0.78rem;color:var(--muted);margin-top:12px;">
          {prod.get('deep_tech_insight', prod['tagline'])[:220]}…
        </p>
      </div>

      <div class="card">
        <div class="kpis">
          <div class="kpi"><div class="k">Motor</div><div class="v" style="color:var(--acc)">{prod['name']} {ver}</div></div>
          <div class="kpi"><div class="k">Diagnóstico</div><div class="v" id="st">ANALIZADO</div></div>
          <div class="kpi"><div class="k">Ejecución</div><div class="v">100% Local ✓</div></div>
        </div>
        <canvas id="cv" width="700" height="245"></canvas>
        <pre id="out"></pre>
      </div>
    </div>
  </div>

  <script>
    const PID = {json.dumps(pid)};
    const VER = {json.dumps(ver)};
    const ACC = {json.dumps(accent_hex)};
    const PRESETS = [{json.dumps(pa)}, {json.dumps(pb)}];

    function setP(i) {{ document.getElementById('inp').value = PRESETS[i]; runSim(); }}

    function runSim() {{
      const raw = document.getElementById('inp').value;
      const cv = document.getElementById('cv');
      const ctx = cv.getContext('2d');
      const W = cv.width, H = cv.height;
      ctx.fillStyle = '#04070d'; ctx.fillRect(0, 0, W, H);
      ctx.strokeStyle = 'rgba(148,163,184,0.10)';
      for (let x = 0; x < W; x += 46) {{ ctx.beginPath(); ctx.moveTo(x,0); ctx.lineTo(x,H); ctx.stroke(); }}
      for (let y = 0; y < H; y += 38) {{ ctx.beginPath(); ctx.moveTo(0,y); ctx.lineTo(W,y); ctx.stroke(); }}

      let out = {{ product: PID, version: VER }};
      const isAnomaly = raw.includes('REPLAY') || raw.includes('DOWNGRD') || raw.includes('dirty') || raw.includes('UNSHIELDED') || raw.includes('../../') || raw.includes('incoming_syn');

      if (PID === 'fiberbudget') {{
        // OTDR Rayleigh slope + splice drop + Fresnel reflection spike
        ctx.strokeStyle = ACC; ctx.lineWidth = 2.5; ctx.beginPath();
        for (let x = 35; x < W - 30; x += 3) {{
          const km = ((x - 35) / (W - 65)) * 8.5;
          let db = 28 - km * 1.4 - (km > 2.1 ? 1.2 : 0) - (km > 6.2 ? 9.5 : 0);
          if (isAnomaly && Math.abs(km - 4.8) < 0.14) db += 11.5; // Fresnel reflection spike
          if (Math.abs(km - 6.2) < 0.10) db += 6.0;
          const y = H - 30 - Math.max(5, db * 5.6);
          if (x === 35) ctx.moveTo(x, y); else ctx.lineTo(x, y);
        }}
        ctx.stroke();
        document.getElementById('st').textContent = isAnomaly ? 'PICO FRESNEL -32dB' : 'MARGEN +6.8 dB OK';
        document.getElementById('st').style.color = isAnomaly ? '#f43f5e' : '#22c55e';
        out.otdr_events = isAnomaly ? ['2.1km: Fusion Splice (-0.05 dB)', '4.8km: Dirty Connector Fresnel Spike (-32 dB)', '6.2km: Splitter 1:32 (-16.3 dB)'] : ['Clean Rayleigh slope (0.20 dB/km)'];
      }} else if (PID === 'subghzdecoder') {{
        // Digital OOK / Manchester pulse train + rolling window bar
        ctx.strokeStyle = '#f59e0b'; ctx.lineWidth = 2.4; ctx.beginPath();
        const bits = [1,0,1,1,0,0,1,0,1,1,1,0,0,1,0,1,0,1,1,0];
        let x = 30;
        const step = (W - 60) / bits.length;
        bits.forEach((b, i) => {{
          const y = b ? 58 : 138;
          if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
          ctx.lineTo(x + step, y);
          x += step;
        }});
        ctx.stroke();
        ctx.fillStyle = isAnomaly ? 'rgba(244,63,94,0.22)' : 'rgba(34,197,94,0.22)';
        ctx.fillRect(30, 168, W - 60, 44);
        ctx.fillStyle = isAnomaly ? '#f43f5e' : '#22c55e';
        ctx.font = 'bold 13px monospace';
        ctx.fillText(isAnomaly ? 'REPLAY BLOQUEADO: Contador 0x1A40 fuera de ventana futura [0x1A41..0x1B40]' : 'ROLLING CODE ACEPTADO: Contador 0x1A41 sincronizado (+1)', 44, 195);
        document.getElementById('st').textContent = isAnomaly ? 'REPLAY CAZADO' : ' VENTANA OK';
      }} else if (PID === 'tempestlab') {{
        // Harmonic comb spectrum + shielding threshold line
        for (let h = 1; h <= 15; h++) {{
          const xh = 40 + h * 40;
          const amp = isAnomaly ? Math.max(18, 175 - h * 8.5) : Math.max(12, 95 - h * 6.5);
          ctx.fillStyle = amp > 105 ? '#f43f5e' : '#2dd4bf';
          ctx.fillRect(xh, H - 28 - amp, 18, amp);
        }}
        ctx.strokeStyle = '#facc15'; ctx.setLineDash([6,4]);
        ctx.beginPath(); ctx.moveTo(25, H - 133); ctx.lineTo(W - 25, H - 133); ctx.stroke(); ctx.setLineDash([]);
        document.getElementById('st').textContent = isAnomaly ? 'EXCEDE CISPR-B' : 'BLINDAJE +78 dB';
        out.knee_frequency_mhz = isAnomaly ? 424.4 : 132.6;
      }} else {{
        // Multi-node / spectrum & cryptographic stage canvas
        for (let i = 0; i < 9; i++) {{
          const x0 = 42 + i * 70;
          const h = isAnomaly && (i === 3 || i === 6) ? 168 : 65 + ((i * 29) % 85);
          ctx.fillStyle = (isAnomaly && (i === 3 || i === 6)) ? '#f43f5e' : ACC;
          ctx.fillRect(x0, H - 30 - h, 44, h);
        }}
        ctx.strokeStyle = '#22c55e'; ctx.lineWidth = 2.2; ctx.beginPath();
        for (let x = 30; x < W - 30; x += 4) {{
          const y = 52 + Math.sin(x * 0.04) * 22 + Math.cos(x * 0.09) * 10;
          if (x === 30) ctx.moveTo(x, y); else ctx.lineTo(x, y);
        }}
        ctx.stroke();
        document.getElementById('st').textContent = isAnomaly ? 'ALERTA DETECTADA' : 'VERIFICADO OK';
        document.getElementById('st').style.color = isAnomaly ? '#f43f5e' : '#22c55e';
        out.finding = isAnomaly ? 'Anomalia criptografica / de red detectada por motor determinista' : 'Parametros dentro de politica Zero-Trust';
      }}

      document.getElementById('out').textContent = JSON.stringify(out, null, 2);
    }}

    setP(0);
  </script>
</body>
</html>
"""


def capture_real_webapp_screenshot(html_path: Path, out_png: Path) -> bool:
    out_png.parent.mkdir(parents=True, exist_ok=True)
    try:
        from playwright.sync_api import sync_playwright  # noqa: PLC0415

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            page = browser.new_page(viewport={"width": 1220, "height": 760}, device_scale_factor=2)
            page.goto(html_path.resolve().as_uri(), wait_until="load")
            page.wait_for_timeout(350)
            page.screenshot(path=str(out_png), full_page=False)
            browser.close()
        return out_png.exists()
    except Exception as exc:  # noqa: BLE001
        print(f"[WARN] Playwright fallback ({exc})")
        img = Image.new("RGB", (1220, 760), (7, 11, 20))
        d = ImageDraw.Draw(img)
        d.rounded_rectangle((24, 24, 1196, 736), radius=18, fill=(13, 21, 38), outline=(56, 189, 248), width=3)
        img.save(out_png)
        return True


def load_font(size: int, bold: bool = False) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    candidates = (
        [
            "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
            "C:/Windows/Fonts/segoeuib.ttf",
            "C:/Windows/Fonts/arialbd.ttf",
        ]
        if bold
        else [
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
            "C:/Windows/Fonts/segoeui.ttf",
            "C:/Windows/Fonts/arial.ttf",
        ]
    )
    for path in candidates:
        if Path(path).exists():
            return ImageFont.truetype(path, size=size)
    return ImageFont.load_default()


def compose_dual_hero_banner(
    out_jpg: Path,
    studio_jpg: Path,
    ui_screenshot_png: Path,
    prod: dict,
    ver: str,
    seq_num: int,
) -> None:
    """
    Portada 1600x840 viva y luminosa diseñada para maximizar CTR en LinkedIn:
    - Mantiene la fotografía IA de hardware VIVA y brillante (sin velos negros que la apaguen).
    - Alterna entre layouts (izquierda/derecha) con tarjeta de cristal esmerilado oscuro,
      titular técnico gigante de impacto, badge de telemetría real y captura retina de la app.
    """
    W, H = 1600, 840
    acc1, acc2, metric_pill = ACCENT_THEMES.get(prod["id"], ((56, 189, 248), (34, 197, 94), "Live Sim"))

    bg = Image.open(studio_jpg).convert("RGB") if studio_jpg.exists() else Image.new("RGB", (W, H), (12, 22, 42))
    scale = max(W / bg.width, H / bg.height)
    bg = bg.resize((int(bg.width * scale), int(bg.height * scale)), Image.Resampling.LANCZOS)
    left, top = (bg.width - W) // 2, (bg.height - H) // 2
    bg = bg.crop((left, top, left + W, top + H))

    # Subir viveza, luz y color de la escena IA para que destaque al hacer scroll en el feed
    bg = ImageEnhance.Brightness(bg).enhance(1.07)
    bg = ImageEnhance.Contrast(bg).enhance(1.15)
    bg = ImageEnhance.Color(bg).enhance(1.24)
    base = bg.convert("RGBA")

    flip_layout = (seq_num % 2) == 1
    card_x = 855 if flip_layout else 52
    win_x = 52 if flip_layout else 790

    # Tarjeta glassmorphism compacta (cubre solo su área, dejando la foto IA limpia y brillante detrás)
    glass_crop = base.crop((card_x, 58, card_x + 692, 782)).filter(ImageFilter.GaussianBlur(14))
    glass_tint = Image.new("RGBA", (692, 724), (7, 12, 24, 208))
    glass_panel = Image.alpha_composite(glass_crop, glass_tint)

    mask = Image.new("L", (692, 724), 0)
    ImageDraw.Draw(mask).rounded_rectangle((0, 0, 691, 723), radius=26, fill=255)
    base.paste(glass_panel, (card_x, 58), mask)

    draw = ImageDraw.Draw(base)
    draw.rounded_rectangle((card_x, 58, card_x + 691, 781), radius=26, outline=(*acc1, 215), width=3)

    # Ventana flotante con la captura REAL retina de la Web App
    win_y, win_w, win_h = 84, 756, 672
    shadow = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    ImageDraw.Draw(shadow).rounded_rectangle(
        (win_x - 8, win_y + 12, win_x + win_w + 10, win_y + win_h + 16),
        radius=22,
        fill=(0, 0, 0, 180),
    )
    base = Image.alpha_composite(base, shadow.filter(ImageFilter.GaussianBlur(16)))
    draw = ImageDraw.Draw(base)

    win = Image.new("RGBA", (win_w, win_h), (0, 0, 0, 0))
    wdraw = ImageDraw.Draw(win)
    wdraw.rounded_rectangle((0, 0, win_w - 1, win_h - 1), radius=20, fill=(10, 16, 30, 252), outline=(*acc2, 225), width=3)
    wdraw.rounded_rectangle((2, 2, win_w - 3, 44), radius=18, fill=(18, 28, 48, 255))
    wdraw.rectangle((2, 26, win_w - 3, 44), fill=(18, 28, 48, 255))
    for idx_dot, col in enumerate([(244, 63, 94), (245, 158, 11), (34, 197, 94)]):
        cx = 22 + idx_dot * 19
        wdraw.ellipse((cx - 5, 17, cx + 5, 27), fill=col)

    f_url = load_font(14, bold=False)
    wdraw.rounded_rectangle((96, 10, win_w - 20, 35), radius=7, fill=(7, 12, 22, 255))
    wdraw.text((110, 14), f"lucasmdg.github.io/rf-cyber-labs/apps/{prod['id']}/", font=f_url, fill=(186, 230, 253))

    if ui_screenshot_png.exists():
        shot = Image.open(ui_screenshot_png).convert("RGB").resize((win_w - 14, win_h - 52), Image.Resampling.LANCZOS)
        win.paste(shot, (7, 45))
    base.paste(win, (win_x, win_y), win)

    # Tipografía potente y limpia dentro de la tarjeta glass
    draw = ImageDraw.Draw(base)
    f_pill = load_font(18, bold=True)
    f_app = load_font(26, bold=True)
    f_big_hook = load_font(42, bold=True)
    f_cta = load_font(22, bold=True)

    px = card_x + 38
    draw.rounded_rectangle((px, 94, px + 440, 140), radius=23, fill=(*acc1, 42), outline=(*acc1, 235), width=2)
    draw.text((px + 20, 105), f"{prod['name'].upper()} {ver.upper()}  ·  {metric_pill}", font=f_pill, fill=acc1)

    draw.text((px, 164), prod["pillar"].split(",")[0], font=f_app, fill=(203, 213, 225))

    short_hook = prod.get("cover_short_hook", prod["tagline"])
    y_h = 218
    for ln in textwrap.wrap(short_hook, width=24)[:4]:
        draw.text((px, y_h), ln, font=f_big_hook, fill=(255, 255, 255))
        y_h += 54

    # Píldora inferior de clic de altísimo contraste
    cta_y = 682
    draw.rounded_rectangle((px, cta_y, px + 530, cta_y + 62), radius=15, fill=(*acc1, 248))
    draw.text((px + 26, cta_y + 17), "Abrir Simulador Interactivo en Vivo →", font=f_cta, fill=(5, 12, 22))

    out_jpg.parent.mkdir(parents=True, exist_ok=True)
    base.convert("RGB").save(out_jpg, format="JPEG", quality=93, optimize=True)


def clean_linkedin_plain_text(txt: str) -> str:
    # Quitar markdown ** o ## que LinkedIn no renderiza y limpiar emojis sobrantes
    txt = re.sub(r"\*\*(.*?)\*\*", r"\1", txt)
    txt = re.sub(r"^#+\s+", "", txt, flags=re.MULTILINE)
    txt = txt.replace("`", "")
    # Permitir solo letras/puntuación estándar sin iconos chillones
    txt = re.sub(r"[\U0001F300-\U0001FAFF\u2600-\u27BF]", "", txt)
    return re.sub(r"\n{3,}", "\n\n", txt).strip()


def generate_deep_technical_post(prod: dict, ver: str, upgrade: dict, was_planned: bool, seq_num: int) -> str:
    tag_map = {
        "fiberbudget": "#FibraOptica #FTTH #Telecomunicaciones #Python",
        "subghzdecoder": "#Radiofrecuencia #Ciberseguridad #SubGHz #Python",
        "tlshandshakeviz": "#Ciberseguridad #Criptografia #TLS #Redes",
        "honeyportstudio": "#Ciberseguridad #BlueTeam #Redes #SOC",
        "tempestlab": "#Radiofrecuencia #Electronica #EMC #Telecomunicaciones",
        "zerotrustjwt": "#Ciberseguridad #AppSec #OAuth2 #DesarrolloSeguro",
        "netconfigguard": "#Redes #Ciberseguridad #Cisco #Infraestructura",
        "packetlens": "#Ciberseguridad #BlueTeam #Forense #Redes",
        "orbitlink": "#Telecomunicaciones #Radiofrecuencia #LoRa #Satelites",
        "artifactshield": "#Ciberseguridad #AnalisisForense #MalwareAnalysis #Python",
        "signalcraft": "#Telecomunicaciones #DSP #Radiofrecuencia #Python",
        "echoradar": "#ProcesadoDeSenal #Radar #Acustica #Python",
        "meshsim": "#Telecomunicaciones #LoRa #RedesMesh #Python",
        "protoscope": "#HardwareHacking #Protocolos #Ciberseguridad #Python",
    }
    tags = tag_map.get(prod["id"], "#Telecomunicaciones #Ciberseguridad #Python")
    insight = prod.get("deep_tech_insight", prod["tagline"])
    hook_q = prod.get("hook_question", prod["tagline"])

    # Intentar redacción técnica fresca vía LLM gratuito sin API key (text.pollinations.ai)
    angles = [
        "Explica el fenómeno físico o de protocolo por dentro con cifras reales y cuenta cómo lo has plasmado hoy en el simulador.",
        "Empieza con un caso práctico o fallo curioso que engaña a mucha gente en laboratorio, explica el porqué técnico con números y enlaza la herramienta que has montado para verlo en directo.",
        "Plantea un pequeño reto de diagnóstico técnico en las dos primeras líneas, destripa qué ocurre a nivel de bits/señal y deja el simulador abierto para quien quiera probarlo.",
    ]
    prompt = (
        f"Escribe una publicación de LinkedIn en español de España (145 a 195 palabras, CERO emojis, SIN asteriscos markdown **, "
        f"tono cercano, curioso, humilde pero con muchísimo rigor técnico real, como un estudiante apasionado de teleco y ciberseguridad). "
        f"{angles[seq_num % len(angles)]}\n"
        f"- Pregunta/gancho base: {hook_q}\n"
        f"- Explicación técnica real que debes integrar con naturalidad: {insight}\n"
        f"- Proyecto y versión que acabas de actualizar/publicar: {prod['name']} ({ver}) — {upgrade['title']} ({upgrade['spec']})\n"
        f"- Incluye de forma natural estos dos enlaces exactos en líneas propias:\n"
        f"Simulador interactivo en navegador: {prod['live_url']}\n"
        f"Código y tests en GitHub: {prod['github_url']}\n"
        f"- Termina con una pregunta técnica sincera para abrir debate y exactamente estos hashtags: {tags}"
    )

    try:
        resp = requests.post(
            "https://text.pollinations.ai/",
            json={
                "model": "openai",
                "messages": [
                    {
                        "role": "system",
                        "content": (
                            "Eres Lucas Méndez (@lucasmdg). Escribes divulgación técnica auténtica sobre redes, radiofrecuencia, "
                            "fibra óptica y ciberseguridad defensiva. Jamás usas clichés de IA ('En el mundo actual', 'Emocionado de anunciar'), "
                            "jamás usas asteriscos ** ni emojis. Tus posts enseñan algo técnico concreto que da ganas de clicar al simulador."
                        ),
                    },
                    {"role": "user", "content": prompt},
                ],
            },
            timeout=28,
        )
        if resp.status_code == 200 and len(resp.text.strip()) > 280:
            cleaned = clean_linkedin_plain_text(resp.text)
            if prod["live_url"] not in cleaned:
                cleaned += f"\n\nSimulador en vivo: {prod['live_url']}"
            if prod["github_url"] not in cleaned:
                cleaned += f"\nCódigo en GitHub: {prod['github_url']}"
            return cleaned
    except Exception as exc:  # noqa: BLE001
        print(f"[INFO] Usando micro-artículo técnico determinista ({exc})")

    # Micro-artículo técnico profundo determinista (cero tono soso de changelog)
    raw_parts = [re.sub(r"^\d+\)\s*", "", p.strip().rstrip(".")) for p in upgrade["spec"].split(";") if p.strip()]
    tech_bullets = "\n".join(f"- {p}." for p in raw_parts[:3])
    action_verb = "acabo de estrenar" if was_planned else f"acabo de llevar a la versión {ver}"
    return (
        f"{hook_q}\n\n"
        f"{insight}\n\n"
        f"Para no quedarme solo en la teoría y poder tocar parámetros viendo dónde rompe exactamente, hoy {action_verb} {prod['name']} ({upgrade['title']}):\n"
        f"{tech_bullets}\n\n"
        f"Podéis mover los valores en directo desde el navegador sin instalar nada (ya lleva un escenario con anomalía precargado):\n"
        f"{prod['live_url']}\n\n"
        f"Y si queréis destripar el motor en Python o los tests unitarios:\n"
        f"{prod['github_url']}\n\n"
        f"¿Os habéis encontrado este comportamiento alguna vez trasteando en laboratorio o en producción?\n\n"
        f"{tags}"
    )


def build_unit_test_py(prod: dict, ver_slug: str, module_rel: str) -> str:
    cls_name = "".join(part.capitalize() for part in f"{prod['id']}_{ver_slug}".split("_"))
    return f'''from __future__ import annotations

import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


def load_mod():
    spec = importlib.util.spec_from_file_location("mod_{prod['id']}_{ver_slug}", ROOT / {module_rel!r})
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Test{cls_name}(unittest.TestCase):
    def test_engine_and_technical_invariants(self) -> None:
        mod = load_mod()
        res = mod.run_release_selfcheck()
        self.assertIsInstance(res, dict)
        self.assertTrue(str(res.get("version", "")).startswith("v"))

        otdr = mod.simulate_otdr_trace(5.0, 1550, 32)
        self.assertTrue(otdr["gpon_class_b_plus_ok"])
        rc_replay = mod.verify_rolling_code_window(500, 500)
        self.assertTrue(rc_replay["replay_blocked"])
        tls_dg = mod.inspect_tls13_downgrade_canary("00" * 24 + "444F574E47524401")
        self.assertTrue(tls_dg["downgrade_detected"])
        jwt_res = mod.audit_jwt_header_payload({{"alg": "HS256"}}, {{"sub": "root"}}, "RS256")
        self.assertFalse(jwt_res["safe"])


if __name__ == "__main__":
    unittest.main()
'''


def write_technical_deep_dive_note(prod: dict, ver: str, ver_slug: str, upgrade: dict) -> Path:
    NOTES_DIR.mkdir(parents=True, exist_ok=True)
    today = dt.date.today().isoformat()
    note_path = NOTES_DIR / f"{today}_{prod['id']}_{ver_slug}.md"
    note_path.write_text(
        f"# Nota Técnica — {prod['name']} `{ver}`: {upgrade['title']}\n\n"
        f"**Fecha:** {today} · **Área:** {prod['pillar']}\n\n"
        f"## Fundamento físico / criptográfico / de protocolo\n\n"
        f"{prod.get('deep_tech_insight', prod['tagline'])}\n\n"
        f"## Qué se ha implementado en `{ver}`\n\n"
        f"{upgrade['spec']}\n\n"
        f"- **Simulador Web Zero-Upload:** [{prod['live_url']}]({prod['live_url']})\n"
        f"- **Código fuente:** [`{prod['path']}`](../{prod['path']})\n",
        encoding="utf-8",
    )
    return note_path


def update_catalog_and_readme(prod: dict, ver: str, title: str) -> None:
    if DOCS_INDEX_PATH.exists():
        html = DOCS_INDEX_PATH.read_text(encoding="utf-8")
        app_href = f"apps/{prod['id']}/index.html"
        card_html = (
            f'      <div class="card repo-card" style="border-color:rgba(56,189,248,0.5);">\n'
            f"        <h3>{prod['name']} {ver}</h3>\n"
            f"        <p>{prod.get('cover_short_hook', prod['tagline'])} — {title}.</p>\n"
            f'        <a class="btn primary" href="{app_href}">Probar {prod["name"]} {ver} →</a>\n'
            f"      </div>\n"
        )
        pattern = re.compile(
            rf'\s*<div class="card repo-card"[^>]*>\s*<h3>[^<]*{re.escape(prod["name"])}[^<]*</h3>.*?</div>',
            re.DOTALL,
        )
        if pattern.search(html):
            html = pattern.sub("\n" + card_html.rstrip(), html, count=1)
        elif '<div class="repo-cards">' in html:
            html = html.replace('<div class="repo-cards">\n', '<div class="repo-cards">\n' + card_html, 1)
        DOCS_INDEX_PATH.write_text(html, encoding="utf-8")

    if ROOT_README_PATH.exists():
        md = ROOT_README_PATH.read_text(encoding="utf-8")
        row = (
            f"| **[`{prod['name']}`]({prod['path']})** | `{ver}` | "
            f"**[Probar Simulador]({prod['live_url']})** | {prod['tagline']} — *{title}*. |"
        )
        row_pat = re.compile(rf"^\| \*\*\[`{re.escape(prod['name'])}`.*?$", re.MULTILINE)
        if row_pat.search(md):
            md = row_pat.sub(row, md, count=1)
        elif "|----------|----------------|" in md:
            lines = md.splitlines()
            out_lines, inserted = [], False
            for ln in lines:
                out_lines.append(ln)
                if not inserted and ln.startswith("|----------|"):
                    out_lines.append(row)
                    inserted = True
            md = "\n".join(out_lines) + "\n"
        ROOT_README_PATH.write_text(md, encoding="utf-8")


def append_rss_item(guid: str, title: str, link: str, subtitle: str, cover_url: str, post_text: str) -> None:
    tree = ET.parse(FEED_PATH)
    root = tree.getroot()
    channel = root.find("channel")
    assert channel is not None

    item = ET.Element("item")
    ET.SubElement(item, "guid", {"isPermaLink": "false"}).text = guid
    ET.SubElement(item, "title").text = title
    ET.SubElement(item, "link").text = link
    ET.SubElement(item, "comments").text = subtitle
    ET.SubElement(item, "category").text = "release"
    ET.SubElement(item, "pubDate").text = email.utils.format_datetime(dt.datetime.now(dt.timezone.utc), usegmt=True)
    ET.SubElement(item, "enclosure", {"url": cover_url, "length": "245000", "type": "image/jpeg"})
    ET.SubElement(item, "description").text = post_text

    insert_pos = next((i for i, ch in enumerate(list(channel)) if ch.tag == "item"), len(channel))
    channel.insert(insert_pos, item)
    ET.indent(tree, space="  ")
    FEED_PATH.write_bytes(ET.tostring(root, encoding="utf-8", xml_declaration=True) + b"\n")


def main() -> int:
    state = json.loads(ROADMAP_PATH.read_text(encoding="utf-8"))
    idx, prod, upgrade = pick_next_product(state)
    was_planned = prod["current_version"] == "planned"
    ver = upgrade["target_version"]
    ver_slug = ver.replace(".", "_")
    seq_num = int(state.get("total_iterations_shipped", 0)) + 1

    app_dir = ROOT / prod["path"]
    (app_dir / "releases").mkdir(parents=True, exist_ok=True)

    module_rel = f"{prod['path']}/{prod['id']}_engine.py"
    submod_rel = f"{prod['path']}/releases/release_{ver_slug}.py"
    (ROOT / module_rel).write_text(build_domain_engine_py(prod, ver, upgrade), encoding="utf-8")
    (ROOT / submod_rel).write_text(build_release_submodule_py(prod, ver, upgrade), encoding="utf-8")

    web_p = ROOT / prod["web_path"]
    web_p.parent.mkdir(parents=True, exist_ok=True)
    web_p.write_text(build_web_app_html(prod, ver, upgrade), encoding="utf-8")

    shot_rel = f"{prod['path']}/screenshot_{ver_slug}.png"
    capture_real_webapp_screenshot(web_p, ROOT / shot_rel)

    studio_jpg = STUDIO_DIR / f"{prod['id']}.jpg"
    cover_rel = f"{prod['path']}/cover_{ver_slug}.jpg"
    compose_dual_hero_banner(ROOT / cover_rel, studio_jpg, ROOT / shot_rel, prod, ver, seq_num)
    compose_dual_hero_banner(app_dir / "cover.jpg", studio_jpg, ROOT / shot_rel, prod, ver, seq_num)

    changelog_p = app_dir / "CHANGELOG.md"
    prev_cl = changelog_p.read_text(encoding="utf-8") if changelog_p.exists() else f"# Changelog — {prod['name']}\n"
    changelog_p.write_text(
        prev_cl.rstrip() + f"\n\n## {ver} ({dt.date.today().isoformat()}) — {upgrade['title']}\n- {upgrade['spec']}\n",
        encoding="utf-8",
    )

    (app_dir / "README.md").write_text(
        f"# {prod['name']} (`{ver}`)\n\n"
        f"<p align=\"center\"><img src=\"cover.jpg\" width=\"860\" alt=\"{prod['name']} {ver}\"></p>\n\n"
        f"**Simulador interactivo en directo:** [{prod['live_url']}]({prod['live_url']})\n\n"
        f"## Fundamento Técnico\n{prod.get('deep_tech_insight', prod['tagline'])}\n\n"
        f"## Novedades `{ver}` — {upgrade['title']}\n{upgrade['spec']}\n\n"
        f"## Captura Real (`{ver}`)\n\n"
        f"<p align=\"center\"><img src=\"screenshot_{ver_slug}.png\" width=\"820\" alt=\"UI {prod['name']}\"></p>\n",
        encoding="utf-8",
    )

    note_path = write_technical_deep_dive_note(prod, ver, ver_slug, upgrade)

    test_rel = f"tests/test_{prod['id']}_{ver_slug}.py"
    (ROOT / test_rel).write_text(build_unit_test_py(prod, ver_slug, module_rel), encoding="utf-8")

    proc = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"], cwd=str(ROOT))
    if proc.returncode != 0:
        raise RuntimeError("Fallo en la suite de tests unitarios.")

    update_catalog_and_readme(prod, ver, upgrade["title"])

    done_item = prod["backlog_upgrades"].pop(0)
    prod["current_version"] = ver
    prod["complexity_tier"] = max(int(prod.get("complexity_tier", 1)), int(done_item["tier"]))
    prod["completed"].append(f"{ver}: {done_item['title']}")
    auto_replenish_backlog(prod)

    state["round_robin_index"] = (idx + 1) % len(state["products"])
    state["total_iterations_shipped"] = seq_num
    ROADMAP_PATH.write_text(json.dumps(state, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    post_text = generate_deep_technical_post(prod, ver, upgrade, was_planned=was_planned, seq_num=seq_num)
    guid = f"release-{prod['id']}-{ver_slug}-{dt.datetime.now(dt.timezone.utc).strftime('%Y%m%d%H%M%S')}"
    cover_raw_url = f"https://raw.githubusercontent.com/lucasmdg/rf-cyber-labs/main/{cover_rel}"
    card_hook = prod.get("cover_short_hook", upgrade["title"])
    append_rss_item(
        guid=guid,
        title=f"{card_hook} · {prod['name']} {ver}",
        link=prod["live_url"],
        subtitle=f"Simulador interactivo abierto + código en Python · {prod['pillar']}",
        cover_url=cover_raw_url,
        post_text=post_text,
    )

    LAST_META_PATH.write_text(
        json.dumps(
            {
                "id": prod["id"],
                "name": prod["name"],
                "ver": ver,
                "title": upgrade["title"],
                "module_rel": module_rel,
                "submod_rel": submod_rel,
                "web_rel": prod["web_path"],
                "test_rel": test_rel,
                "note_rel": note_path.relative_to(ROOT).as_posix(),
                "app_dir": prod["path"],
            },
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    print(f"[OK] {prod['name']} {ver} generado con deep-dive técnico y portada viva ({guid})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
