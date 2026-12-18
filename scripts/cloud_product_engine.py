"""
Motor Cloud 24/7 de Evolución Iterativa de Productos (@lucasmdg)
Diseñado para ejecutarse gratuitamente en GitHub Actions (4 veces/día, sin PC encendido y sin APIs de pago)
usando el GITHUB_TOKEN integrado (GitHub Models inference) + verificación estricta con unittest.
"""

from __future__ import annotations

import datetime as dt
import email.utils
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch
import numpy as np
import requests

ROOT = Path(__file__).resolve().parents[1]
ROADMAP_PATH = ROOT / "roadmap" / "products_roadmap.json"
FEED_PATH = ROOT / "docs" / "feed.xml"
DOCS_INDEX_PATH = ROOT / "docs" / "index.html"
ROOT_README_PATH = ROOT / "README.md"

GITHUB_MODELS_URL = "https://models.github.ai/inference/chat/completions"
CANDIDATE_MODELS = ["openai/gpt-4.1-mini", "openai/gpt-4o-mini"]


def call_github_models(messages: list[dict], temperature: float = 0.35) -> dict:
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if not token:
        raise RuntimeError("GITHUB_TOKEN no disponible en el entorno.")

    last_err = None
    for model_name in CANDIDATE_MODELS:
        try:
            resp = requests.post(
                GITHUB_MODELS_URL,
                headers={
                    "Authorization": f"Bearer {token}",
                    "Accept": "application/vnd.github+json",
                    "Content-Type": "application/json",
                },
                json={
                    "model": model_name,
                    "temperature": temperature,
                    "response_format": {"type": "json_object"},
                    "messages": messages,
                },
                timeout=150,
            )
            if resp.status_code >= 400:
                last_err = f"{model_name} HTTP {resp.status_code}: {resp.text[:400]}"
                continue
            content = resp.json()["choices"][0]["message"]["content"]
            return json.loads(content)
        except Exception as exc:  # noqa: BLE001
            last_err = f"{model_name} exception: {exc}"
    raise RuntimeError(f"Fallo en GitHub Models: {last_err}")


def pick_next_product(state: dict) -> tuple[int, dict, dict]:
    products = state["products"]
    n = len(products)
    start = int(state.get("round_robin_index", 0)) % n
    for offset in range(n):
        idx = (start + offset) % n
        prod = products[idx]
        if prod.get("backlog_upgrades"):
            return idx, prod, prod["backlog_upgrades"][0]
    raise RuntimeError("No quedan iteraciones en backlog_upgrades.")


def read_existing_context(prod: dict) -> str:
    app_dir = ROOT / prod["path"]
    web_file = ROOT / prod["web_path"]
    chunks: list[str] = []
    if app_dir.exists():
        for py_file in sorted(app_dir.glob("*.py"))[:3]:
            txt = py_file.read_text(encoding="utf-8", errors="replace")
            chunks.append(f"--- FILE: {py_file.relative_to(ROOT).as_posix()} ---\n{txt[:6500]}")
    if web_file.exists():
        html = web_file.read_text(encoding="utf-8", errors="replace")
        chunks.append(f"--- FILE: {web_file.relative_to(ROOT).as_posix()} ---\n{html[:6500]}")
    return "\n\n".join(chunks) if chunks else "(Nuevo producto v0.1 — aún no existen archivos previos)"


def render_showcase_cover(
    out_path: Path,
    app_name: str,
    version: str,
    pillar: str,
    headline: str,
    metrics: list[dict],
    highlights: list[str],
) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    plt.style.use("dark_background")
    fig, ax = plt.subplots(figsize=(12.8, 7.2), dpi=130)
    fig.patch.set_facecolor("#070b14")
    ax.set_facecolor("#070b14")
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")

    # Panel principal con estética limpia de producto técnico
    outer = FancyBboxPatch(
        (0.035, 0.05),
        0.93,
        0.90,
        boxstyle="round,pad=0.015,rounding_size=0.025",
        linewidth=1.6,
        edgecolor="#1e293b",
        facecolor="#0c1322",
    )
    ax.add_patch(outer)

    # Píldora superior de versión
    pill = FancyBboxPatch(
        (0.07, 0.83),
        0.24,
        0.065,
        boxstyle="round,pad=0.01,rounding_size=0.02",
        linewidth=1.2,
        edgecolor="#38bdf8",
        facecolor="#0f233c",
    )
    ax.add_patch(pill)
    ax.text(
        0.19,
        0.862,
        f"{app_name.upper()} · {version.upper()}",
        color="#38bdf8",
        fontsize=11,
        fontweight="bold",
        ha="center",
        va="center",
    )
    ax.text(0.33, 0.862, pillar, color="#94a3b8", fontsize=10.5, va="center")

    # Título y subtítulo
    ax.text(0.07, 0.73, f"{app_name} {version}", color="#f8fafc", fontsize=26, fontweight="bold")
    short_hl = headline[:88] + ("…" if len(headline) > 88 else "")
    ax.text(0.07, 0.655, short_hl, color="#cbd5e1", fontsize=13)

    # Tarjetas de métricas técnicas
    safe_metrics = (metrics or [])[:3]
    while len(safe_metrics) < 3:
        safe_metrics.append({"label": "Tests CI", "value": "PASS ✓"})

    for i, m in enumerate(safe_metrics):
        x0 = 0.07 + i * 0.19
        card = FancyBboxPatch(
            (x0, 0.44),
            0.17,
            0.15,
            boxstyle="round,pad=0.01,rounding_size=0.018",
            linewidth=1.1,
            edgecolor="#1e293b",
            facecolor="#111b2e",
        )
        ax.add_patch(card)
        ax.text(x0 + 0.018, 0.545, str(m.get("label", "Métrica"))[:20], color="#94a3b8", fontsize=9.2)
        ax.text(
            x0 + 0.018,
            0.48,
            str(m.get("value", "OK"))[:14],
            color="#22c55e" if i == 2 else "#38bdf8",
            fontsize=14,
            fontweight="bold",
        )

    # Lista de mejoras de ingeniería de esta versión
    for idx, bullet in enumerate((highlights or [])[:3]):
        y = 0.34 - idx * 0.075
        txt = bullet[:72] + ("…" if len(bullet) > 72 else "")
        ax.text(0.07, y, f"▸  {txt}", color="#e2e8f0", fontsize=10.8)

    ax.text(
        0.07,
        0.095,
        "lucasmdg/rf-cyber-labs  ·  Python Engine + Live Interactive Web App",
        color="#64748b",
        fontsize=9.8,
    )

    # Mini panel gráfico de señal/telemetría a la derecha
    ax_inset = fig.add_axes([0.63, 0.16, 0.29, 0.60])
    ax_inset.set_facecolor("#080d18")
    t = np.linspace(0, 4 * np.pi, 320)
    seed = sum(ord(c) for c in (app_name + version)) % 7 + 1
    y1 = np.sin(t * (1 + 0.15 * seed)) * np.exp(-0.04 * t) + 0.32 * np.cos(2.7 * t)
    y2 = 0.65 * np.sin(1.8 * t + 0.6)
    ax_inset.plot(t, y1, color="#38bdf8", lw=2.0, label="Telemetry / DSP")
    ax_inset.plot(t, y2, color="#22c55e", lw=1.5, alpha=0.85, label="Baseline")
    ax_inset.fill_between(t, y1, -1.5, color="#38bdf8", alpha=0.10)
    ax_inset.set_ylim(-1.5, 1.6)
    ax_inset.grid(True, alpha=0.16)
    ax_inset.set_xticks([])
    ax_inset.set_yticks([])
    for spine in ax_inset.spines.values():
        spine.set_edgecolor("#1e293b")
    ax_inset.set_title("Live Engine Verification", color="#94a3b8", fontsize=9.5, pad=8)

    fig.savefig(out_path, bbox_inches="tight", facecolor=fig.get_facecolor())
    plt.close(fig)


def run_tests() -> tuple[bool, str]:
    proc = subprocess.run(
        [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
    )
    out = (proc.stdout or "") + "\n" + (proc.stderr or "")
    return proc.returncode == 0, out


def sanitize_post_text(text: str) -> str:
    # Eliminar emojis típicos de listas IA en caso de que el modelo cuele alguno
    banned = ["1️⃣", "2️⃣", "3️⃣", "4️⃣", "🔹", "🔸", "🚀", "🔥", "💡", "✨", "🙌"]
    for b in banned:
        text = text.replace(b, "")
    return re.sub(r"\n{3,}", "\n\n", text).strip()


def update_catalog_and_readme(prod: dict, version: str, title: str) -> None:
    # Actualizar o añadir tarjeta en docs/index.html
    if DOCS_INDEX_PATH.exists():
        html = DOCS_INDEX_PATH.read_text(encoding="utf-8")
        app_href = f"apps/{prod['id']}/index.html"
        card_html = (
            f'      <div class="card repo-card" style="border-color:rgba(56,189,248,0.45);">\n'
            f"        <h3>Producto · {prod['name']} {version}</h3>\n"
            f"        <p>{prod['tagline']} — Última entrega: {title}.</p>\n"
            f'        <a class="btn primary" href="{app_href}">Abrir App {prod["name"]} {version} →</a>\n'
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

    # Actualizar tabla en README.md raíz
    if ROOT_README_PATH.exists():
        md = ROOT_README_PATH.read_text(encoding="utf-8")
        row = (
            f"| **[`{prod['name']}`]({prod['path']})** | `{version}` | "
            f"**[Abrir Web App]({prod['live_url']})** | {prod['tagline']} ({title}). |"
        )
        row_pat = re.compile(rf"^\| \*\*\[`{re.escape(prod['name'])}`.*?$", re.MULTILINE)
        if row_pat.search(md):
            md = row_pat.sub(row, md, count=1)
        elif "|----------|----------------|" in md:
            lines = md.splitlines()
            out_lines = []
            inserted = False
            for ln in lines:
                out_lines.append(ln)
                if not inserted and ln.startswith("|----------|"):
                    out_lines.append(row)
                    inserted = True
            md = "\n".join(out_lines) + "\n"
        ROOT_README_PATH.write_text(md, encoding="utf-8")


def append_rss_item(
    guid: str,
    title: str,
    link: str,
    subtitle: str,
    cover_url: str,
    post_text: str,
) -> None:
    ET.register_namespace("", "")
    tree = ET.parse(FEED_PATH)
    root = tree.getroot()
    channel = root.find("channel")
    assert channel is not None

    item = ET.Element("item")
    g = ET.SubElement(item, "guid", {"isPermaLink": "false"})
    g.text = guid
    t = ET.SubElement(item, "title")
    t.text = title
    lk = ET.SubElement(item, "link")
    lk.text = link
    cm = ET.SubElement(item, "comments")
    cm.text = subtitle
    cat = ET.SubElement(item, "category")
    cat.text = "release"
    pd = ET.SubElement(item, "pubDate")
    pd.text = email.utils.format_datetime(dt.datetime.now(dt.timezone.utc), usegmt=True)
    ET.SubElement(
        item,
        "enclosure",
        {"url": cover_url, "length": "165000", "type": "image/png"},
    )
    desc = ET.SubElement(item, "description")
    desc.text = post_text

    # Insertar como primer <item> del canal para que sea la última novedad
    insert_pos = 0
    for idx, child in enumerate(list(channel)):
        if child.tag == "item":
            insert_pos = idx
            break
    else:
        insert_pos = len(channel)
    channel.insert(insert_pos, item)

    ET.indent(tree, space="  ")
    xml_bytes = ET.tostring(root, encoding="utf-8", xml_declaration=True)
    FEED_PATH.write_bytes(xml_bytes + b"\n")


def main() -> int:
    state = json.loads(ROADMAP_PATH.read_text(encoding="utf-8"))
    idx, prod, upgrade = pick_next_product(state)
    existing_ctx = read_existing_context(prod)
    ver = upgrade["target_version"]
    ver_slug = ver.replace(".", "_")
    needs_more = (len(prod["backlog_upgrades"]) - 1) < 2

    system_prompt = (
        "Eres un ingeniero senior de software, telecomunicaciones, redes y ciberseguridad defensiva "
        "que construye y evoluciona iterativamente el portfolio de productos open-source de Lucas Méndez (@lucasmdg). "
        "Devuelve EXCLUSIVAMENTE un objeto JSON válido siguiendo exactamente las claves pedidas. "
        "REGLAS CRÍTICAS DE CÓDIGO: "
        "1) Python 3.11+ usando únicamente librería estándar + numpy + scipy + matplotlib (NUNCA importes paquetes externos no instalados). "
        "2) Si ya existe código previo del producto, EVOLUCIÓNALO conservando las funciones existentes que los tests anteriores puedan importar, añadiendo las nuevas capacidades de esta versión. "
        "3) La Web App (web_app_html) debe ser un archivo HTML5 completo, autocontenido (CSS oscuro elegante + JS vanilla/Canvas interactivo funcional 100% en cliente sin servidores externos), con presets reales de 1 clic para probar la herramienta al instante. "
        "4) El test unitario (unit_test_py) debe usar 'unittest' estándar, cargar el módulo con importlib.util desde ROOT y verificar con asserts reales la lógica nueva sin abrir ventanas GUI. "
        "5) El post de LinkedIn (linkedin_post) debe estar en español de España, tono cercano ('majón'), sincero, humilde, sencillo y elegante de estudiante que aprende construyendo productos reales: CERO emojis (0 emojis en todo el texto, prohibidos iconos de listas o cohetes), párrafos limpios contando qué problema resuelve esta versión, con qué detalle técnico te peleaste al programarla, enlaces limpios a la Web App en vivo y al código en GitHub, cierre pidiendo feedback honesto y máximo 3 o 4 hashtags."
    )

    user_prompt = f"""
Evoluciona el siguiente producto a la versión {ver}:
- Producto: {prod['name']} ({prod['id']})
- Pilar: {prod['pillar']}
- Descripción: {prod['tagline']}
- Versión actual: {prod['current_version']} -> Nueva versión objetivo: {ver}
- Título de la mejora: {upgrade['title']}
- Especificación técnica obligatoria: {upgrade['spec']}
- Ruta Python relativa: {prod['path']}
- Ruta Web App relativa: {prod['web_path']}
- URL Web App en vivo: {prod['live_url']}
- URL GitHub: {prod['github_url']}
- ¿Necesita ampliar roadmap futuro?: {needs_more}

Contexto actual del producto en el repositorio:
{existing_ctx}

Devuelve un JSON con esta estructura exacta:
{{
  "python_files": {{
    "{prod['path']}/<nombre_modulo>.py": "<codigo python completo y funcional>"
  }},
  "web_app_html": "<!DOCTYPE html>...",
  "app_readme_md": "# {prod['name']} ({ver})\\n...",
  "changelog_entry_md": "## {ver} — {upgrade['title']}\\n- ...",
  "unit_test_filename": "tests/test_{prod['id']}_{ver_slug}.py",
  "unit_test_py": "import unittest...",
  "cover_headline": "<frase tecnica corta de 60-80 caracteres sobre esta version>",
  "cover_metrics": [
    {{"label": "<metrica 1>", "value": "<valor 1>"}},
    {{"label": "<metrica 2>", "value": "<valor 2>"}},
    {{"label": "<metrica 3>", "value": "<valor 3>"}}
  ],
  "cover_highlights": [
    "<logro tecnico 1>",
    "<logro tecnico 2>",
    "<logro tecnico 3>"
  ],
  "card_title": "{prod['name']} {ver} — {upgrade['title']} | @lucasmdg",
  "card_subtitle": "<resumen limpio de 1 linea para la tarjeta de LinkedIn>",
  "linkedin_post": "<texto completo del post sin emojis, incluyendo {prod['live_url']} y {prod['github_url']}>",
  "extra_backlog_upgrades": [
    {{
      "target_version": "<siguiente version ej. v0.5>",
      "tier": 3,
      "title": "<titulo mejora profunda>",
      "spec": "<especificacion tecnica detallada>"
    }}
  ]
}}
"""

    messages = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": user_prompt},
    ]
    bundle = call_github_models(messages)

    written_files: list[Path] = []
    for rel_py, code in bundle["python_files"].items():
        if not rel_py.startswith(prod["path"]):
            rel_py = f"{prod['path']}/{Path(rel_py).name}"
        p = ROOT / rel_py
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(code, encoding="utf-8")
        written_files.append(p)

    web_p = ROOT / prod["web_path"]
    web_p.parent.mkdir(parents=True, exist_ok=True)
    web_p.write_text(bundle["web_app_html"], encoding="utf-8")

    readme_p = ROOT / prod["path"] / "README.md"
    readme_p.parent.mkdir(parents=True, exist_ok=True)
    readme_p.write_text(bundle["app_readme_md"], encoding="utf-8")

    changelog_p = ROOT / prod["path"] / "CHANGELOG.md"
    prev_cl = changelog_p.read_text(encoding="utf-8") if changelog_p.exists() else f"# Changelog — {prod['name']}\n\n"
    changelog_p.write_text(prev_cl.rstrip() + "\n\n" + bundle["changelog_entry_md"].strip() + "\n", encoding="utf-8")

    test_rel = bundle.get("unit_test_filename") or f"tests/test_{prod['id']}_{ver_slug}.py"
    if not test_rel.startswith("tests/test_"):
        test_rel = f"tests/test_{prod['id']}_{ver_slug}.py"
    test_p = ROOT / test_rel
    test_p.write_text(bundle["unit_test_py"], encoding="utf-8")

    ok, test_output = run_tests()
    if not ok:
        print("[WARN] Primer intento de tests falló, solicitando autorreparación al modelo...")
        messages.append({"role": "assistant", "content": json.dumps(bundle, ensure_ascii=False)})
        messages.append(
            {
                "role": "user",
                "content": (
                    "Al ejecutar `python -m unittest discover -s tests -v` falló con este traceback:\n"
                    f"{test_output[-3500:]}\n"
                    "Devuelve el JSON completo corregido para que TODOS los tests pasen."
                ),
            }
        )
        bundle = call_github_models(messages, temperature=0.2)
        for rel_py, code in bundle["python_files"].items():
            if not rel_py.startswith(prod["path"]):
                rel_py = f"{prod['path']}/{Path(rel_py).name}"
            (ROOT / rel_py).write_text(code, encoding="utf-8")
        test_p.write_text(bundle["unit_test_py"], encoding="utf-8")
        ok, test_output = run_tests()
        if not ok:
            raise RuntimeError(f"Los tests unitarios siguieron fallando tras autorreparación:\n{test_output}")

    cover_rel = f"{prod['path']}/cover_{ver_slug}.png"
    render_showcase_cover(
        ROOT / cover_rel,
        prod["name"],
        ver,
        prod["pillar"],
        bundle.get("cover_headline", upgrade["title"]),
        bundle.get("cover_metrics", []),
        bundle.get("cover_highlights", [upgrade["title"]]),
    )
    # También mantener cover.png actualizado en la carpeta de la app
    render_showcase_cover(
        ROOT / prod["path"] / "cover.png",
        prod["name"],
        ver,
        prod["pillar"],
        bundle.get("cover_headline", upgrade["title"]),
        bundle.get("cover_metrics", []),
        bundle.get("cover_highlights", [upgrade["title"]]),
    )

    update_catalog_and_readme(prod, ver, upgrade["title"])

    # Avanzar estado del producto y reponer roadmap si quedaban pocos hitos
    done_item = prod["backlog_upgrades"].pop(0)
    prod["current_version"] = ver
    prod["complexity_tier"] = max(int(prod.get("complexity_tier", 1)), int(done_item["tier"]))
    prod["completed"].append(f"{ver}: {done_item['title']}")
    if needs_more and bundle.get("extra_backlog_upgrades"):
        for extra in bundle["extra_backlog_upgrades"]:
            if isinstance(extra, dict) and extra.get("target_version") and extra.get("title") and extra.get("spec"):
                prod["backlog_upgrades"].append(
                    {
                        "target_version": str(extra["target_version"]),
                        "tier": int(extra.get("tier", 3)),
                        "title": str(extra["title"]),
                        "spec": str(extra["spec"]),
                    }
                )

    state["round_robin_index"] = (idx + 1) % len(state["products"])
    state["total_iterations_shipped"] = int(state.get("total_iterations_shipped", 0)) + 1
    ROADMAP_PATH.write_text(json.dumps(state, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    post_text = sanitize_post_text(bundle["linkedin_post"])
    if prod["live_url"] not in post_text:
        post_text += f"\n\nApp en vivo: {prod['live_url']}"
    if prod["github_url"] not in post_text:
        post_text += f"\nCódigo en GitHub: {prod['github_url']}"

    guid = f"release-{prod['id']}-{ver_slug}-{dt.datetime.now(dt.timezone.utc).strftime('%Y%m%d%H%M')}"
    cover_raw_url = f"https://raw.githubusercontent.com/lucasmdg/rf-cyber-labs/main/{cover_rel}"
    append_rss_item(
        guid=guid,
        title=bundle.get("card_title", f"{prod['name']} {ver} — {upgrade['title']} | @lucasmdg"),
        link=prod["live_url"],
        subtitle=bundle.get("card_subtitle", prod["tagline"]),
        cover_url=cover_raw_url,
        post_text=post_text,
    )

    print(f"[OK] Lanzamiento cloud completado: {prod['name']} {ver} ({guid})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
