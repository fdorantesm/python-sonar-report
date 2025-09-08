# sonar_summary.py
import os, sys, argparse, math, textwrap, datetime, requests

BASE = "https://sonarcloud.io"

def req(path, params):
    token = os.getenv("SONARCLOUD_TOKEN")
    if not token:
        sys.exit("Falta SONARCLOUD_TOKEN en el entorno.")
    r = requests.get(f"{BASE}{path}", params=params, headers={"Authorization": f"Bearer {token}"}, timeout=30)
    if r.status_code != 200:
        sys.exit(f"Error {r.status_code} {path}: {r.text[:300]}")
    return r.json()

def get_measures(project):
    metrics = "bugs,vulnerabilities,code_smells,coverage,duplicated_lines_density,reliability_rating,security_rating,sqale_index"
    j = req("/api/measures/component", {"component": project, "metricKeys": metrics})
    measures = j.get("component", {}).get("measures", []) or []
    # Normalizar a dict
    out = {}
    for m in measures:
        v = m.get("value") or (m.get("period", {}) or {}).get("value")
        out[m["metric"]] = v
    return out

def get_issues(project, author=None, statuses=("OPEN","CONFIRMED"), branch=None, page_size=500, max_pages=50):
    params = {
        "projects": project,
        "statuses": ",".join(statuses),
        "ps": page_size,
        "p": 1,
        "facets": "severities,types",
        "additionalFields": "_all",
        "sort": "SEVERITY",
    }
    if author:
        params["authors"] = author
    if branch:
        params["branch"] = branch
    j = req("/api/issues/search", params)
    total = j.get("total", 0)
    issues = j.get("issues", []) or []
    pages = min(max_pages, math.ceil(total / page_size))
    for p in range(2, pages + 1):
        params["p"] = p
        jp = req("/api/issues/search", params)
        issues.extend(jp.get("issues", []) or [])
    # Facets
    facets = {"severities": {}, "types": {}}
    for f in (j.get("facets") or []):
        if f.get("property") in ("severities", "types"):
            facets[f["property"]] = {v["val"]: int(v["count"]) for v in f.get("values", [])}
    return issues, total, facets

def md_table(headers, rows):
    line = "| " + " | ".join(headers) + " |"
    sep  = "| " + " | ".join(["---"]*len(headers)) + " |"
    body = "\n".join("| " + " | ".join(str(c) if c is not None else "" for c in r) + " |" for r in rows)
    return "\n".join([line, sep, body]) if rows else "\n".join([line, sep])

def shorten(s, n=140):
    if not s: return ""
    s = " ".join(s.split())
    return s if len(s) <= n else s[: n-1] + "…"

def main():
    ap = argparse.ArgumentParser(description="Genera un resumen Markdown de SonarCloud para incidencias (opcionalmente filtradas por autor).")
    ap.add_argument("--project", required=True, help="Project key/id en SonarCloud")
    ap.add_argument("--author", help="Email o autor SCM opcional (filtra incidencias por este autor)")
    ap.add_argument("--branch", help="Rama opcional")
    ap.add_argument("--statuses", default="OPEN,CONFIRMED", help="Comma list. Ej: OPEN,CONFIRMED,REOPENED")
    ap.add_argument("--out", default="sonar-summary.md")
    args = ap.parse_args()

    statuses = tuple(x.strip() for x in args.statuses.split(",") if x.strip())

    measures = get_measures(args.project)
    issues, total, facets = get_issues(args.project, args.author, statuses=statuses, branch=args.branch)

    # Filtrar incidencias por autor explícitamente (por si la API devuelve más de uno)
    if args.author:
        issues = [it for it in issues if it.get("author") == args.author]
    total = len(issues)

    now = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")
    title = f"# SonarCloud summary · {args.project}\n\nGenerado: {now}\n\n"
    if args.branch:
        title += f"Rama: `{args.branch}`\n\n"
    
    if args.author:
        title += f"Autor filtrado: `{args.author}` · Status: `{','.join(statuses)}`\n\n"
    else:
        title += f"Todos los autores · Status: `{','.join(statuses)}`\n\n"

    # Métricas
    metrics_rows = [[k, measures.get(k, "")] for k in [
        "bugs","vulnerabilities","code_smells","coverage","duplicated_lines_density","reliability_rating","security_rating","sqale_index"
    ]]
    md = [title, "## Métricas\n", md_table(["Métrica","Valor"], metrics_rows), "\n"]

    # Totales
    md += ["## Incidencias\n", f"Total issues: **{total}**\n\n"]

    # Facets
    sev_rows = sorted([(k, v) for k, v in facets.get("severities", {}).items()], key=lambda x: x[0])
    type_rows = sorted([(k, v) for k, v in facets.get("types", {}).items()], key=lambda x: x[0])
    md += ["### Por severidad\n", md_table(["Severidad","Conteo"], sev_rows), "\n\n"]
    md += ["### Por tipo\n", md_table(["Tipo","Conteo"], type_rows), "\n\n"]

    # Top N issues
    md += ["## Top 50 issues por severidad\n"]
    top = issues[:50]
    rows = []
    for it in top:
        file = it.get("component","").split(":")[-1]
        line = it.get("line") or ""
        rows.append([
            it.get("severity",""),
            it.get("type",""),
            it.get("rule",""),
            f"{file}:{line}" if line else file,
            shorten(it.get("message",""))
        ])
    md += [md_table(["Sev","Tipo","Regla","Archivo:Línea","Mensaje"], rows), "\n\n"]

    # Acciones sugeridas
    md += ["## Guía para Copilot\n",
           "1. Enumera riesgos clave en 5 bullets.\n",
           "2. Propón fixes por regla, con ejemplos de código.\n",
           "3. Planifica en 1–2 sprints, empezando por `BLOCKER` y `CRITICAL`.\n",
           "4. Mantén referencias `archivo:línea`.\n"]

    with open(args.out, "w", encoding="utf-8") as f:
        f.write("".join(md))

    print(f"OK -> {args.out}")

if __name__ == "__main__":
    main()
