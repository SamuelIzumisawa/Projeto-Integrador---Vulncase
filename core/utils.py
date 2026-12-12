import csv
import io
import json
import re
from difflib import SequenceMatcher

from django.utils import timezone

from .models import CATEGORY, SEVERITY, SEVERITY_ORDER, STATUS, Finding, HistoryEntry

TRACKED = ["title", "severity", "status", "category", "assignee", "owasp", "cwe", "cve", "description", "recommendation"]


def normalize(text):
    return " ".join(re.sub(r"[^\w\s]", " ", (text or "").lower()).split())


def find_similar(project, title, category=None, exclude_pk=None):
    """Deduplicação básica: título quase igual, ou título parecido na mesma categoria."""
    n = normalize(title)
    for f in Finding.objects.filter(project=project):
        if f.pk == exclude_pk:
            continue
        ratio = SequenceMatcher(None, n, normalize(f.title)).ratio()
        if ratio >= 0.85 or (category and f.category == category and ratio >= 0.7):
            return f
    return None


def snapshot(finding):
    out = {}
    for name in TRACKED:
        value = getattr(finding, f"get_{name}_display")() if hasattr(finding, f"get_{name}_display") else getattr(finding, name)
        out[name] = str(value) if value not in (None, "") else "—"
    return out


def log_changes(before, finding, user, comment=""):
    after = snapshot(finding)
    for name in TRACKED:
        if before[name] != after[name]:
            old, new = before[name], after[name]
            if name in ("description", "recommendation"):
                old, new = "(texto)", "(texto alterado)"
            HistoryEntry.objects.create(finding=finding, user=user, field=name, old=old[:300], new=new[:300],
                                        comment=comment if name == "status" else "")


# ---------- importação ----------
SEV_MAP = {**{k: k for k, _ in SEVERITY}, **{v.lower(): k for k, v in SEVERITY},
           "critica": "critical", "alta": "high", "media": "medium", "baixa": "low", "informativa": "info"}
STATUS_MAP = {**{k: k for k, _ in STATUS}, **{v.lower(): k for k, v in STATUS}}
CAT_MAP = {**{k: k for k, _ in CATEGORY}, **{v.lower(): k for k, v in CATEGORY}}


def _row_to_kwargs(row):
    title = (row.get("title") or row.get("titulo") or "").strip()
    if not title:
        raise ValueError("linha sem título")
    sev = SEV_MAP.get(str(row.get("severity") or row.get("severidade") or "medium").strip().lower(), "medium")
    status = STATUS_MAP.get(str(row.get("status") or "open").strip().lower(), "open")
    cat = CAT_MAP.get(str(row.get("category") or row.get("categoria") or "other").strip().lower(), "other")
    cwe = str(row.get("cwe") or "").strip().upper()
    if not re.fullmatch(r"CWE-\d{1,5}", cwe):
        cwe = ""
    cve = str(row.get("cve") or "").strip().upper()
    if not re.fullmatch(r"CVE-\d{4}-\d{4,7}", cve):
        cve = ""
    return dict(
        title=title[:200], severity=sev, status=status, category=cat, cwe=cwe, cve=cve,
        description=str(row.get("description") or row.get("descricao") or "Importado.")[:5000],
        recommendation=str(row.get("recommendation") or row.get("recomendacao") or "A definir.")[:5000],
    )


def import_rows(project, rows, user):
    created = skipped = errors = 0
    for row in rows[:500]:
        try:
            kwargs = _row_to_kwargs(row)
        except (ValueError, AttributeError):
            errors += 1
            continue
        if find_similar(project, kwargs["title"], kwargs["category"]):
            skipped += 1
            continue
        Finding.objects.create(project=project, created_by=user, **kwargs)
        created += 1
    return created, skipped, errors


def parse_json(data):
    obj = json.loads(data.decode("utf-8-sig"))
    if isinstance(obj, dict):
        obj = obj.get("findings") or obj.get("achados") or []
    if not isinstance(obj, list):
        raise ValueError("JSON deve ser uma lista de achados.")
    return [r for r in obj if isinstance(r, dict)]


def parse_csv(data):
    return list(csv.DictReader(io.StringIO(data.decode("utf-8-sig"))))


RISKY_PORTS = {21: "medium", 23: "high", 139: "medium", 445: "medium", 3306: "medium",
               3389: "medium", 5432: "medium", 6379: "medium", 27017: "medium", 5900: "medium"}


def parse_nmap(data):
    from defusedxml import ElementTree as ET  # bloqueia XXE e billion laughs
    root = ET.fromstring(data)
    rows = []
    for host in root.findall("host"):
        addr_el = host.find("address")
        addr = addr_el.get("addr") if addr_el is not None else "host desconhecido"
        for port in host.findall("./ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            svc = port.find("service")
            name = svc.get("name", "desconhecido") if svc is not None else "desconhecido"
            product = " ".join(filter(None, [svc.get("product"), svc.get("version")])) if svc is not None else ""
            pid, proto = port.get("portid", "?"), port.get("protocol", "tcp")
            sev = RISKY_PORTS.get(int(pid), "info") if pid.isdigit() else "info"
            rows.append({
                "title": f"Porta {pid}/{proto} aberta ({name}) em {addr}",
                "severity": sev, "category": "exposure",
                "description": f"Serviço {name} {product}".strip() + f" acessível em {addr}:{pid}/{proto} (varredura Nmap).",
                "recommendation": "Confirmar se o serviço precisa estar exposto; restringir por firewall, "
                                  "atualizar o software e exigir autenticação/criptografia.",
            })
    return rows


# ---------- relatório ----------
def sorted_findings(qs):
    return sorted(qs, key=lambda f: (SEVERITY_ORDER[f.severity], f.created_at))


def report_context(project):
    findings = sorted_findings(project.findings.select_related("assignee"))
    by_sev = {label: sum(1 for f in findings if f.severity == k) for k, label in SEVERITY}
    by_status = {label: sum(1 for f in findings if f.status == k) for k, label in STATUS}
    open_count = sum(1 for f in findings if not f.is_closed)
    return {"project": project, "findings": findings, "by_sev": by_sev, "by_status": by_status,
            "total": len(findings), "open_count": open_count, "generated": timezone.localtime()}


def report_markdown(ctx):
    p = ctx["project"]
    lines = [f"# Relatório de vulnerabilidades — {p.name}", "",
             f"- **Tipo de ativo:** {p.get_kind_display()}",
             f"- **Alvo:** {p.target or '—'}",
             f"- **Gerado em:** {ctx['generated']:%d/%m/%Y %H:%M}",
             f"- **Total de achados:** {ctx['total']} ({ctx['open_count']} em aberto)", "",
             "## Resumo por severidade", "", "| Severidade | Qtde |", "|---|---|"]
    lines += [f"| {k} | {v} |" for k, v in ctx["by_sev"].items()]
    lines += ["", "## Resumo por status", "", "| Status | Qtde |", "|---|---|"]
    lines += [f"| {k} | {v} |" for k, v in ctx["by_status"].items()]
    lines += ["", "## Achados", ""]
    for f in ctx["findings"]:
        refs = ", ".join(x for x in (f.owasp, f.cwe, f.cve) if x) or "—"
        lines += [f"### #{f.pk} — {f.title}", "",
                  f"- **Severidade:** {f.get_severity_display()}",
                  f"- **Status:** {f.get_status_display()}",
                  f"- **Categoria:** {f.get_category_display()}",
                  f"- **Responsável:** {f.assignee or '—'}",
                  f"- **Referências:** {refs}", "",
                  "**Descrição**", "", f.description, "",
                  "**Correção proposta**", "", f.recommendation, ""]
    if not ctx["findings"]:
        lines.append("Nenhum achado registrado.")
    return "\n".join(lines)
