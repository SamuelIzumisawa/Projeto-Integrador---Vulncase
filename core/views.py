from functools import wraps

from django.contrib import messages
from django.contrib.auth import get_user_model
from django.contrib.auth.decorators import login_required
from django.contrib.auth.views import LoginView
from django.core.cache import cache
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db.models import Case, Count, IntegerField, Q, When
from django.http import FileResponse, Http404, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_POST

from . import utils
from .forms import DeveloperForm, EvidenceForm, FindingForm, ImportForm, ProjectForm
from .models import (ASSET_KINDS, CATEGORY, SEVERITY, STATUS, CatalogEntry, Evidence, Finding,
                     HistoryEntry, Project, get_role)

MAX_ATTEMPTS, LOCK_SECONDS = 5, 300


def role_required(*roles):
    def deco(view):
        @wraps(view)
        def wrapper(request, *args, **kwargs):
            if get_role(request.user) not in roles:
                raise PermissionDenied
            return view(request, *args, **kwargs)
        return login_required(wrapper)
    return deco


# ---------- login com bloqueio simples contra força bruta ----------
class ThrottledLoginView(LoginView):
    template_name = "registration/login.html"

    def _key(self):
        user = self.request.POST.get("username", "")[:60].lower()
        return f"loginfail:{self.request.META.get('REMOTE_ADDR', '')}:{user}"

    def post(self, request, *args, **kwargs):
        if cache.get(self._key(), 0) >= MAX_ATTEMPTS:
            form = self.get_form()
            form.add_error(None, "Muitas tentativas. Aguarde 5 minutos e tente de novo.")
            return self.render_to_response(self.get_context_data(form=form), status=429)
        return super().post(request, *args, **kwargs)

    def form_invalid(self, form):
        key = self._key()
        cache.set(key, cache.get(key, 0) + 1, LOCK_SECONDS)
        return super().form_invalid(form)

    def form_valid(self, form):
        cache.delete(self._key())
        return super().form_valid(form)


# ---------- dashboard ----------
def _bars(pairs, counts):
    biggest = max([counts.get(k, 0) for k, _ in pairs] + [1])
    return [{"key": k, "label": label, "n": counts.get(k, 0), "pct": round(counts.get(k, 0) * 100 / biggest)}
            for k, label in pairs]


@login_required
def dashboard(request):
    sev = dict(Finding.objects.values_list("severity").annotate(n=Count("id")))
    st = dict(Finding.objects.values_list("status").annotate(n=Count("id")))
    total = sum(st.values())
    closed = sum(st.get(k, 0) for k in ("fixed", "accepted", "false_positive"))
    open_critical = Finding.objects.filter(severity__in=["critical", "high"], status__in=["open", "in_progress"]) \
        .select_related("project", "assignee")[:8]
    mine = Finding.objects.filter(assignee=request.user, status__in=["open", "in_progress"]).select_related("project")[:8]
    projects = Project.objects.annotate(
        total=Count("findings"),
        open_n=Count("findings", filter=Q(findings__status__in=["open", "in_progress"]))).order_by("-open_n")[:6]
    return render(request, "core/dashboard.html", {
        "sev_bars": _bars(SEVERITY, sev), "status_bars": _bars(STATUS, st),
        "total": total, "closed": closed, "rate": round(closed * 100 / total) if total else 0,
        "urgent": open_critical, "mine": mine, "projects": projects,
        "project_count": Project.objects.count(),
    })


# ---------- projetos ----------
@login_required
def project_list(request):
    projects = Project.objects.annotate(
        total=Count("findings"),
        open_n=Count("findings", filter=Q(findings__status__in=["open", "in_progress"])))
    return render(request, "core/project_list.html", {"projects": projects})


@role_required("admin", "analyst")
def project_create(request):
    form = ProjectForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        project = form.save(commit=False)
        project.created_by = request.user
        project.save()
        messages.success(request, "Projeto cadastrado.")
        return redirect("project_detail", pk=project.pk)
    return render(request, "core/project_form.html", {"form": form, "title": "Novo projeto/ativo"})


@role_required("admin", "analyst")
def project_edit(request, pk):
    project = get_object_or_404(Project, pk=pk)
    form = ProjectForm(request.POST or None, instance=project)
    if request.method == "POST" and form.is_valid():
        form.save()
        messages.success(request, "Projeto atualizado.")
        return redirect("project_detail", pk=pk)
    return render(request, "core/project_form.html", {"form": form, "title": f"Editar {project.name}"})


@login_required
def project_detail(request, pk):
    project = get_object_or_404(Project, pk=pk)
    ctx = utils.report_context(project)
    return render(request, "core/project_detail.html", ctx)


@role_required("admin")
def project_delete(request, pk):
    project = get_object_or_404(Project, pk=pk)
    if request.method == "POST":
        project.delete()
        messages.success(request, "Projeto excluído.")
        return redirect("project_list")
    return render(request, "core/confirm_delete.html", {
        "what": f"o projeto «{project.name}» e todos os seus {project.findings.count()} achados", "back": "project_detail",
        "back_pk": pk})


@login_required
def report_markdown(request, pk):
    project = get_object_or_404(Project, pk=pk)
    md = utils.report_markdown(utils.report_context(project))
    response = HttpResponse(md, content_type="text/markdown; charset=utf-8")
    response["Content-Disposition"] = f'attachment; filename="relatorio-projeto-{project.pk}.md"'
    return response


@login_required
def report_html(request, pk):
    project = get_object_or_404(Project, pk=pk)
    return render(request, "core/report.html", utils.report_context(project))


# ---------- achados ----------
@login_required
def finding_list(request):
    qs = Finding.objects.select_related("project", "assignee")
    g = request.GET
    if g.get("q"):
        q = g["q"][:100]
        qs = qs.filter(Q(title__icontains=q) | Q(description__icontains=q) | Q(cwe__icontains=q) | Q(cve__icontains=q))
    for field in ("project", "severity", "status", "category", "assignee"):
        if g.get(field):
            qs = qs.filter(**{field: g[field]}) if g[field].isdigit() or field in ("severity", "status", "category") else qs
    order = Case(*[When(severity=k, then=i) for i, (k, _) in enumerate(SEVERITY)], output_field=IntegerField())
    qs = qs.annotate(sev_order=order).order_by("sev_order", "-created_at")
    page = Paginator(qs, 20).get_page(g.get("page"))
    params = g.copy()
    params.pop("page", None)
    return render(request, "core/finding_list.html", {
        "page": page, "querystring": params.urlencode(), "projects": Project.objects.all(),
        "users": get_user_model().objects.filter(is_active=True).order_by("username"),
        "severities": SEVERITY, "statuses": STATUS, "categories": CATEGORY, "f": g})


@role_required("admin", "analyst")
def finding_create(request):
    initial = {}
    if request.GET.get("project", "").isdigit():
        initial["project"] = int(request.GET["project"])
    form = FindingForm(request.POST or None, initial=initial)
    if request.method == "POST" and form.is_valid():
        finding = form.save(commit=False)
        finding.created_by = request.user
        finding.save()
        HistoryEntry.objects.create(finding=finding, user=request.user, field="criação", new="Achado registrado")
        messages.success(request, "Achado registrado.")
        return redirect("finding_detail", pk=finding.pk)
    catalog = list(CatalogEntry.objects.values("id", "title", "category", "severity", "description",
                                               "recommendation", "owasp", "cwe", "cve"))
    return render(request, "core/finding_form.html", {"form": form, "title": "Novo achado", "catalog": catalog})


@login_required
def finding_detail(request, pk):
    finding = get_object_or_404(Finding.objects.select_related("project", "assignee"), pk=pk)
    return render(request, "core/finding_detail.html", {
        "finding": finding, "can_edit": _can_edit(request.user, finding),
        "evidences": finding.evidences.all(), "history": finding.history.select_related("user")})


def _can_edit(user, finding):
    role = get_role(user)
    return role in ("admin", "analyst") or (role == "developer" and finding.assignee_id == user.id)


@login_required
def finding_edit(request, pk):
    finding = get_object_or_404(Finding, pk=pk)
    role = get_role(request.user)
    if role in ("admin", "analyst"):
        form_class = FindingForm
    elif role == "developer" and finding.assignee_id == request.user.id:
        form_class = DeveloperForm
    else:
        raise PermissionDenied
    before = utils.snapshot(finding)
    form = form_class(request.POST or None, instance=finding)
    if request.method == "POST" and form.is_valid():
        form.save()
        utils.log_changes(before, finding, request.user, form.cleaned_data.get("comment", "") if form_class is DeveloperForm else "")
        messages.success(request, "Achado atualizado.")
        return redirect("finding_detail", pk=pk)
    return render(request, "core/finding_form.html", {"form": form, "title": f"Editar achado #{pk}", "catalog": []})


@role_required("admin")
def finding_delete(request, pk):
    finding = get_object_or_404(Finding, pk=pk)
    if request.method == "POST":
        project_pk = finding.project_id
        finding.delete()
        messages.success(request, "Achado excluído.")
        return redirect("project_detail", pk=project_pk)
    return render(request, "core/confirm_delete.html", {"what": f"o achado «{finding.title}»", "back": "finding_detail", "back_pk": pk})


# ---------- evidências ----------
@role_required("admin", "analyst", "developer")
def evidence_add(request, pk):
    finding = get_object_or_404(Finding, pk=pk)
    if not _can_edit(request.user, finding):
        raise PermissionDenied
    form = EvidenceForm(request.POST or None, request.FILES or None)
    if request.method == "POST" and form.is_valid():
        ev = form.save(commit=False)
        ev.finding, ev.created_by = finding, request.user
        if request.FILES.get("file"):
            ev.original_name = request.FILES["file"].name[:255]
        ev.save()
        messages.success(request, "Evidência anexada.")
        return redirect("finding_detail", pk=pk)
    return render(request, "core/evidence_form.html", {"form": form, "finding": finding})


@login_required
def evidence_download(request, pk):
    ev = get_object_or_404(Evidence, pk=pk)
    if not ev.file:
        raise Http404
    response = FileResponse(ev.file.open("rb"), as_attachment=True, filename=ev.original_name or "evidencia")
    response["X-Content-Type-Options"] = "nosniff"
    return response


# ---------- importação ----------
@role_required("admin", "analyst")
def import_findings(request):
    form = ImportForm(request.POST or None, request.FILES or None)
    if request.method == "POST" and form.is_valid():
        data = form.cleaned_data["file"].read()
        try:
            parser = {"json": utils.parse_json, "csv": utils.parse_csv, "nmap": utils.parse_nmap}[form.cleaned_data["kind"]]
            rows = parser(data)
        except Exception:
            messages.error(request, "Não foi possível ler o arquivo. Confira o formato escolhido.")
        else:
            created, skipped, errors = utils.import_rows(form.cleaned_data["project"], rows, request.user)
            messages.success(request, f"{created} achado(s) importado(s); {skipped} ignorado(s) por duplicidade; {errors} linha(s) inválida(s).")
            return redirect("project_detail", pk=form.cleaned_data["project"].pk)
    return render(request, "core/import.html", {"form": form})
