import re
from pathlib import Path

from django import forms
from django.contrib.auth import get_user_model

from .models import Evidence, Finding, Project, STATUS
from .utils import find_similar

ALLOWED_EXT = {".png", ".jpg", ".jpeg", ".txt", ".log", ".pdf", ".xml", ".json", ".csv"}
MAX_UPLOAD = 5 * 1024 * 1024


class ProjectForm(forms.ModelForm):
    class Meta:
        model = Project
        fields = ["name", "kind", "target", "description"]
        widgets = {"description": forms.Textarea(attrs={"rows": 4})}


class FindingForm(forms.ModelForm):
    confirm_duplicate = forms.BooleanField(
        required=False, label="Registrar mesmo assim (sei que é parecido com um achado existente)")

    class Meta:
        model = Finding
        fields = ["project", "title", "category", "severity", "status", "assignee",
                  "owasp", "cwe", "cve", "description", "recommendation"]
        widgets = {"description": forms.Textarea(attrs={"rows": 5}),
                   "recommendation": forms.Textarea(attrs={"rows": 5})}

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["project"].empty_label = "— Selecione um projeto —"
        self.fields["assignee"].queryset = get_user_model().objects.filter(is_active=True).order_by("username")
        self.fields["assignee"].empty_label = "— Não atribuído —"
        self.fields["owasp"].choices = [("", "— Selecione (opcional) —")] + list(self.fields["owasp"].choices)[1:]
        self.fields["cwe"].widget.attrs.setdefault("placeholder", "Ex.: CWE-79")
        self.fields["cve"].widget.attrs.setdefault("placeholder", "Ex.: CVE-2024-12345 (opcional)")
        if self.instance.pk:
            del self.fields["confirm_duplicate"]

    def clean_cwe(self):
        cwe = self.cleaned_data["cwe"].strip().upper()
        if cwe and not re.fullmatch(r"CWE-\d{1,5}", cwe):
            raise forms.ValidationError("Use o formato CWE-79.")
        return cwe

    def clean_cve(self):
        cve = self.cleaned_data["cve"].strip().upper()
        if cve and not re.fullmatch(r"CVE-\d{4}-\d{4,7}", cve):
            raise forms.ValidationError("Use o formato CVE-2024-12345.")
        return cve

    def clean(self):
        data = super().clean()
        if not self.instance.pk and not data.get("confirm_duplicate"):
            project, title = data.get("project"), data.get("title")
            if project and title:
                similar = find_similar(project, title, data.get("category"))
                if similar:
                    raise forms.ValidationError(
                        f"Possível duplicado: já existe o achado #{similar.pk} «{similar.title}» neste projeto. "
                        "Marque a caixa de confirmação para registrar mesmo assim.")
        return data


class DeveloperForm(forms.ModelForm):
    comment = forms.CharField(label="Comentário (opcional)", required=False, max_length=500)

    class Meta:
        model = Finding
        fields = ["status"]


class EvidenceForm(forms.ModelForm):
    class Meta:
        model = Evidence
        fields = ["description", "text", "file"]
        widgets = {"text": forms.Textarea(attrs={"rows": 5})}

    def clean_file(self):
        f = self.cleaned_data.get("file")
        if f:
            if Path(f.name).suffix.lower() not in ALLOWED_EXT:
                raise forms.ValidationError("Tipo não permitido. Aceitos: " + ", ".join(sorted(ALLOWED_EXT)))
            if f.size > MAX_UPLOAD:
                raise forms.ValidationError("Arquivo maior que 5 MB.")
        return f

    def clean(self):
        data = super().clean()
        if not data.get("text") and not data.get("file"):
            raise forms.ValidationError("Informe um texto ou anexe um arquivo.")
        return data


class ImportForm(forms.Form):
    KINDS = [("json", "JSON (lista de achados)"), ("csv", "CSV (com cabeçalho)"), ("nmap", "Nmap (XML, opção -oX)")]
    project = forms.ModelChoiceField(Project.objects.all(), label="Projeto/ativo", empty_label="— Selecione um projeto —")
    kind = forms.ChoiceField(choices=KINDS, label="Formato")
    file = forms.FileField(label="Arquivo")

    def clean_file(self):
        f = self.cleaned_data["file"]
        if f.size > 1024 * 1024:
            raise forms.ValidationError("Arquivo maior que 1 MB.")
        return f
