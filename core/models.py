import uuid
from pathlib import Path

from django.conf import settings
from django.db import models
from django.db.models.signals import post_save
from django.dispatch import receiver

SEVERITY = [
    ("critical", "Crítica"), ("high", "Alta"), ("medium", "Média"),
    ("low", "Baixa"), ("info", "Informativa"),
]
SEVERITY_ORDER = {k: i for i, (k, _) in enumerate(SEVERITY)}

STATUS = [
    ("open", "Aberto"), ("in_progress", "Em correção"), ("fixed", "Corrigido"),
    ("accepted", "Risco aceito"), ("false_positive", "Falso positivo"),
]

CATEGORY = [
    ("xss", "XSS"), ("sqli", "SQL Injection"), ("csrf", "CSRF"),
    ("access", "Controle de acesso"), ("auth", "Autenticação"),
    ("secrets", "Segredos e credenciais"), ("input", "Validação de entrada"),
    ("config", "Configuração / headers"), ("exposure", "Exposição de rede"),
    ("mobile", "Mobile"), ("crypto", "Criptografia / dados sensíveis"), ("other", "Outra"),
]

OWASP = [
    ("A01:2021 Broken Access Control", "A01 Broken Access Control"),
    ("A02:2021 Cryptographic Failures", "A02 Cryptographic Failures"),
    ("A03:2021 Injection", "A03 Injection"),
    ("A04:2021 Insecure Design", "A04 Insecure Design"),
    ("A05:2021 Security Misconfiguration", "A05 Security Misconfiguration"),
    ("A06:2021 Vulnerable and Outdated Components", "A06 Vulnerable and Outdated Components"),
    ("A07:2021 Identification and Authentication Failures", "A07 Identification and Authentication Failures"),
    ("A08:2021 Software and Data Integrity Failures", "A08 Software and Data Integrity Failures"),
    ("A09:2021 Security Logging and Monitoring Failures", "A09 Security Logging and Monitoring Failures"),
    ("A10:2021 Server-Side Request Forgery", "A10 Server-Side Request Forgery"),
]

ASSET_KINDS = [("web", "Aplicação web"), ("mobile", "Aplicação mobile"),
               ("network", "Rede / infraestrutura"), ("code", "Código-fonte")]

ROLES = [("admin", "Administrador"), ("analyst", "Analista"), ("developer", "Desenvolvedor")]


class Profile(models.Model):
    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="profile")
    role = models.CharField(max_length=20, choices=ROLES, default="developer")

    def __str__(self):
        return f"{self.user} ({self.get_role_display()})"


@receiver(post_save, sender=settings.AUTH_USER_MODEL)
def create_profile(sender, instance, created, **kwargs):
    if created:
        Profile.objects.get_or_create(
            user=instance, defaults={"role": "admin" if instance.is_superuser else "developer"}
        )


def get_role(user):
    if user.is_superuser:
        return "admin"
    profile, _ = Profile.objects.get_or_create(user=user)
    return profile.role


class Project(models.Model):
    name = models.CharField("nome", max_length=120)
    description = models.TextField("descrição", blank=True, max_length=3000)
    kind = models.CharField("tipo de ativo", max_length=20, choices=ASSET_KINDS, default="web")
    target = models.CharField("URL, IP ou repositório", max_length=255, blank=True)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL, related_name="+")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["name"]

    def __str__(self):
        return self.name


class Finding(models.Model):
    project = models.ForeignKey(Project, on_delete=models.CASCADE, related_name="findings", verbose_name="projeto/ativo")
    title = models.CharField("título", max_length=200)
    description = models.TextField("descrição", max_length=5000)
    severity = models.CharField("severidade", max_length=10, choices=SEVERITY, default="medium")
    status = models.CharField("status", max_length=20, choices=STATUS, default="open")
    category = models.CharField("categoria", max_length=20, choices=CATEGORY, default="other")
    assignee = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL,
                                 related_name="assigned_findings", verbose_name="responsável")
    owasp = models.CharField("OWASP Top 10", max_length=80, choices=OWASP, blank=True)
    cwe = models.CharField("CWE", max_length=12, blank=True)
    cve = models.CharField("CVE", max_length=20, blank=True)
    recommendation = models.TextField("correção proposta", max_length=5000)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL, related_name="+")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return self.title

    @property
    def is_closed(self):
        return self.status in ("fixed", "accepted", "false_positive")


def evidence_path(instance, filename):
    # Nome aleatório: ignora o nome enviado (evita path traversal e colisões), mantém só a extensão.
    return f"evidence/{uuid.uuid4().hex}{Path(filename).suffix.lower()}"


class Evidence(models.Model):
    finding = models.ForeignKey(Finding, on_delete=models.CASCADE, related_name="evidences")
    description = models.CharField("descrição", max_length=255)
    text = models.TextField("texto / saída de comando", blank=True, max_length=10000)
    file = models.FileField("arquivo", upload_to=evidence_path, blank=True)
    original_name = models.CharField(max_length=255, blank=True)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL, related_name="+")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]


class HistoryEntry(models.Model):
    finding = models.ForeignKey(Finding, on_delete=models.CASCADE, related_name="history")
    user = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL, related_name="+")
    field = models.CharField(max_length=40)
    old = models.CharField(max_length=300, blank=True)
    new = models.CharField(max_length=300, blank=True)
    comment = models.CharField(max_length=500, blank=True)
    at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-at", "-id"]


class CatalogEntry(models.Model):
    """Biblioteca de achados pré-cadastrados (preenche o formulário com um clique)."""
    title = models.CharField(max_length=200, unique=True)
    category = models.CharField(max_length=20, choices=CATEGORY)
    severity = models.CharField(max_length=10, choices=SEVERITY)
    description = models.TextField()
    recommendation = models.TextField()
    owasp = models.CharField(max_length=80, choices=OWASP, blank=True)
    cwe = models.CharField(max_length=12, blank=True)
    cve = models.CharField(max_length=20, blank=True)

    class Meta:
        ordering = ["title"]
        verbose_name_plural = "catalog entries"

    def __str__(self):
        return self.title
