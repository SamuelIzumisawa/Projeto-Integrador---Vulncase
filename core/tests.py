import re
import shutil
import tempfile
from pathlib import Path

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.core.files.uploadedfile import SimpleUploadedFile
from django.core.management import call_command
from django.test import TestCase, override_settings
from django.urls import reverse

from .models import CatalogEntry, Evidence, Finding, HistoryEntry, Profile, Project, get_role
from . import utils

User = get_user_model()
TEMP_MEDIA = tempfile.mkdtemp(prefix="vulncase_test_media_")


def tearDownModule():
    shutil.rmtree(TEMP_MEDIA, ignore_errors=True)


@override_settings(MEDIA_ROOT=Path(TEMP_MEDIA))
class VulnCaseTestBase(TestCase):
    def setUp(self):
        cache.clear()
        self.admin = User.objects.create_superuser("admin_test", "admin@example.com", "AdminPass123!")
        self.analyst = User.objects.create_user("analyst_test", "analyst@example.com", "AnalystPass123!")
        Profile.objects.filter(user=self.analyst).update(role="analyst")
        self.dev = User.objects.create_user("dev_test", "dev@example.com", "DevPass12345!")
        Profile.objects.filter(user=self.dev).update(role="developer")
        self.other_dev = User.objects.create_user("dev2_test", "dev2@example.com", "Dev2Pass12345!")
        Profile.objects.filter(user=self.other_dev).update(role="developer")

        self.project = Project.objects.create(
            name="Portal Corporativo",
            kind="web",
            target="https://portal.exemplo.local",
            description="Aplicação principal",
            created_by=self.analyst,
        )
        self.finding = Finding.objects.create(
            project=self.project,
            title="XSS refletido na página de busca",
            description="O parâmetro q é renderizado sem escape.",
            severity="high",
            status="open",
            category="xss",
            assignee=self.dev,
            owasp="A03:2021 Injection",
            cwe="CWE-79",
            cve="CVE-2024-12345",
            recommendation="Aplicar escape contextual na saída HTML.",
            created_by=self.analyst,
        )


class AuthAndSecurityTests(VulnCaseTestBase):
    def test_anonymous_redirects_to_login(self):
        for name in ("dashboard", "project_list", "finding_list", "import_findings"):
            resp = self.client.get(reverse(name))
            self.assertEqual(resp.status_code, 302)
            self.assertIn(reverse("login"), resp.url)

    def test_login_renders_and_throttles_after_five_failures(self):
        url = reverse("login")
        resp = self.client.get(url)
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, "VulnCase")

        for _ in range(5):
            r = self.client.post(url, {"username": "analyst_test", "password": "wrong-password"})
            self.assertEqual(r.status_code, 200)

        blocked = self.client.post(url, {"username": "analyst_test", "password": "AnalystPass123!"})
        self.assertEqual(blocked.status_code, 429)
        self.assertContains(blocked, "Muitas tentativas", status_code=429)

    def test_security_headers_and_csp_compliance_on_templates(self):
        CatalogEntry.objects.create(
            title="CSRF ausente",
            category="csrf",
            severity="medium",
            description="Formulário sem token CSRF.",
            recommendation="Habilitar CsrfViewMiddleware.",
            owasp="A01:2021 Broken Access Control",
            cwe="CWE-352",
        )
        self.client.force_login(self.admin)
        urls = [
            reverse("dashboard"),
            reverse("project_list"),
            reverse("project_create"),
            reverse("project_detail", args=[self.project.pk]),
            reverse("project_edit", args=[self.project.pk]),
            reverse("project_delete", args=[self.project.pk]),
            reverse("report_html", args=[self.project.pk]),
            reverse("finding_list"),
            reverse("finding_create"),
            reverse("finding_detail", args=[self.finding.pk]),
            reverse("finding_edit", args=[self.finding.pk]),
            reverse("finding_delete", args=[self.finding.pk]),
            reverse("evidence_add", args=[self.finding.pk]),
            reverse("import_findings"),
        ]
        for url in urls:
            resp = self.client.get(url)
            self.assertEqual(resp.status_code, 200, f"Falha ao renderizar {url}")
            self.assertIn("Content-Security-Policy", resp.headers)
            self.assertIn("default-src 'self'", resp.headers["Content-Security-Policy"])
            self.assertEqual(resp.headers.get("X-Frame-Options"), "DENY")
            self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
            self.assertIn("Permissions-Policy", resp.headers)

            html = resp.content.decode("utf-8")
            self.assertNotRegex(html, r"<style\b", f"Tag <style> inline detectada em {url}")
            self.assertNotRegex(html, r'\sstyle="', f"Atributo style inline detectado em {url}")
            # Apenas <script src="..."> ou <script ... type="application/json"> são permitidos
            for tag in re.findall(r"<script\b[^>]*>", html, flags=re.IGNORECASE):
                self.assertTrue(
                    "src=" in tag or 'type="application/json"' in tag,
                    f"Script inline executável detectado em {url}: {tag}",
                )

    def test_role_helper_defaults(self):
        self.assertEqual(get_role(self.admin), "admin")
        self.assertEqual(get_role(self.analyst), "analyst")
        self.assertEqual(get_role(self.dev), "developer")

    def test_logout_post_redirects_to_login(self):
        self.client.force_login(self.analyst)
        resp = self.client.post(reverse("logout"))
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp.url, reverse("login"))
        self.assertEqual(self.client.get(reverse("dashboard")).status_code, 302)


class ProjectAndReportTests(VulnCaseTestBase):
    def test_project_crud_and_rbac(self):
        # Developer não pode criar projeto
        self.client.force_login(self.dev)
        self.assertEqual(self.client.get(reverse("project_create")).status_code, 403)

        # Analista pode criar e editar, mas não excluir
        self.client.force_login(self.analyst)
        resp = self.client.post(
            reverse("project_create"),
            {"name": "API Pagamentos", "kind": "web", "target": "https://api.exemplo.local", "description": "REST API"},
        )
        self.assertEqual(resp.status_code, 302)
        created = Project.objects.get(name="API Pagamentos")
        self.assertEqual(created.created_by, self.analyst)

        resp = self.client.post(
            reverse("project_edit", args=[created.pk]),
            {"name": "API Pagamentos v2", "kind": "web", "target": "https://api.exemplo.local", "description": "v2"},
        )
        self.assertEqual(resp.status_code, 302)
        created.refresh_from_db()
        self.assertEqual(created.name, "API Pagamentos v2")

        self.assertEqual(self.client.get(reverse("project_delete", args=[created.pk])).status_code, 403)

        # Admin pode excluir
        self.client.force_login(self.admin)
        resp = self.client.post(reverse("project_delete", args=[created.pk]))
        self.assertEqual(resp.status_code, 302)
        self.assertFalse(Project.objects.filter(pk=created.pk).exists())

    def test_reports_html_and_markdown(self):
        self.client.force_login(self.dev)
        html_resp = self.client.get(reverse("report_html", args=[self.project.pk]))
        self.assertEqual(html_resp.status_code, 200)
        self.assertContains(html_resp, self.project.name)
        self.assertContains(html_resp, self.finding.title)

        md_resp = self.client.get(reverse("report_markdown", args=[self.project.pk]))
        self.assertEqual(md_resp.status_code, 200)
        self.assertIn("text/markdown", md_resp["Content-Type"])
        self.assertIn(f"relatorio-projeto-{self.project.pk}.md", md_resp["Content-Disposition"])
        body = md_resp.content.decode("utf-8")
        self.assertIn(f"# Relatório de vulnerabilidades — {self.project.name}", body)
        self.assertIn(self.finding.title, body)
        self.assertIn("CVE-2024-12345", body)
        self.assertContains(html_resp, "CVE-2024-12345")


class FindingWorkflowTests(VulnCaseTestBase):
    def test_finding_create_deduplication_and_cwe_validation(self):
        self.client.force_login(self.analyst)
        payload = {
            "project": self.project.pk,
            "title": "XSS refletido na pagina de busca",
            "category": "xss",
            "severity": "high",
            "status": "open",
            "assignee": self.dev.pk,
            "owasp": "A03:2021 Injection",
            "cwe": "CWE-INVALIDO",
            "cve": "CVE-RUIM",
            "description": "Teste",
            "recommendation": "Corrigir",
        }
        # CWE e CVE inválidos
        resp = self.client.post(reverse("finding_create"), payload)
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, "Use o formato CWE-79.")
        self.assertContains(resp, "Use o formato CVE-2024-12345.")

        # CWE e CVE válidos, mas bloqueado pela deduplicação sem confirm_duplicate
        payload["cwe"] = "cwe-79"
        payload["cve"] = "cve-2025-98765"
        resp = self.client.post(reverse("finding_create"), payload)
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, "Possível duplicado")

        # Confirmando duplicado permite cadastrar e registra histórico
        payload["confirm_duplicate"] = "on"
        resp = self.client.post(reverse("finding_create"), payload)
        self.assertEqual(resp.status_code, 302)
        newest = Finding.objects.exclude(pk=self.finding.pk).get()
        self.assertEqual(newest.cwe, "CWE-79")
        self.assertEqual(newest.cve, "CVE-2025-98765")
        self.assertTrue(HistoryEntry.objects.filter(finding=newest, field="criação").exists())

    def test_developer_can_update_only_assigned_finding_status(self):
        # Outro desenvolvedor não pode editar
        self.client.force_login(self.other_dev)
        self.assertEqual(self.client.get(reverse("finding_edit", args=[self.finding.pk])).status_code, 403)

        # Desenvolvedor responsável pode atualizar status com comentário
        self.client.force_login(self.dev)
        resp = self.client.post(
            reverse("finding_edit", args=[self.finding.pk]),
            {"status": "fixed", "comment": "Escape aplicado no template"},
        )
        self.assertEqual(resp.status_code, 302)
        self.finding.refresh_from_db()
        self.assertEqual(self.finding.status, "fixed")
        entry = HistoryEntry.objects.get(finding=self.finding, field="status")
        self.assertEqual(entry.comment, "Escape aplicado no template")
        self.assertEqual(entry.new, "Corrigido")

    def test_finding_list_filters_and_dashboard_counts(self):
        self.client.force_login(self.analyst)
        resp = self.client.get(reverse("finding_list"), {"q": "CWE-79", "severity": "high", "project": self.project.pk})
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, self.finding.title)

        resp_cve = self.client.get(reverse("finding_list"), {"q": "CVE-2024-12345"})
        self.assertEqual(resp_cve.status_code, 200)
        self.assertContains(resp_cve, self.finding.title)

        resp_empty = self.client.get(reverse("finding_list"), {"severity": "low"})
        self.assertEqual(resp_empty.status_code, 200)
        self.assertNotContains(resp_empty, self.finding.title)

        dash = self.client.get(reverse("dashboard"))
        self.assertEqual(dash.status_code, 200)
        self.assertContains(dash, self.project.name)
        self.assertContains(dash, self.finding.title)

    def test_catalog_rendered_in_finding_create(self):
        CatalogEntry.objects.create(
            title="Cookie sem HttpOnly",
            category="config",
            severity="low",
            description="Cookie de sessão acessível via JS.",
            recommendation="Marcar HttpOnly e Secure.",
            owasp="A05:2021 Security Misconfiguration",
            cwe="CWE-1004",
        )
        self.client.force_login(self.analyst)
        resp = self.client.get(reverse("finding_create"))
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, 'id="catalog-data"')
        self.assertContains(resp, "Cookie sem HttpOnly")
        self.assertContains(resp, "— Selecione um projeto —")
        self.assertContains(resp, "— Não atribuído —")
        self.assertContains(resp, "— Selecione (opcional) —")


class EvidenceAndImportTests(VulnCaseTestBase):
    def test_evidence_upload_validation_and_authenticated_download(self):
        self.client.force_login(self.dev)
        url = reverse("evidence_add", args=[self.finding.pk])

        # Extensão proibida (.exe)
        bad_file = SimpleUploadedFile("payload.exe", b"MZ...", content_type="application/octet-stream")
        resp = self.client.post(url, {"description": "Arquivo bloqueado", "file": bad_file})
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, "Tipo não permitido")

        # Upload válido (.txt)
        good_file = SimpleUploadedFile("poc.txt", b"GET /search?q=<script>alert(1)</script>", content_type="text/plain")
        resp = self.client.post(url, {"description": "PoC XSS", "text": "HTTP/1.1 200 OK", "file": good_file})
        self.assertEqual(resp.status_code, 302)

        ev = Evidence.objects.get(finding=self.finding)
        self.assertEqual(ev.original_name, "poc.txt")
        self.assertNotIn("poc.txt", ev.file.name)  # nome aleatório no disco

        # Download autenticado
        dl = self.client.get(reverse("evidence_download", args=[ev.pk]))
        self.assertEqual(dl.status_code, 200)
        self.assertEqual(dl.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertIn(b"<script>alert(1)</script>", b"".join(dl.streaming_content))

        # Outro dev não pode anexar evidência em achado que não é dele
        self.client.force_login(self.other_dev)
        self.assertEqual(self.client.get(url).status_code, 403)

    def test_import_json_csv_and_nmap_and_block_xxe(self):
        self.client.force_login(self.analyst)
        url = reverse("import_findings")

        # JSON (1 novo + 1 duplicado do self.finding)
        json_bytes = (
            '[{"title": "Header HSTS ausente", "severity": "low", "category": "config", "cwe": "CWE-523", "cve": "CVE-2024-0001"},'
            ' {"title": "XSS refletido na página de busca", "severity": "high", "category": "xss"}]'
        ).encode("utf-8")
        resp = self.client.post(
            url,
            {"project": self.project.pk, "kind": "json", "file": SimpleUploadedFile("f.json", json_bytes)},
            follow=True,
        )
        self.assertEqual(resp.status_code, 200)
        hsts = Finding.objects.get(project=self.project, title="Header HSTS ausente")
        self.assertEqual(hsts.cve, "CVE-2024-0001")

        # CSV
        csv_bytes = (
            "title,severity,category,cwe,description,recommendation\n"
            "SQL Injection no relatório,critical,sqli,CWE-89,Concatenação SQL,Usar prepared statements\n"
        ).encode("utf-8")
        resp = self.client.post(
            url,
            {"project": self.project.pk, "kind": "csv", "file": SimpleUploadedFile("f.csv", csv_bytes)},
            follow=True,
        )
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(Finding.objects.filter(project=self.project, title="SQL Injection no relatório").exists())

        # Nmap XML
        nmap_xml = (
            '<?xml version="1.0"?>'
            "<nmaprun><host><address addr='10.0.0.5'/><ports>"
            "<port protocol='tcp' portid='23'><state state='open'/><service name='telnet' product='Linux telnetd'/></port>"
            "<port protocol='tcp' portid='80'><state state='closed'/><service name='http'/></port>"
            "</ports></host></nmaprun>"
        ).encode("utf-8")
        resp = self.client.post(
            url,
            {"project": self.project.pk, "kind": "nmap", "file": SimpleUploadedFile("scan.xml", nmap_xml)},
            follow=True,
        )
        self.assertEqual(resp.status_code, 200)
        telnet_finding = Finding.objects.get(project=self.project, title__icontains="Porta 23/tcp")
        self.assertEqual(telnet_finding.severity, "high")

        # XXE deve ser rejeitado pelo defusedxml
        xxe_xml = (
            '<?xml version="1.0"?>'
            '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
            "<nmaprun><host><address addr='&xxe;'/></host></nmaprun>"
        ).encode("utf-8")
        with self.assertRaises(Exception):
            utils.parse_nmap(xxe_xml)

    def test_seed_demo_command_is_idempotent(self):
        call_command("seed_demo")
        first_counts = (Project.objects.count(), Finding.objects.count(), CatalogEntry.objects.count())
        self.assertGreaterEqual(first_counts[0], 4)
        self.assertGreaterEqual(first_counts[1], 9)
        self.assertGreaterEqual(first_counts[2], 5)
        call_command("seed_demo")
        self.assertEqual(
            (Project.objects.count(), Finding.objects.count(), CatalogEntry.objects.count()),
            first_counts,
        )
