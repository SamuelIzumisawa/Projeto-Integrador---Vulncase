from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand

from core.models import CatalogEntry, Evidence, Finding, HistoryEntry, Profile, Project

User = get_user_model()


class Command(BaseCommand):
    help = "Popula o banco de dados com projetos, achados, evidências, catálogo e usuários de exemplo."

    def handle(self, *args, **options):
        admin_user = User.objects.filter(is_superuser=True).first()

        analyst, created = User.objects.get_or_create(
            username="analista",
            defaults={"email": "analista@exemplo.local", "first_name": "Ana", "last_name": "Costa"},
        )
        if created:
            analyst.set_password("Analista@2026!")
            analyst.save()
        Profile.objects.update_or_create(user=analyst, defaults={"role": "analyst"})

        dev_maria, created = User.objects.get_or_create(
            username="dev_maria",
            defaults={"email": "maria@exemplo.local", "first_name": "Maria", "last_name": "Silva"},
        )
        if created:
            dev_maria.set_password("DevMaria@2026!")
            dev_maria.save()
        Profile.objects.update_or_create(user=dev_maria, defaults={"role": "developer"})

        dev_joao, created = User.objects.get_or_create(
            username="dev_joao",
            defaults={"email": "joao@exemplo.local", "first_name": "João", "last_name": "Souza"},
        )
        if created:
            dev_joao.set_password("DevJoao@2026!")
            dev_joao.save()
        Profile.objects.update_or_create(user=dev_joao, defaults={"role": "developer"})

        author = admin_user or analyst

        projects_data = [
            {
                "name": "Portal E-commerce",
                "kind": "web",
                "target": "https://loja.exemplo.local",
                "description": "Loja virtual principal com checkout, área do cliente e painel de pedidos.",
            },
            {
                "name": "API Pagamentos Core",
                "kind": "code",
                "target": "https://git.exemplo.local/core/pagamentos-api",
                "description": "Serviço REST responsável por cobranças, webhooks e conciliação bancária.",
            },
            {
                "name": "App Mobile Clientes",
                "kind": "mobile",
                "target": "br.com.exemplo.app (Android / iOS)",
                "description": "Aplicativo móvel para acompanhamento de pedidos e carteira digital.",
            },
            {
                "name": "Infraestrutura DMZ",
                "kind": "network",
                "target": "10.10.20.0/24",
                "description": "Segmento de rede exposto com servidores web, proxy reverso e bancos auxiliares.",
            },
        ]

        projects = {}
        for pdata in projects_data:
            proj, _ = Project.objects.get_or_create(
                name=pdata["name"],
                defaults={**pdata, "created_by": author},
            )
            projects[proj.name] = proj

        findings_data = [
            {
                "project": projects["Portal E-commerce"],
                "title": "SQL Injection no filtro de busca de pedidos",
                "severity": "critical",
                "status": "open",
                "category": "sqli",
                "assignee": dev_maria,
                "owasp": "A03:2021 Injection",
                "cwe": "CWE-89",
                "description": "O parâmetro 'status' na rota /pedidos/buscar é concatenado diretamente na consulta SQL sem parametrização, permitindo extração de dados de outras tabelas.",
                "recommendation": "Substituir SQL dinâmico por consultas parametrizadas via ORM e validar os valores permitidos em uma allowlist.",
                "evidence": (
                    "Requisição PoC",
                    "GET /pedidos/buscar?status=pago' OR '1'='1 HTTP/1.1\nHost: loja.exemplo.local\n\nHTTP/1.1 200 OK\nRetornou 1.420 registros de todos os clientes.",
                ),
            },
            {
                "project": projects["Portal E-commerce"],
                "title": "XSS refletido na página de pesquisa de produtos",
                "severity": "high",
                "status": "in_progress",
                "category": "xss",
                "assignee": dev_maria,
                "owasp": "A03:2021 Injection",
                "cwe": "CWE-79",
                "description": "O termo pesquisado no parâmetro 'q' é inserido no HTML sem escape contextual quando nenhum produto é encontrado.",
                "recommendation": "Aplicar escape HTML padrão do template engine e manter Content-Security-Policy sem scripts inline.",
                "evidence": (
                    "Payload refletido",
                    "URL: https://loja.exemplo.local/busca?q=\"><img src=x onerror=alert(1)>",
                ),
            },
            {
                "project": projects["Portal E-commerce"],
                "title": "Cabeçalho Strict-Transport-Security (HSTS) ausente",
                "severity": "low",
                "status": "fixed",
                "category": "config",
                "assignee": dev_joao,
                "owasp": "A05:2021 Security Misconfiguration",
                "cwe": "CWE-523",
                "description": "As respostas HTTPS do portal não incluem o cabeçalho Strict-Transport-Security, facilitando ataques de downgrade.",
                "recommendation": "Configurar Strict-Transport-Security: max-age=31536000; includeSubDomains no proxy reverso.",
            },
            {
                "project": projects["API Pagamentos Core"],
                "title": "Quebra de controle de acesso (IDOR) em comprovantes",
                "severity": "critical",
                "status": "open",
                "category": "access",
                "assignee": dev_joao,
                "owasp": "A01:2021 Broken Access Control",
                "cwe": "CWE-639",
                "description": "O endpoint GET /api/v1/comprovantes/{id} valida apenas se o token JWT é válido, sem verificar se o comprovante pertence ao cliente autenticado.",
                "recommendation": "Validar explicitamente o vínculo de propriedade (comprovante.user_id == request.user.id) na camada de serviço e utilizar identificadores UUID.",
                "evidence": (
                    "Teste entre contas",
                    "Token do usuário #104 acessou GET /api/v1/comprovantes/998 (pertencente ao usuário #21) recebendo HTTP 200 com CPF e valor.",
                ),
            },
            {
                "project": projects["API Pagamentos Core"],
                "title": "Chave de API hardcoded em arquivo de configuração",
                "severity": "high",
                "status": "fixed",
                "category": "secrets",
                "assignee": dev_joao,
                "owasp": "A02:2021 Cryptographic Failures",
                "cwe": "CWE-798",
                "description": "Credencial do gateway de pagamento encontrada em texto claro no histórico do repositório.",
                "recommendation": "Revogar imediatamente a chave exposta, migrar segredos para variáveis de ambiente/vault e ativar scanner de segredos no CI.",
            },
            {
                "project": projects["App Mobile Clientes"],
                "title": "Armazenamento de token JWT sem criptografia no dispositivo",
                "severity": "medium",
                "status": "open",
                "category": "mobile",
                "assignee": dev_maria,
                "owasp": "A02:2021 Cryptographic Failures",
                "cwe": "CWE-312",
                "description": "O token de sessão é gravado em SharedPreferences em texto claro, acessível em dispositivos com root ou backups não criptografados.",
                "recommendation": "Utilizar Android Keystore (EncryptedSharedPreferences) e iOS Keychain com flag de acessibilidade restrita.",
            },
            {
                "project": projects["App Mobile Clientes"],
                "title": "Ausência de certificate pinning nas chamadas críticas",
                "severity": "low",
                "status": "accepted",
                "category": "crypto",
                "assignee": dev_maria,
                "owasp": "A07:2021 Identification and Authentication Failures",
                "cwe": "CWE-295",
                "description": "O aplicativo confia em certificados de usuário instalados no dispositivo, permitindo interceptação local via proxy.",
                "recommendation": "Implementar certificate pinning com plano de rotação ou restringir trust anchors no Network Security Config.",
            },
            {
                "project": projects["Infraestrutura DMZ"],
                "title": "Porta 6379/tcp aberta (Redis sem autenticação) em 10.10.20.15",
                "severity": "high",
                "status": "open",
                "category": "exposure",
                "assignee": dev_joao,
                "owasp": "A05:2021 Security Misconfiguration",
                "cwe": "CWE-306",
                "cve": "CVE-2023-28856",
                "description": "Serviço Redis acessível diretamente na rede DMZ respondendo ao comando INFO sem exigir senha.",
                "recommendation": "Restringir o bind para localhost/rede privada interna, aplicar regras de firewall e habilitar ACL/requirepass.",
                "evidence": (
                    "Saída Nmap / redis-cli",
                    "PORT     STATE SERVICE VERSION\n6379/tcp open  redis   Redis key-value store 7.0.11\n$ redis-cli -h 10.10.20.15 PING\nPONG",
                ),
            },
            {
                "project": projects["Infraestrutura DMZ"],
                "title": "Exposição da versão do servidor Nginx no cabeçalho Server",
                "severity": "info",
                "status": "false_positive",
                "category": "config",
                "assignee": dev_joao,
                "owasp": "A05:2021 Security Misconfiguration",
                "cwe": "CWE-200",
                "description": "Banner informado durante varredura inicial correspondia ao ambiente de homologação já desativado.",
                "recommendation": "Definir server_tokens off no nginx.conf como boa prática.",
            },
        ]

        created_findings = 0
        for item in findings_data:
            evidence = item.pop("evidence", None)
            finding, was_created = Finding.objects.get_or_create(
                project=item["project"],
                title=item["title"],
                defaults={**item, "created_by": author},
            )
            if not was_created and item.get("cve") and not finding.cve:
                finding.cve = item["cve"]
                finding.save(update_fields=["cve"])
            if was_created:
                created_findings += 1
                HistoryEntry.objects.create(
                    finding=finding,
                    user=author,
                    field="criação",
                    new="Achado registrado (dados de demonstração)",
                )
                if finding.status == "fixed":
                    HistoryEntry.objects.create(
                        finding=finding,
                        user=finding.assignee or author,
                        field="status",
                        old="Aberto",
                        new="Corrigido",
                        comment="Correção validada em ambiente de testes.",
                    )
                if evidence:
                    Evidence.objects.create(
                        finding=finding,
                        description=evidence[0],
                        text=evidence[1],
                        created_by=author,
                    )

        catalog_data = [
            {
                "title": "XSS refletido em parâmetro de busca",
                "category": "xss",
                "severity": "high",
                "owasp": "A03:2021 Injection",
                "cwe": "CWE-79",
                "description": "Dados fornecidos pelo usuário são refletidos na resposta HTML sem sanitização ou escape contextual.",
                "recommendation": "Aplicar escape contextual na renderização e manter CSP restritiva sem inline scripts.",
            },
            {
                "title": "SQL Injection em consulta dinâmica",
                "category": "sqli",
                "severity": "critical",
                "owasp": "A03:2021 Injection",
                "cwe": "CWE-89",
                "description": "Entradas controladas pelo usuário são concatenadas diretamente em instruções SQL.",
                "recommendation": "Utilizar queries parametrizadas (prepared statements) ou ORM sem concatenação.",
            },
            {
                "title": "Quebra de controle de acesso (IDOR)",
                "category": "access",
                "severity": "high",
                "owasp": "A01:2021 Broken Access Control",
                "cwe": "CWE-639",
                "description": "Referência direta a objeto sem verificação de autorização do usuário autenticado.",
                "recommendation": "Validar ownership/permissão no backend para cada requisição e preferir UUIDs.",
            },
            {
                "title": "Cookie de sessão sem flags HttpOnly/Secure",
                "category": "config",
                "severity": "medium",
                "owasp": "A05:2021 Security Misconfiguration",
                "cwe": "CWE-1004",
                "description": "Cookies sensíveis de sessão são emitidos sem atributos de proteção contra leitura via script ou tráfego inseguro.",
                "recommendation": "Configurar HttpOnly, Secure e SameSite=Lax/Strict em todos os cookies de sessão.",
            },
            {
                "title": "Proteção CSRF ausente em formulário crítico",
                "category": "csrf",
                "severity": "medium",
                "owasp": "A01:2021 Broken Access Control",
                "cwe": "CWE-352",
                "description": "Requisições que alteram estado não validam token anti-CSRF.",
                "recommendation": "Habilitar validação de token CSRF em todas as requisições POST/PUT/DELETE.",
            },
        ]

        created_catalog = 0
        for cdata in catalog_data:
            _, was_created = CatalogEntry.objects.get_or_create(title=cdata["title"], defaults=cdata)
            if was_created:
                created_catalog += 1

        self.stdout.write(
            self.style.SUCCESS(
                f"Seed concluído: {Project.objects.count()} projetos, {Finding.objects.count()} achados "
                f"({created_findings} novos), {CatalogEntry.objects.count()} itens no catálogo ({created_catalog} novos)."
            )
        )
