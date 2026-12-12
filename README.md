# VulnCase

Aplicação web feita em Django para cadastro, priorização e acompanhamento de vulnerabilidades e achados de segurança.

## Funcionalidades

- Cadastro de projetos/ativos (web, mobile, rede/infraestrutura e código-fonte).
- Registro de achados com severidade, status, categoria, responsável, OWASP Top 10, CWE, CVE, descrição e recomendação de correção.
- Deduplicação básica por similaridade de título/categoria no mesmo projeto.
- Catálogo de achados pré-cadastrados para agilizar novos registros.
- Histórico de alterações com comentários nas mudanças de status.
- Anexo de evidências (texto/saída de comando e arquivos de até 5 MB) com download autenticado.
- Importação de achados em lote via JSON, CSV e XML do Nmap (`-oX`).
- Dashboard com resumo por severidade e status, além de relatórios por projeto em HTML e Markdown.
- Controle de acesso por perfil: `admin` (acesso total), `analyst` (cria/edita projetos e achados, importa arquivos) e `developer` (atualiza status e evidências apenas dos achados atribuídos a si).

## Controles de segurança implementados

- Hash de senhas com Argon2 (`Argon2PasswordHasher`) e tamanho mínimo de 10 caracteres.
- Bloqueio temporário no login após 5 tentativas falhas (5 minutos, HTTP 429).
- `Content-Security-Policy` restritiva (`default-src 'self'`), sem estilos ou scripts inline nos templates.
- Cabeçalhos `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin` e `Permissions-Policy`.
- Leitura de XML do Nmap feita com `defusedxml` para evitar XXE.
- Evidências salvas com nome aleatório (`UUID`), restritas a 5 MB e às extensões `.png`, `.jpg`, `.jpeg`, `.txt`, `.log`, `.pdf`, `.xml`, `.json` e `.csv`, servidas somente por view autenticada.
- Importação limitada a 1 MB e até 500 registros por arquivo.
- `SECRET_KEY` lida de variável de ambiente.

## Estrutura e modelos

O projeto está dividido em `config/` (configurações Django, rotas raiz e WSGI) e `core/` (aplicação principal com views, formulários, middleware de segurança, templates, estáticos, comando `seed_demo` e testes).

Entidades principais em `core/models.py`:
- `Profile`: estende o usuário do Django com o papel (`admin`, `analyst`, `developer`).
- `Project`: projeto ou ativo avaliado (web, mobile, rede ou código-fonte).
- `Finding`: vulnerabilidade/achado com severidade, status, categoria, responsável, OWASP, CWE, CVE e correção proposta.
- `Evidence`: texto/saída de comando ou arquivo anexado a um achado.
- `HistoryEntry`: registro das alterações feitas em um achado.
- `CatalogEntry`: modelos reutilizáveis de achados para preenchimento rápido.

## Requisitos

- Python 3.10+
- Dependências em `requirements.txt` (`Django`, `defusedxml`, `argon2-cffi`)

## Como executar

Clone o repositório e entre na pasta do projeto:

```bash
git clone https://github.com/SamuelIzumisawa/Projeto-Integrador---Vulncase.git
cd Projeto-Integrador---Vulncase
```

Crie e ative o ambiente virtual e instale as dependências:

Linux / macOS:
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Windows (PowerShell):
```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Aplique as migrações e crie um superusuário (senha com no mínimo 10 caracteres):

```bash
python manage.py migrate
python manage.py createsuperuser
```

Suba o servidor localmente:

Linux / macOS:
```bash
DJANGO_DEBUG=1 python manage.py runserver
```

Windows (PowerShell):
```powershell
$env:DJANGO_DEBUG="1"; python manage.py runserver
```

*(Caso não informe `DJANGO_SECRET_KEY`, uma chave aleatória é gerada automaticamente em memória a cada inicialização.)*

Acesse:
- Aplicação: `http://127.0.0.1:8000/`
- Admin Django: `http://127.0.0.1:8000/admin/`

### Variáveis de ambiente (opcionais em desenvolvimento)

- `DJANGO_SECRET_KEY`: chave secreta da aplicação (gerada automaticamente com `secrets.token_urlsafe(50)` se omitida).
- `DJANGO_DEBUG`: `0` por padrão; use `1` em desenvolvimento local.
- `DJANGO_ALLOWED_HOSTS`: hosts permitidos separados por vírgula (padrão: `localhost,127.0.0.1`).
- `DJANGO_HTTPS`: com `DJANGO_DEBUG=0`, defina `1` para ativar cookies `Secure` e `HSTS`.

## Dados de exemplo

Para popular o banco local com projetos, achados, evidências, catálogo e usuários de teste (apenas para desenvolvimento):

```bash
python manage.py seed_demo
```

Usuários criados pelo comando:

| Usuário | Senha | Perfil |
|---|---|---|
| `analista` | `Analista@2026!` | Analista |
| `dev_maria` | `DevMaria@2026!` | Desenvolvedor |
| `dev_joao` | `DevJoao@2026!` | Desenvolvedor |

## Testes

```bash
python manage.py test -v 2
```

Os testes em `core/tests.py` cobrem:
- Autenticação, logout via POST e bloqueio por força bruta no login.
- Presença dos cabeçalhos de segurança e conformidade dos templates com a CSP.
- Regras de permissão (RBAC) para projetos, achados e evidências.
- Validação de CWE/CVE, deduplicação, catálogo, filtros, dashboard e relatórios (HTML e Markdown).
- Validação de extensões no upload e download autenticado de evidências.
- Importação de JSON, CSV e Nmap XML, além da rejeição de payloads XXE.
- Idempotência do comando `seed_demo`.

## Formatos de importação

JSON:

```json
[
  {
    "title": "XSS refletido na busca",
    "severity": "high",
    "category": "xss",
    "cwe": "CWE-79",
    "cve": "CVE-2024-12345",
    "description": "Parâmetro q refletido sem escape.",
    "recommendation": "Aplicar escape contextual e manter CSP restritiva."
  }
]
```

CSV:

```csv
title,severity,category,cwe,cve,description,recommendation
"SQL Injection no login",critical,sqli,CWE-89,CVE-2024-54321,"Concatenação direta","Usar consultas parametrizadas"
```

Nmap XML:

```bash
nmap -sV -oX scan.xml 192.168.1.10
```

## Escopo e limitações

Por ser uma ferramenta leve voltada a uso local e laboratórios, o projeto utiliza SQLite e o cache em memória padrão do Django (`LocMemCache`) para o bloqueio de tentativas de login. Em um ambiente de produção com múltiplos workers, seria necessário configurar um banco como PostgreSQL, um cache compartilhado (Redis/Memcached) e servir atrás de um proxy reverso com HTTPS (`DJANGO_DEBUG=0`, `DJANGO_HTTPS=1` e `DJANGO_SECRET_KEY` fixa).
