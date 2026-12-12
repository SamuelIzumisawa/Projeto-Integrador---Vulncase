from django.contrib.auth.views import LogoutView
from django.urls import path

from . import views

urlpatterns = [
    path("login/", views.ThrottledLoginView.as_view(), name="login"),
    path("logout/", LogoutView.as_view(), name="logout"),
    path("", views.dashboard, name="dashboard"),
    path("projetos/", views.project_list, name="project_list"),
    path("projetos/novo/", views.project_create, name="project_create"),
    path("projetos/<int:pk>/", views.project_detail, name="project_detail"),
    path("projetos/<int:pk>/editar/", views.project_edit, name="project_edit"),
    path("projetos/<int:pk>/excluir/", views.project_delete, name="project_delete"),
    path("projetos/<int:pk>/relatorio.md", views.report_markdown, name="report_markdown"),
    path("projetos/<int:pk>/relatorio/", views.report_html, name="report_html"),
    path("achados/", views.finding_list, name="finding_list"),
    path("achados/novo/", views.finding_create, name="finding_create"),
    path("achados/importar/", views.import_findings, name="import_findings"),
    path("achados/<int:pk>/", views.finding_detail, name="finding_detail"),
    path("achados/<int:pk>/editar/", views.finding_edit, name="finding_edit"),
    path("achados/<int:pk>/excluir/", views.finding_delete, name="finding_delete"),
    path("achados/<int:pk>/evidencia/", views.evidence_add, name="evidence_add"),
    path("evidencias/<int:pk>/baixar/", views.evidence_download, name="evidence_download"),
]
