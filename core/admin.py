from django.contrib import admin
from .models import CatalogEntry, Evidence, Finding, HistoryEntry, Profile, Project

for m in (Profile, Project, Finding, Evidence, HistoryEntry, CatalogEntry):
    admin.site.register(m)
