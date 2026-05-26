from django.contrib import admin
from .models import Repository, ScanReport

@admin.register(Repository)
class RepositoryAdmin(admin.ModelAdmin):
    list_display = ('name', 'url', 'created_at')
    search_fields = ('name', 'url')

@admin.register(ScanReport)
class ScanReportAdmin(admin.ModelAdmin):
    list_display = ('id', 'repository', 'commit_hash', 'status', 'created_at')
    list_filter = ('status', 'repository')
    search_fields = ('commit_hash', 'repository__name')
    readonly_fields = ('created_at', 'completed_at')