from django.contrib import admin

from .models import ScanResult


@admin.register(ScanResult)
class ScanResultAdmin(admin.ModelAdmin):
    list_display = (
        "target",
        "status_code",
        "https",
        "response_time_ms",
        "created_at",
    )
    list_filter = ("https",)
    search_fields = ("target", "final_url")