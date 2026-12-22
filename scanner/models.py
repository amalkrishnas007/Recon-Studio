from django.db import models


class ScanResult(models.Model):
    """One completed target assessment from /api/assess/."""

    target = models.CharField(max_length=2048)
    final_url = models.URLField(max_length=2048)
    status_code = models.IntegerField(null=True, blank=True)
    server = models.CharField(max_length=255, blank=True, default="")
    content_type = models.CharField(max_length=255, blank=True, default="")
    response_time_ms = models.FloatField(null=True, blank=True)
    https = models.BooleanField(default=False)
    missing_headers = models.JSONField(default=list, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.target} ({self.status_code})"