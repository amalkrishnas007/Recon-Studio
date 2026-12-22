"""
URL configuration for recon_ai project.

The `urlpatterns` list routes URLs to views.
"""

from django.contrib import admin
from django.urls import path
from scanner import views


urlpatterns = [

    # ==========================================
    # DJANGO ADMIN
    # ==========================================

    path(
        "admin/",
        admin.site.urls
    ),


    # ==========================================
    # MAIN RECON STUDIO DASHBOARD
    # ==========================================

    path(
        "",
        views.dashboard,
        name="dashboard"
    ),


    # ==========================================
    # RECON MODULES
    # ==========================================

    # Initial Recon + Security Headers
    path(
        "api/assess/",
        views.assess_target,
        name="assess_target"
    ),

    # Subdomain Discovery
    path(
        "api/subdomains/",
        views.subdomain_scan,
        name="subdomain_scan"
    ),

    # Ports & Services
    path(
        "api/ports/",
        views.port_scan,
        name="port_scan"
    ),

    # Technologies
    path(
        "api/technologies/",
        views.technologies_scan,
        name="technologies_scan"
    ),


    # ==========================================
    # AI SECURITY ASSISTANT
    # ==========================================

    path(
        "api/ai/analyze/",
        views.ai_analyze,
        name="ai_analyze"
    ),


    # ==========================================
    # SCAN HISTORY
    # ==========================================

    path(
        "api/history/",
        views.scan_history,
        name="scan_history"
    ),
]