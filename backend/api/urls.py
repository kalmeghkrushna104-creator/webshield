from django.urls import path
from . import views

urlpatterns = [
    path("health", views.health_view),
    path("auth/bootstrap-status", views.bootstrap_status_view),
    path("auth/claim-admin", views.claim_admin_view),
    path("auth/register", views.register_view),
    path("auth/login", views.login_view),
    path("auth/logout", views.logout_view),
    path("auth/me", views.me_view),
    path("auth/profile", views.update_profile_view),
    path("auth/change-password", views.change_password_view),
    path("dashboard/stats", views.dashboard_stats_view),
    path("websites", views.websites_view),
    path("websites/<int:website_id>", views.website_delete_view),
    path("assessments", views.assessments_view),
    path("assessments/compare", views.compare_assessments_view),
    path("assessments/<int:assessment_id>", views.assessment_detail_view),
    path("reports", views.reports_list_view),
    path("reports/<int:assessment_id>/pdf", views.download_report_pdf_view),
    path("admin/overview", views.admin_overview_view),
    path("admin/users", views.admin_users_view),
    path("admin/users/<int:user_id>", views.admin_user_update_view),
    path("admin/logs", views.admin_logs_view),
]
