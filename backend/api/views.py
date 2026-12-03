import os
import time
from django.contrib.auth import authenticate
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError
from django.db.models import Avg, Count, Q
from django.http import HttpResponse
from django.utils import timezone
from rest_framework import status
from rest_framework.authtoken.models import Token
from rest_framework.decorators import api_view, permission_classes, throttle_classes
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.throttling import UserRateThrottle

from scanner.engine import execute_security_assessment
from scanner.pdf_report import generate_assessment_pdf
from scanner.scoring import SEVERITY_DEDUCTIONS
from scanner.ssrf_guard import validate_and_resolve_target

from .models import ActivityLog, Assessment, AssessmentReport, SecurityFinding, User, Website
from .permissions import IsWebShieldAdmin
from .serializers import (
    ActivityLogSerializer,
    AssessmentReportSerializer,
    AssessmentSerializer,
    SecurityFindingSerializer,
    UserSerializer,
    WebsiteSerializer,
)


class AssessmentScanThrottle(UserRateThrottle):
    scope = "assessment_scan"


def _log_activity(user, action: str, target: str = "", details: str = "", request=None):
    ip = ""
    if request is not None:
        fwd = request.META.get("HTTP_X_FORWARDED_FOR", "")
        ip = fwd.split(",")[0].strip() if fwd else request.META.get("REMOTE_ADDR", "")
    ActivityLog.objects.create(user=user, action=action, target=target, details=details, ip_address=ip)


@api_view(["GET"])
@permission_classes([AllowAny])
def health_view(request):
    return Response({"status": "ok", "service": "WebShield Django API", "engine": "sqlite"})


@api_view(["GET"])
@permission_classes([AllowAny])
def bootstrap_status_view(request):
    has_admin = User.objects.filter(role="admin").exists()
    requires_passcode = bool(os.environ.get("ADMIN_BOOTSTRAP_PASSCODE", "").strip())
    return Response({"hasAdmin": has_admin, "requiresPasscode": requires_passcode})


@api_view(["POST"])
@permission_classes([AllowAny])
def claim_admin_view(request):
    if User.objects.filter(role="admin").exists():
        return Response({"error": "An administrator account has already been configured."}, status=status.HTTP_409_CONFLICT)

    env_passcode = os.environ.get("ADMIN_BOOTSTRAP_PASSCODE", "").strip()
    if env_passcode and request.data.get("passcode") != env_passcode:
        return Response({"error": "Invalid administrator setup passcode."}, status=status.HTTP_403_FORBIDDEN)

    username = (request.data.get("username") or "").strip()
    email = (request.data.get("email") or "").strip().lower()
    password = request.data.get("password") or ""

    if len(username) < 3 or not email:
        return Response({"error": "Valid username and email are required."}, status=status.HTTP_400_BAD_REQUEST)

    try:
        validate_password(password)
    except ValidationError as exc:
        return Response({"error": " ".join(exc.messages)}, status=status.HTTP_400_BAD_REQUEST)

    user = User.objects.create_user(
        username=username,
        email=email,
        password=password,
        full_name=(request.data.get("full_name") or "").strip(),
        organization=(request.data.get("organization") or "").strip(),
        role="admin",
        is_staff=True,
    )
    user.last_login = timezone.now()
    user.save(update_fields=["last_login"])
    token, _ = Token.objects.get_or_create(user=user)
    _log_activity(user, "ADMIN_CLAIMED", username, "Initial administrator account claimed", request)
    return Response({"token": token.key, "user": UserSerializer(user).data}, status=status.HTTP_201_CREATED)


@api_view(["POST"])
@permission_classes([AllowAny])
def register_view(request):
    username = (request.data.get("username") or "").strip()
    email = (request.data.get("email") or "").strip().lower()
    password = request.data.get("password") or ""

    if len(username) < 3 or not email:
        return Response({"error": "Username and valid email are required."}, status=status.HTTP_400_BAD_REQUEST)
    if User.objects.filter(Q(username__iexact=username) | Q(email__iexact=email)).exists():
        return Response({"error": "Username or email already exists."}, status=status.HTTP_409_CONFLICT)

    try:
        validate_password(password)
    except ValidationError as exc:
        return Response({"error": " ".join(exc.messages)}, status=status.HTTP_400_BAD_REQUEST)

    user = User.objects.create_user(
        username=username,
        email=email,
        password=password,
        full_name=(request.data.get("full_name") or "").strip(),
        organization=(request.data.get("organization") or "").strip(),
        role="user",
    )
    user.last_login = timezone.now()
    user.save(update_fields=["last_login"])
    token, _ = Token.objects.get_or_create(user=user)
    _log_activity(user, "USER_REGISTERED", username, "New user account registered", request)
    return Response({"token": token.key, "user": UserSerializer(user).data}, status=status.HTTP_201_CREATED)


@api_view(["POST"])
@permission_classes([AllowAny])
def login_view(request):
    identifier = (request.data.get("identifier") or "").strip()
    password = request.data.get("password") or ""
    if not identifier or not password:
        return Response({"error": "Username/email and password are required."}, status=status.HTTP_400_BAD_REQUEST)

    matched = User.objects.filter(Q(username__iexact=identifier) | Q(email__iexact=identifier)).first()
    user = authenticate(username=matched.username, password=password) if matched else None
    if user is None:
        return Response({"error": "Invalid credentials."}, status=status.HTTP_401_UNAUTHORIZED)
    if not user.is_active:
        return Response({"error": "Account is disabled."}, status=status.HTTP_403_FORBIDDEN)

    user.last_login = timezone.now()
    user.save(update_fields=["last_login"])
    token, _ = Token.objects.get_or_create(user=user)
    _log_activity(user, "USER_LOGIN", user.username, "Signed in successfully", request)
    return Response({"token": token.key, "user": UserSerializer(user).data})


@api_view(["POST"])
def logout_view(request):
    Token.objects.filter(user=request.user).delete()
    _log_activity(request.user, "USER_LOGOUT", request.user.username, "Signed out", request)
    return Response({"message": "Signed out successfully."})


@api_view(["GET"])
def me_view(request):
    return Response({"user": UserSerializer(request.user).data})


@api_view(["PATCH"])
def update_profile_view(request):
    user = request.user
    user.full_name = (request.data.get("full_name") or user.full_name).strip()[:120]
    user.organization = (request.data.get("organization") or user.organization).strip()[:120]
    user.save(update_fields=["full_name", "organization"])
    _log_activity(user, "PROFILE_UPDATED", user.username, "Updated profile details", request)
    return Response({"user": UserSerializer(user).data})


@api_view(["POST"])
def change_password_view(request):
    user = request.user
    current_password = request.data.get("current_password") or ""
    new_password = request.data.get("new_password") or ""
    if not user.check_password(current_password):
        return Response({"error": "Current password is incorrect."}, status=status.HTTP_401_UNAUTHORIZED)
    try:
        validate_password(new_password, user=user)
    except ValidationError as exc:
        return Response({"error": " ".join(exc.messages)}, status=status.HTTP_400_BAD_REQUEST)
    user.set_password(new_password)
    user.save()
    _log_activity(user, "PASSWORD_CHANGED", user.username, "Password changed", request)
    return Response({"message": "Password updated successfully."})


@api_view(["GET"])
def dashboard_stats_view(request):
    user = request.user
    websites_count = Website.objects.filter(user=user).count()
    assessments = list(Assessment.objects.filter(user=user).select_related("website").order_by("-created_at"))
    completed = [a for a in assessments if a.status == "completed"]
    avg_score = round(sum(a.security_score for a in completed) / len(completed)) if completed else 0

    latest_by_site = {}
    for a in completed:
        if a.website_id not in latest_by_site:
            latest_by_site[a.website_id] = a

    risk_counts = {"Low Risk": 0, "Moderate Risk": 0, "High Risk": 0, "Critical Risk": 0}
    for a in latest_by_site.values():
        if a.risk_level in risk_counts:
            risk_counts[a.risk_level] += 1

    severity_totals = {
        "Critical": sum(a.critical_count for a in completed),
        "High": sum(a.high_count for a in completed),
        "Medium": sum(a.medium_count for a in completed),
        "Low": sum(a.low_count for a in completed),
    }

    score_trend = [
        {"id": a.id, "label": a.website.hostname, "date": a.created_at.isoformat(), "score": a.security_score}
        for a in reversed(completed[:12])
    ]

    return Response(
        {
            "summary": {
                "totalAssessments": len(assessments),
                "totalWebsites": websites_count,
                "averageScore": avg_score,
                "lowRiskWebsites": risk_counts["Low Risk"],
                "moderateRiskWebsites": risk_counts["Moderate Risk"],
                "highRiskWebsites": risk_counts["High Risk"],
                "criticalRiskWebsites": risk_counts["Critical Risk"],
            },
            "severityDistribution": [{"severity": k, "count": v} for k, v in severity_totals.items()],
            "scoreTrend": score_trend,
            "recentAssessments": AssessmentSerializer(assessments[:8], many=True).data,
        }
    )


@api_view(["GET", "POST"])
def websites_view(request):
    if request.method == "GET":
        qs = Website.objects.filter(user=request.user).annotate(assessment_count=Count("assessments"))
        items = []
        for site in qs:
            latest = site.assessments.first()
            data = WebsiteSerializer(site).data
            data["assessment_count"] = site.assessment_count
            data["latest_score"] = latest.security_score if latest else None
            data["latest_risk_level"] = latest.risk_level if latest else None
            data["last_assessed_at"] = latest.created_at.isoformat() if latest else None
            items.append(data)
        return Response({"websites": items})

    if request.data.get("authorized_confirmed") is not True:
        return Response({"error": "Explicit authorization confirmation is required."}, status=status.HTTP_400_BAD_REQUEST)

    try:
        validated = validate_and_resolve_target(request.data.get("url") or "")
    except ValueError as exc:
        return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)

    if Website.objects.filter(user=request.user, hostname=validated.hostname).exists():
        return Response({"error": f'Website "{validated.hostname}" already exists.'}, status=status.HTTP_409_CONFLICT)

    label = (request.data.get("label") or "").strip()[:80] or validated.hostname
    site = Website.objects.create(
        user=request.user,
        url=validated.normalized_url,
        hostname=validated.hostname,
        label=label,
        authorized_confirmed=True,
    )
    _log_activity(request.user, "WEBSITE_ADDED", validated.hostname, validated.normalized_url, request)
    return Response({"website": WebsiteSerializer(site).data}, status=status.HTTP_201_CREATED)


@api_view(["DELETE"])
def website_delete_view(request, website_id: int):
    site = Website.objects.filter(id=website_id, user=request.user).first()
    if site is None:
        return Response({"error": "Website not found."}, status=status.HTTP_404_NOT_FOUND)
    hostname = site.hostname
    site.delete()
    _log_activity(request.user, "WEBSITE_DELETED", hostname, f"Website ID {website_id} deleted", request)
    return Response({"message": "Website deleted."})


@api_view(["GET", "POST"])
@throttle_classes([AssessmentScanThrottle])
def assessments_view(request):
    if request.method == "GET":
        qs = Assessment.objects.filter(user=request.user).select_related("website", "report")
        website_id = request.query_params.get("website_id")
        if website_id:
            qs = qs.filter(website_id=website_id)
        return Response({"assessments": AssessmentSerializer(qs, many=True).data})

    if request.data.get("authorized_confirmed") is not True:
        return Response(
            {"error": "Explicit authorization confirmation is required before running an assessment."},
            status=status.HTTP_400_BAD_REQUEST,
        )

    raw_checks = request.data.get("checks") or {}
    checks = {
        "https_tls": raw_checks.get("https_tls", True) is not False,
        "security_headers": raw_checks.get("security_headers", True) is not False,
        "cookies": raw_checks.get("cookies", True) is not False,
        "info_disclosure": raw_checks.get("info_disclosure", True) is not False,
        "dns_info": raw_checks.get("dns_info", True) is not False,
        "port_assessment": raw_checks.get("port_assessment", False) is True,
    }
    if not any(checks.values()):
        return Response({"error": "Select at least one security check module."}, status=status.HTTP_400_BAD_REQUEST)

    try:
        validated = validate_and_resolve_target(request.data.get("url") or "")
    except ValueError as exc:
        _log_activity(request.user, "ASSESSMENT_BLOCKED", str(request.data.get("url") or "")[:120], str(exc), request)
        return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)

    website, created = Website.objects.get_or_create(
        user=request.user,
        hostname=validated.hostname,
        defaults={
            "url": validated.normalized_url,
            "label": (request.data.get("label") or "").strip()[:80] or validated.hostname,
            "authorized_confirmed": True,
        },
    )
    if not created:
        website.url = validated.normalized_url
        website.save(update_fields=["url", "updated_at"])

    started = time.monotonic()
    result = execute_security_assessment(validated, checks)
    duration_ms = int((time.monotonic() - started) * 1000)
    score = result["score_summary"]

    assessment = Assessment.objects.create(
        user=request.user,
        website=website,
        target_url=result["final_url"],
        resolved_ip=result["resolved_ip"],
        status="completed",
        security_score=score["security_score"],
        risk_level=score["risk_level"],
        total_findings=score["total_findings"],
        critical_count=score["critical_count"],
        high_count=score["high_count"],
        medium_count=score["medium_count"],
        low_count=score["low_count"],
        checks_selected=checks,
        check_results=result["check_results"],
        scoring_note=score["scoring_note"],
        duration_ms=duration_ms,
        completed_at=timezone.now(),
    )

    finding_objs = [
        SecurityFinding(
            assessment=assessment,
            category=f["category"],
            title=f["title"],
            severity=f["severity"],
            status=f.get("status", "Open"),
            description=f["description"],
            evidence=f.get("evidence", ""),
            recommendation=f["recommendation"],
            deduction_points=SEVERITY_DEDUCTIONS.get(f["severity"], 0) if f.get("status", "Open") == "Open" else 0,
        )
        for f in result["findings"]
    ]
    SecurityFinding.objects.bulk_create(finding_objs)

    report_ref = f"WS-{timezone.now().year}-{assessment.id:05d}"
    AssessmentReport.objects.create(assessment=assessment, user=request.user, report_reference=report_ref)
    _log_activity(
        request.user,
        "ASSESSMENT_COMPLETED",
        validated.hostname,
        f'Score {score["security_score"]}/100 ({score["risk_level"]})',
        request,
    )

    return Response(
        {
            "assessment": AssessmentSerializer(assessment).data,
            "findings": SecurityFindingSerializer(assessment.findings.all(), many=True).data,
            "reportReference": report_ref,
        },
        status=status.HTTP_201_CREATED,
    )


@api_view(["GET"])
def assessment_detail_view(request, assessment_id: int):
    qs = Assessment.objects.select_related("website", "report")
    assessment = qs.filter(id=assessment_id).first() if request.user.role == "admin" else qs.filter(id=assessment_id, user=request.user).first()
    if assessment is None:
        return Response({"error": "Assessment not found."}, status=status.HTTP_404_NOT_FOUND)
    return Response(
        {
            "assessment": AssessmentSerializer(assessment).data,
            "findings": SecurityFindingSerializer(assessment.findings.all(), many=True).data,
        }
    )


@api_view(["GET"])
def compare_assessments_view(request):
    first_id = request.query_params.get("first")
    second_id = request.query_params.get("second")
    first = Assessment.objects.filter(id=first_id, user=request.user).select_related("website").first()
    second = Assessment.objects.filter(id=second_id, user=request.user).select_related("website").first()
    if not first or not second:
        return Response({"error": "One or both assessments were not found."}, status=status.HTTP_404_NOT_FOUND)
    if first.website_id != second.website_id:
        return Response({"error": "Comparison requires two assessments of the same website."}, status=status.HTTP_400_BAD_REQUEST)

    first_findings = list(first.findings.all())
    second_findings = list(second.findings.all())
    first_titles = {f.title for f in first_findings}
    second_titles = {f.title for f in second_findings}

    return Response(
        {
            "baseline": AssessmentSerializer(first).data,
            "comparison": AssessmentSerializer(second).data,
            "scoreDelta": second.security_score - first.security_score,
            "resolvedFindings": SecurityFindingSerializer([f for f in first_findings if f.title not in second_titles], many=True).data,
            "newFindings": SecurityFindingSerializer([f for f in second_findings if f.title not in first_titles], many=True).data,
            "persistentFindings": SecurityFindingSerializer([f for f in second_findings if f.title in first_titles], many=True).data,
        }
    )


@api_view(["GET"])
def reports_list_view(request):
    reports = AssessmentReport.objects.filter(user=request.user).select_related("assessment", "assessment__website")
    return Response({"reports": AssessmentReportSerializer(reports, many=True).data})


@api_view(["GET"])
def download_report_pdf_view(request, assessment_id: int):
    qs = Assessment.objects.select_related("user", "website", "report")
    assessment = qs.filter(id=assessment_id).first() if request.user.role == "admin" else qs.filter(id=assessment_id, user=request.user).first()
    if assessment is None:
        return Response({"error": "Assessment report not found."}, status=status.HTTP_404_NOT_FOUND)

    report_ref = assessment.report.report_reference if hasattr(assessment, "report") else f"WS-{timezone.now().year}-{assessment.id:05d}"
    pdf_bytes = generate_assessment_pdf(
        {
            "assessment_id": assessment.id,
            "report_reference": report_ref,
            "target_url": assessment.target_url,
            "resolved_ip": assessment.resolved_ip,
            "assessed_at": assessment.created_at.strftime("%Y-%m-%d %H:%M:%S UTC"),
            "assessed_by": f"{assessment.user.username} ({assessment.user.email})",
            "security_score": assessment.security_score,
            "risk_level": assessment.risk_level,
            "total_findings": assessment.total_findings,
            "critical_count": assessment.critical_count,
            "high_count": assessment.high_count,
            "medium_count": assessment.medium_count,
            "low_count": assessment.low_count,
            "scoring_note": assessment.scoring_note,
            "findings": SecurityFindingSerializer(assessment.findings.all(), many=True).data,
        }
    )
    _log_activity(request.user, "REPORT_DOWNLOADED", assessment.website.hostname, f"Downloaded PDF {report_ref}", request)
    response = HttpResponse(pdf_bytes, content_type="application/pdf")
    response["Content-Disposition"] = f'attachment; filename="WebShield_Report_{assessment.website.hostname}_{assessment.id}.pdf"'
    return response


@api_view(["GET"])
@permission_classes([IsAuthenticated, IsWebShieldAdmin])
def admin_overview_view(request):
    avg_score = Assessment.objects.filter(status="completed").aggregate(avg=Avg("security_score"))["avg"]
    risk_breakdown = list(Assessment.objects.values("risk_level").annotate(count=Count("id")))
    recent = Assessment.objects.select_related("user", "website").order_by("-created_at")[:15]
    return Response(
        {
            "stats": {
                "totalUsers": User.objects.count(),
                "activeUsers": User.objects.filter(is_active=True).count(),
                "totalWebsites": Website.objects.count(),
                "totalAssessments": Assessment.objects.count(),
                "averageScore": round(avg_score) if avg_score is not None else 0,
            },
            "riskBreakdown": risk_breakdown,
            "recentAssessments": [
                {
                    "id": a.id,
                    "target_url": a.target_url,
                    "security_score": a.security_score,
                    "risk_level": a.risk_level,
                    "total_findings": a.total_findings,
                    "created_at": a.created_at.isoformat(),
                    "username": a.user.username,
                    "hostname": a.website.hostname,
                }
                for a in recent
            ],
        }
    )


@api_view(["GET"])
@permission_classes([IsAuthenticated, IsWebShieldAdmin])
def admin_users_view(request):
    users = User.objects.annotate(website_count=Count("websites", distinct=True), assessment_count=Count("assessments", distinct=True)).order_by("-created_at")
    payload = []
    for u in users:
        item = UserSerializer(u).data
        item["website_count"] = u.website_count
        item["assessment_count"] = u.assessment_count
        payload.append(item)
    return Response({"users": payload})


@api_view(["PATCH"])
@permission_classes([IsAuthenticated, IsWebShieldAdmin])
def admin_user_update_view(request, user_id: int):
    if user_id == request.user.id:
        return Response({"error": "Cannot modify your own active status or role."}, status=status.HTTP_400_BAD_REQUEST)
    target = User.objects.filter(id=user_id).first()
    if target is None:
        return Response({"error": "User not found."}, status=status.HTTP_404_NOT_FOUND)
    if "is_active" in request.data and isinstance(request.data["is_active"], bool):
        target.is_active = request.data["is_active"]
    if request.data.get("role") in ("user", "admin"):
        target.role = request.data["role"]
    target.save()
    _log_activity(request.user, "ADMIN_USER_UPDATED", target.username, f"Role={target.role}, Active={target.is_active}", request)
    return Response({"user": UserSerializer(target).data})


@api_view(["GET"])
@permission_classes([IsAuthenticated, IsWebShieldAdmin])
def admin_logs_view(request):
    logs = ActivityLog.objects.select_related("user").order_by("-created_at")[:100]
    return Response({"logs": ActivityLogSerializer(logs, many=True).data})
