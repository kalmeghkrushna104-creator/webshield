from rest_framework import serializers
from .models import ActivityLog, Assessment, AssessmentReport, SecurityFinding, User, Website


class UserSerializer(serializers.ModelSerializer):
    class Meta:
        model = User
        fields = [
            "id",
            "username",
            "email",
            "full_name",
            "organization",
            "role",
            "is_active",
            "created_at",
            "last_login",
        ]


class WebsiteSerializer(serializers.ModelSerializer):
    assessment_count = serializers.IntegerField(read_only=True, default=0)
    latest_score = serializers.IntegerField(read_only=True, default=None)
    latest_risk_level = serializers.CharField(read_only=True, default=None)
    last_assessed_at = serializers.DateTimeField(read_only=True, default=None)

    class Meta:
        model = Website
        fields = [
            "id",
            "url",
            "hostname",
            "label",
            "authorized_confirmed",
            "created_at",
            "updated_at",
            "assessment_count",
            "latest_score",
            "latest_risk_level",
            "last_assessed_at",
        ]


class SecurityFindingSerializer(serializers.ModelSerializer):
    class Meta:
        model = SecurityFinding
        fields = "__all__"


class AssessmentSerializer(serializers.ModelSerializer):
    hostname = serializers.CharField(source="website.hostname", read_only=True)
    label = serializers.CharField(source="website.label", read_only=True)
    report_reference = serializers.CharField(source="report.report_reference", read_only=True, default=None)

    class Meta:
        model = Assessment
        fields = "__all__"


class AssessmentReportSerializer(serializers.ModelSerializer):
    target_url = serializers.CharField(source="assessment.target_url", read_only=True)
    security_score = serializers.IntegerField(source="assessment.security_score", read_only=True)
    risk_level = serializers.CharField(source="assessment.risk_level", read_only=True)
    total_findings = serializers.IntegerField(source="assessment.total_findings", read_only=True)
    hostname = serializers.CharField(source="assessment.website.hostname", read_only=True)

    class Meta:
        model = AssessmentReport
        fields = [
            "id",
            "assessment_id",
            "report_reference",
            "generated_at",
            "target_url",
            "security_score",
            "risk_level",
            "total_findings",
            "hostname",
        ]


class ActivityLogSerializer(serializers.ModelSerializer):
    username = serializers.CharField(source="user.username", read_only=True, default=None)

    class Meta:
        model = ActivityLog
        fields = ["id", "user_id", "username", "action", "target", "details", "ip_address", "created_at"]
