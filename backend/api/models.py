from django.contrib.auth.models import AbstractUser
from django.db import models


class User(AbstractUser):
    ROLE_CHOICES = (
        ("user", "Standard User"),
        ("admin", "Administrator"),
    )
    email = models.EmailField(unique=True)
    full_name = models.CharField(max_length=150, blank=True, default="")
    organization = models.CharField(max_length=150, blank=True, default="")
    role = models.CharField(max_length=16, choices=ROLE_CHOICES, default="user")
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self) -> str:
        return f"{self.username} ({self.role})"


class Website(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="websites")
    url = models.URLField(max_length=512)
    hostname = models.CharField(max_length=255)
    label = models.CharField(max_length=120, blank=True, default="")
    authorized_confirmed = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        unique_together = ("user", "hostname")
        ordering = ["-updated_at"]

    def __str__(self) -> str:
        return self.hostname


class Assessment(models.Model):
    STATUS_CHOICES = (
        ("pending", "Pending"),
        ("running", "Running"),
        ("completed", "Completed"),
        ("failed", "Failed"),
    )
    RISK_CHOICES = (
        ("Low Risk", "Low Risk"),
        ("Moderate Risk", "Moderate Risk"),
        ("High Risk", "High Risk"),
        ("Critical Risk", "Critical Risk"),
    )

    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="assessments")
    website = models.ForeignKey(Website, on_delete=models.CASCADE, related_name="assessments")
    target_url = models.URLField(max_length=512)
    resolved_ip = models.CharField(max_length=64, blank=True, default="")
    status = models.CharField(max_length=16, choices=STATUS_CHOICES, default="completed")
    security_score = models.IntegerField(default=0)
    risk_level = models.CharField(max_length=32, choices=RISK_CHOICES, default="Critical Risk")
    total_findings = models.IntegerField(default=0)
    critical_count = models.IntegerField(default=0)
    high_count = models.IntegerField(default=0)
    medium_count = models.IntegerField(default=0)
    low_count = models.IntegerField(default=0)
    checks_selected = models.JSONField(default=dict)
    check_results = models.JSONField(default=dict)
    scoring_note = models.TextField(
        default="Proposed WebShield Scoring Method (heuristic configuration index, not an industry-standard certification)."
    )
    duration_ms = models.IntegerField(default=0)
    created_at = models.DateTimeField(auto_now_add=True)
    completed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at"]


class SecurityFinding(models.Model):
    SEVERITY_CHOICES = (
        ("Critical", "Critical"),
        ("High", "High"),
        ("Medium", "Medium"),
        ("Low", "Low"),
    )
    STATUS_CHOICES = (
        ("Open", "Open"),
        ("Passed", "Passed"),
        ("Unavailable", "Unavailable"),
    )

    assessment = models.ForeignKey(Assessment, on_delete=models.CASCADE, related_name="findings")
    category = models.CharField(max_length=64)
    title = models.CharField(max_length=255)
    severity = models.CharField(max_length=16, choices=SEVERITY_CHOICES)
    status = models.CharField(max_length=16, choices=STATUS_CHOICES, default="Open")
    description = models.TextField()
    evidence = models.TextField(blank=True, default="")
    recommendation = models.TextField()
    deduction_points = models.IntegerField(default=0)
    created_at = models.DateTimeField(auto_now_add=True)


class AssessmentReport(models.Model):
    assessment = models.OneToOneField(Assessment, on_delete=models.CASCADE, related_name="report")
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="reports")
    report_reference = models.CharField(max_length=64, unique=True)
    generated_at = models.DateTimeField(auto_now_add=True)


class ActivityLog(models.Model):
    user = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True, related_name="activity_logs")
    action = models.CharField(max_length=64)
    target = models.CharField(max_length=255, blank=True, default="")
    details = models.TextField(blank=True, default="")
    ip_address = models.CharField(max_length=64, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]
