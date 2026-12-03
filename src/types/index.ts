export type UserRole = 'user' | 'admin';

export interface User {
  id: number;
  username: string;
  email: string;
  full_name: string;
  organization: string;
  role: UserRole;
  is_active: number | boolean;
  created_at: string;
  last_login: string | null;
}

export interface Website {
  id: number;
  user_id: number;
  url: string;
  hostname: string;
  label: string;
  authorized_confirmed: number | boolean;
  created_at: string;
  updated_at: string;
  assessment_count?: number;
  latest_score?: number | null;
  latest_risk_level?: RiskLevel | null;
  last_assessed_at?: string | null;
}

export type SeverityLevel = 'Critical' | 'High' | 'Medium' | 'Low';
export type RiskLevel = 'Low Risk' | 'Moderate Risk' | 'High Risk' | 'Critical Risk';

export interface ModuleCheckResult {
  status: 'passed' | 'warning' | 'failed' | 'unavailable' | 'skipped';
  summary: string;
  details: Record<string, unknown>;
}

export interface Assessment {
  id: number;
  user_id: number;
  website_id: number;
  target_url: string;
  resolved_ip: string;
  status: 'pending' | 'running' | 'completed' | 'failed';
  security_score: number;
  risk_level: RiskLevel;
  total_findings: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  checks_selected: string | Record<string, boolean>;
  check_results: string | Record<string, ModuleCheckResult>;
  scoring_note: string;
  duration_ms: number;
  created_at: string;
  completed_at: string | null;
  hostname?: string;
  label?: string;
  report_reference?: string;
}

export interface SecurityFinding {
  id: number;
  assessment_id: number;
  category: string;
  title: string;
  severity: SeverityLevel;
  status: 'Open' | 'Passed' | 'Unavailable';
  description: string;
  evidence: string;
  recommendation: string;
  deduction_points: number;
  created_at: string;
}

export interface AssessmentReportItem {
  id: number;
  assessment_id: number;
  report_reference: string;
  generated_at: string;
  target_url: string;
  security_score: number;
  risk_level: RiskLevel;
  total_findings: number;
  created_at: string;
  hostname: string;
}

export interface ActivityLogItem {
  id: number;
  user_id: number | null;
  username: string | null;
  action: string;
  target: string;
  details: string;
  ip_address: string;
  created_at: string;
}

export interface DashboardStatsResponse {
  summary: {
    totalAssessments: number;
    totalWebsites: number;
    averageScore: number;
    lowRiskWebsites: number;
    moderateRiskWebsites: number;
    highRiskWebsites: number;
    criticalRiskWebsites: number;
  };
  severityDistribution: Array<{ severity: SeverityLevel; count: number }>;
  scoreTrend: Array<{ id: number; label: string; date: string; score: number }>;
  recentAssessments: Assessment[];
}
