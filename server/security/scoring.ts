export type SeverityLevel = 'Critical' | 'High' | 'Medium' | 'Low';
export type RiskLevel = 'Low Risk' | 'Moderate Risk' | 'High Risk' | 'Critical Risk';

export interface FindingInput {
  category:
    | 'HTTPS / TLS'
    | 'Security Headers'
    | 'Cookie Security'
    | 'Information Disclosure'
    | 'DNS / Domain'
    | 'Authorized Ports';
  title: string;
  severity: SeverityLevel;
  status: 'Open' | 'Passed' | 'Unavailable';
  description: string;
  evidence: string;
  recommendation: string;
}

export const SEVERITY_DEDUCTIONS: Record<SeverityLevel, number> = {
  Critical: 25,
  High: 15,
  Medium: 8,
  Low: 3,
};

export interface ScoreSummary {
  securityScore: number;
  riskLevel: RiskLevel;
  totalFindings: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  totalDeductions: number;
  scoringNote: string;
}

export function calculateWebShieldScore(findings: FindingInput[]): ScoreSummary {
  let criticalCount = 0;
  let highCount = 0;
  let mediumCount = 0;
  let lowCount = 0;
  let totalDeductions = 0;

  for (const f of findings) {
    if (f.status !== 'Open') continue;

    const deduction = SEVERITY_DEDUCTIONS[f.severity];
    totalDeductions += deduction;

    if (f.severity === 'Critical') criticalCount++;
    else if (f.severity === 'High') highCount++;
    else if (f.severity === 'Medium') mediumCount++;
    else if (f.severity === 'Low') lowCount++;
  }

  const securityScore = Math.max(0, 100 - totalDeductions);

  let riskLevel: RiskLevel;
  if (securityScore >= 90) riskLevel = 'Low Risk';
  else if (securityScore >= 70) riskLevel = 'Moderate Risk';
  else if (securityScore >= 40) riskLevel = 'High Risk';
  else riskLevel = 'Critical Risk';

  return {
    securityScore,
    riskLevel,
    totalFindings: criticalCount + highCount + mediumCount + lowCount,
    criticalCount,
    highCount,
    mediumCount,
    lowCount,
    totalDeductions,
    scoringNote:
      'Proposed WebShield Scoring Method (Initial 100; Critical -25, High -15, Medium -8, Low -3). Educational risk heuristic, not an industry-standard CVSS or compliance rating.',
  };
}
