import PDFDocument from 'pdfkit';

export interface PdfAssessmentData {
  assessmentId: number;
  reportReference: string;
  targetUrl: string;
  resolvedIp: string;
  assessedAt: string;
  assessedBy: string;
  securityScore: number;
  riskLevel: string;
  totalFindings: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  scoringNote: string;
  checkResults: Record<string, { status: string; summary: string }>;
  findings: Array<{
    category: string;
    title: string;
    severity: string;
    status: string;
    description: string;
    evidence: string;
    recommendation: string;
    deduction_points: number;
  }>;
}

export function generateAssessmentPdfBuffer(data: PdfAssessmentData): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const doc = new PDFDocument({
      size: 'A4',
      margin: 48,
      info: {
        Title: `WebShield Security Report - ${data.targetUrl}`,
        Author: 'WebShield Security Risk Assessment System',
        Subject: `Assessment #${data.assessmentId}`,
      },
    });

    const chunks: Buffer[] = [];
    doc.on('data', (chunk: Buffer) => chunks.push(chunk));
    doc.on('end', () => resolve(Buffer.concat(chunks)));
    doc.on('error', reject);

    const pageWidth = doc.page.width - 96;

    // Header banner
    doc.rect(0, 0, doc.page.width, 96).fill('#0A1628');
    doc
      .fillColor('#38BDF8')
      .font('Helvetica-Bold')
      .fontSize(20)
      .text('WEBSHIELD', 48, 28);
    doc
      .fillColor('#CBD5E1')
      .font('Helvetica')
      .fontSize(10)
      .text('Web Application Security Risk Assessment System  |  Assess. Identify. Improve.', 48, 54);
    doc
      .fillColor('#94A3B8')
      .fontSize(9)
      .text(`Report Ref: ${data.reportReference}`, 48, 70);

    doc.moveDown(3);
    doc.y = 114;

    // Report Metadata Grid
    doc.fillColor('#0F172A').font('Helvetica-Bold').fontSize(14).text('Assessment Executive Summary');
    doc.moveDown(0.5);

    const metaTop = doc.y;
    doc.rect(48, metaTop, pageWidth, 88).fillAndStroke('#F8FAFC', '#CBD5E1');
    doc.fillColor('#334155').font('Helvetica').fontSize(9.5);

    doc.text(`Assessment ID: #${data.assessmentId}`, 60, metaTop + 12);
    doc.text(`Target Website: ${data.targetUrl}`, 60, metaTop + 28, { width: 290 });
    doc.text(`Resolved IP: ${data.resolvedIp || 'Unavailable'}`, 60, metaTop + 44);
    doc.text(`Assessment Date: ${data.assessedAt}`, 60, metaTop + 60);

    // Score Box inside metadata card
    const scoreColor =
      data.securityScore >= 90
        ? '#059669'
        : data.securityScore >= 70
          ? '#D97706'
          : data.securityScore >= 40
            ? '#EA580C'
            : '#DC2626';

    doc
      .fillColor(scoreColor)
      .font('Helvetica-Bold')
      .fontSize(26)
      .text(`${data.securityScore}/100`, 380, metaTop + 14, { width: 150, align: 'right' });
    doc
      .fontSize(11)
      .text(data.riskLevel.toUpperCase(), 380, metaTop + 46, { width: 150, align: 'right' });
    doc
      .fillColor('#475569')
      .font('Helvetica')
      .fontSize(8.5)
      .text(`Total Open Findings: ${data.totalFindings}`, 380, metaTop + 64, {
        width: 150,
        align: 'right',
      });

    doc.y = metaTop + 104;

    // Severity Classification Summary
    doc.fillColor('#0F172A').font('Helvetica-Bold').fontSize(12).text('Findings Severity Distribution');
    doc.moveDown(0.4);

    const colW = pageWidth / 4;
    const sevTop = doc.y;
    const sevBoxes: Array<{ label: string; count: number; color: string }> = [
      { label: 'Critical (-25)', count: data.criticalCount, color: '#DC2626' },
      { label: 'High (-15)', count: data.highCount, color: '#EA580C' },
      { label: 'Medium (-8)', count: data.mediumCount, color: '#D97706' },
      { label: 'Low (-3)', count: data.lowCount, color: '#0284C7' },
    ];

    sevBoxes.forEach((box, idx) => {
      const x = 48 + idx * colW;
      doc.rect(x, sevTop, colW - 6, 44).fillAndStroke('#F1F5F9', '#CBD5E1');
      doc
        .fillColor(box.color)
        .font('Helvetica-Bold')
        .fontSize(15)
        .text(String(box.count), x + 10, sevTop + 8);
      doc
        .fillColor('#475569')
        .font('Helvetica')
        .fontSize(8.5)
        .text(box.label, x + 10, sevTop + 27);
    });

    doc.y = sevTop + 58;

    // Check Module Overview
    doc.fillColor('#0F172A').font('Helvetica-Bold').fontSize(12).text('Security Check Module Status');
    doc.moveDown(0.4);

    const moduleNames: Record<string, string> = {
      https_tls: 'HTTPS / TLS Configuration',
      security_headers: 'HTTP Security Headers',
      cookies: 'Cookie Security Attributes',
      info_disclosure: 'Information Disclosure Headers',
      dns_info: 'DNS & Domain Configuration',
      port_assessment: 'Authorized Restricted Port Check',
    };

    for (const [key, mod] of Object.entries(data.checkResults)) {
      if (doc.y > doc.page.height - 90) doc.addPage();
      const label = moduleNames[key] || key;
      doc
        .fillColor('#0F172A')
        .font('Helvetica-Bold')
        .fontSize(9.5)
        .text(`${label} [${mod.status.toUpperCase()}]`, { continued: false });
      doc
        .fillColor('#475569')
        .font('Helvetica')
        .fontSize(9)
        .text(mod.summary);
      doc.moveDown(0.35);
    }

    doc.moveDown(0.5);

    // Detailed Findings
    doc.fillColor('#0F172A').font('Helvetica-Bold').fontSize(12).text('Detailed Security Findings & Recommendations');
    doc.moveDown(0.4);

    if (data.findings.length === 0) {
      doc
        .fillColor('#059669')
        .font('Helvetica')
        .fontSize(10)
        .text('No open security configuration findings were identified across the selected checks.');
    } else {
      data.findings.forEach((f, idx) => {
        if (doc.y > doc.page.height - 150) doc.addPage();
        const sevColor =
          f.severity === 'Critical'
            ? '#DC2626'
            : f.severity === 'High'
              ? '#EA580C'
              : f.severity === 'Medium'
                ? '#D97706'
                : '#0284C7';

        doc
          .fillColor(sevColor)
          .font('Helvetica-Bold')
          .fontSize(10)
          .text(`${idx + 1}. [${f.severity.toUpperCase()}] ${f.title} (${f.category})`);
        doc
          .fillColor('#334155')
          .font('Helvetica')
          .fontSize(9)
          .text(f.description);
        doc
          .fillColor('#0F172A')
          .font('Helvetica-Bold')
          .fontSize(8.5)
          .text('Observed Evidence: ', { continued: true })
          .font('Helvetica')
          .fillColor('#475569')
          .text(f.evidence || 'N/A');
        doc
          .fillColor('#0F172A')
          .font('Helvetica-Bold')
          .fontSize(8.5)
          .text('Recommended Fix: ', { continued: true })
          .font('Helvetica')
          .fillColor('#0369A1')
          .text(f.recommendation);
        doc.moveDown(0.6);
      });
    }

    // Assessment Limitations & Scoring Methodology Notice
    if (doc.y > doc.page.height - 130) doc.addPage();
    doc.moveDown(0.6);
    doc
      .fillColor('#0F172A')
      .font('Helvetica-Bold')
      .fontSize(11)
      .text('Scoring Methodology & Assessment Limitations');
    doc.moveDown(0.3);
    doc
      .fillColor('#475569')
      .font('Helvetica')
      .fontSize(8.5)
      .text(
        `${data.scoringNote} This assessment executes non-destructive, configuration-level checks only (TLS handshake metadata, HTTP response headers, Set-Cookie attributes, DNS records, and optional restricted TCP port reachability). It does not perform active exploitation, brute-force attacks, authenticated crawling, or source-code review. Assessed by account: ${data.assessedBy}.`
      );

    doc.end();
  });
}
