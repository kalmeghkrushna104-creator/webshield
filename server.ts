import express, { type Request, type Response, type NextFunction } from 'express';
import crypto from 'node:crypto';
import path from 'node:path';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import { db, hashPassword, verifyPassword, hashToken, logActivity } from './server/db.ts';
import { validateAndResolveTarget } from './server/security/ssrfGuard.ts';
import { executeSecurityAssessment, type SelectedChecks } from './server/security/checks.ts';
import { calculateWebShieldScore, SEVERITY_DEDUCTIONS } from './server/security/scoring.ts';
import { generateAssessmentPdfBuffer } from './server/security/pdfGenerator.ts';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

interface AuthUser {
  id: number;
  username: string;
  email: string;
  full_name: string;
  organization: string;
  role: 'user' | 'admin';
  is_active: number;
  created_at: string;
  last_login: string | null;
}

interface AuthedRequest extends Request {
  authUser?: AuthUser;
  authToken?: string;
}

const PASSWORD_REGEX = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{8,}$/;

// In-memory sliding-window rate limiter per user for scan endpoint
const scanRateMap = new Map<number, number[]>();
const SCAN_WINDOW_MS = 60 * 60 * 1000;
const MAX_SCANS_PER_HOUR = 15;

function checkScanRateLimit(userId: number): boolean {
  const now = Date.now();
  const recent = (scanRateMap.get(userId) || []).filter((ts) => now - ts < SCAN_WINDOW_MS);
  if (recent.length >= MAX_SCANS_PER_HOUR) {
    scanRateMap.set(userId, recent);
    return false;
  }
  recent.push(now);
  scanRateMap.set(userId, recent);
  return true;
}

function getClientIp(req: Request): string {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.length > 0) {
    return fwd.split(',')[0].trim();
  }
  return req.socket.remoteAddress || '';
}

function requireAuth(req: AuthedRequest, res: Response, next: NextFunction): void {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }
  const token = authHeader.slice(7).trim();
  if (!token) {
    res.status(401).json({ error: 'Invalid session token.' });
    return;
  }

  const tokenHash = hashToken(token);
  const row = db
    .prepare(
      `SELECT u.id, u.username, u.email, u.full_name, u.organization, u.role, u.is_active, u.created_at, u.last_login, s.expires_at
       FROM sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.token_hash = ?`
    )
    .get(tokenHash) as (AuthUser & { expires_at: string }) | undefined;

  if (!row) {
    res.status(401).json({ error: 'Session expired or invalid.' });
    return;
  }

  if (Date.parse(row.expires_at) <= Date.now()) {
    db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(tokenHash);
    res.status(401).json({ error: 'Session expired. Please sign in again.' });
    return;
  }

  if (!row.is_active) {
    res.status(403).json({ error: 'Your account has been deactivated by an administrator.' });
    return;
  }

  req.authUser = {
    id: row.id,
    username: row.username,
    email: row.email,
    full_name: row.full_name,
    organization: row.organization,
    role: row.role,
    is_active: row.is_active,
    created_at: row.created_at,
    last_login: row.last_login,
  };
  req.authToken = token;
  next();
}

function requireAdmin(req: AuthedRequest, res: Response, next: NextFunction): void {
  if (!req.authUser || req.authUser.role !== 'admin') {
    res.status(403).json({ error: 'Administrator privileges required.' });
    return;
  }
  next();
}

function createUserSession(userId: number): string {
  const rawToken = crypto.randomBytes(32).toString('hex');
  const tokenHash = hashToken(rawToken);
  const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();
  db.prepare('INSERT INTO sessions (user_id, token_hash, expires_at) VALUES (?, ?, ?)').run(
    userId,
    tokenHash,
    expiresAt
  );
  return rawToken;
}

async function createServer() {
  const app = express();
  app.set('trust proxy', true);
  app.use(express.json({ limit: '1mb' }));

  // Basic security response headers for WebShield itself
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    next();
  });

  // Health Check
  app.get('/api/health', (_req, res) => {
    res.json({ status: 'ok', service: 'WebShield API', engine: 'sqlite' });
  });

  // Bootstrap status for first-run admin setup
  app.get('/api/auth/bootstrap-status', (_req, res) => {
    const adminRow = db.prepare(`SELECT COUNT(*) AS count FROM users WHERE role = 'admin'`).get() as {
      count: number;
    };
    const envPasscodeSet = Boolean(process.env.ADMIN_BOOTSTRAP_PASSCODE?.trim());
    res.json({
      hasAdmin: adminRow.count > 0,
      requiresPasscode: envPasscodeSet,
    });
  });

  // One-time atomic first-run admin setup
  app.post('/api/auth/claim-admin', (req, res) => {
    const { username, email, password, full_name, organization, passcode } = req.body || {};

    const adminRow = db.prepare(`SELECT COUNT(*) AS count FROM users WHERE role = 'admin'`).get() as {
      count: number;
    };
    if (adminRow.count > 0) {
      res.status(409).json({ error: 'An administrator account has already been configured.' });
      return;
    }

    const envPasscode = process.env.ADMIN_BOOTSTRAP_PASSCODE?.trim();
    if (envPasscode) {
      if (typeof passcode !== 'string' || passcode !== envPasscode) {
        res.status(403).json({ error: 'Invalid administrator setup passcode.' });
        return;
      }
    }

    if (typeof username !== 'string' || username.trim().length < 3) {
      res.status(400).json({ error: 'Username must be at least 3 characters.' });
      return;
    }
    if (typeof email !== 'string' || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) {
      res.status(400).json({ error: 'Please provide a valid email address.' });
      return;
    }
    if (typeof password !== 'string' || !PASSWORD_REGEX.test(password)) {
      res.status(400).json({
        error:
          'Password must be at least 8 characters and include uppercase, lowercase, number, and special character.',
      });
      return;
    }

    try {
      const passwordHash = hashPassword(password);
      const result = db
        .prepare(
          `INSERT INTO users (username, email, full_name, organization, password_hash, role, last_login)
           VALUES (?, ?, ?, ?, ?, 'admin', datetime('now'))`
        )
        .run(
          username.trim(),
          email.trim().toLowerCase(),
          typeof full_name === 'string' ? full_name.trim() : '',
          typeof organization === 'string' ? organization.trim() : '',
          passwordHash
        );

      const userId = Number(result.lastInsertRowid);
      const token = createUserSession(userId);
      const user = db
        .prepare(
          'SELECT id, username, email, full_name, organization, role, is_active, created_at, last_login FROM users WHERE id = ?'
        )
        .get(userId);

      logActivity(userId, 'ADMIN_CLAIMED', username.trim(), 'Initial administrator account claimed', getClientIp(req));
      res.status(201).json({ token, user });
    } catch (err) {
      const msg = err instanceof Error ? err.message : '';
      if (msg.includes('UNIQUE')) {
        res.status(409).json({ error: 'Username or email is already registered.' });
        return;
      }
      res.status(500).json({ error: 'Failed to create administrator account.' });
    }
  });

  // Register standard user
  app.post('/api/auth/register', (req, res) => {
    const { username, email, password, full_name, organization } = req.body || {};

    if (typeof username !== 'string' || !/^[a-zA-Z0-9_.-]{3,32}$/.test(username.trim())) {
      res.status(400).json({
        error: 'Username must be 3–32 characters using letters, numbers, dots, underscores, or hyphens.',
      });
      return;
    }
    if (typeof email !== 'string' || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) {
      res.status(400).json({ error: 'Please enter a valid email address.' });
      return;
    }
    if (typeof password !== 'string' || !PASSWORD_REGEX.test(password)) {
      res.status(400).json({
        error:
          'Password must be at least 8 characters with uppercase, lowercase, digit, and special character.',
      });
      return;
    }

    try {
      const passwordHash = hashPassword(password);
      const result = db
        .prepare(
          `INSERT INTO users (username, email, full_name, organization, password_hash, role, last_login)
           VALUES (?, ?, ?, ?, ?, 'user', datetime('now'))`
        )
        .run(
          username.trim(),
          email.trim().toLowerCase(),
          typeof full_name === 'string' ? full_name.trim() : '',
          typeof organization === 'string' ? organization.trim() : '',
          passwordHash
        );

      const userId = Number(result.lastInsertRowid);
      const token = createUserSession(userId);
      const user = db
        .prepare(
          'SELECT id, username, email, full_name, organization, role, is_active, created_at, last_login FROM users WHERE id = ?'
        )
        .get(userId);

      logActivity(userId, 'USER_REGISTERED', username.trim(), 'New user account registered', getClientIp(req));
      res.status(201).json({ token, user });
    } catch (err) {
      const msg = err instanceof Error ? err.message : '';
      if (msg.includes('UNIQUE')) {
        res.status(409).json({ error: 'Username or email already exists.' });
        return;
      }
      res.status(500).json({ error: 'Registration failed.' });
    }
  });

  // Login
  app.post('/api/auth/login', (req, res) => {
    const { identifier, password } = req.body || {};
    if (typeof identifier !== 'string' || typeof password !== 'string' || !identifier.trim() || !password) {
      res.status(400).json({ error: 'Username/email and password are required.' });
      return;
    }

    const cleanId = identifier.trim();
    const userRow = db
      .prepare(
        `SELECT id, username, email, full_name, organization, password_hash, role, is_active, created_at, last_login
         FROM users WHERE lower(email) = lower(?) OR lower(username) = lower(?)`
      )
      .get(cleanId, cleanId) as (AuthUser & { password_hash: string }) | undefined;

    if (!userRow || !verifyPassword(password, userRow.password_hash)) {
      res.status(401).json({ error: 'Invalid credentials.' });
      return;
    }

    if (!userRow.is_active) {
      res.status(403).json({ error: 'Account is disabled. Contact an administrator.' });
      return;
    }

    db.prepare(`UPDATE users SET last_login = datetime('now') WHERE id = ?`).run(userRow.id);
    const token = createUserSession(userRow.id);
    logActivity(userRow.id, 'USER_LOGIN', userRow.username, 'Signed in successfully', getClientIp(req));

    res.json({
      token,
      user: {
        id: userRow.id,
        username: userRow.username,
        email: userRow.email,
        full_name: userRow.full_name,
        organization: userRow.organization,
        role: userRow.role,
        is_active: userRow.is_active,
        created_at: userRow.created_at,
        last_login: new Date().toISOString(),
      },
    });
  });

  // Logout
  app.post('/api/auth/logout', requireAuth, (req: AuthedRequest, res) => {
    if (req.authToken) {
      db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(hashToken(req.authToken));
    }
    if (req.authUser) {
      logActivity(req.authUser.id, 'USER_LOGOUT', req.authUser.username, 'Signed out', getClientIp(req));
    }
    res.json({ message: 'Signed out successfully.' });
  });

  // Current user profile
  app.get('/api/auth/me', requireAuth, (req: AuthedRequest, res) => {
    res.json({ user: req.authUser });
  });

  app.patch('/api/auth/profile', requireAuth, (req: AuthedRequest, res) => {
    const user = req.authUser!;
    const { full_name, organization } = req.body || {};

    db.prepare('UPDATE users SET full_name = ?, organization = ? WHERE id = ?').run(
      typeof full_name === 'string' ? full_name.trim().slice(0, 120) : user.full_name,
      typeof organization === 'string' ? organization.trim().slice(0, 120) : user.organization,
      user.id
    );

    const updated = db
      .prepare(
        'SELECT id, username, email, full_name, organization, role, is_active, created_at, last_login FROM users WHERE id = ?'
      )
      .get(user.id);

    logActivity(user.id, 'PROFILE_UPDATED', user.username, 'Updated profile details', getClientIp(req));
    res.json({ user: updated });
  });

  app.post('/api/auth/change-password', requireAuth, (req: AuthedRequest, res) => {
    const user = req.authUser!;
    const { current_password, new_password } = req.body || {};

    if (typeof current_password !== 'string' || typeof new_password !== 'string') {
      res.status(400).json({ error: 'Current and new passwords are required.' });
      return;
    }

    if (!PASSWORD_REGEX.test(new_password)) {
      res.status(400).json({
        error:
          'New password must be at least 8 characters with uppercase, lowercase, number, and special character.',
      });
      return;
    }

    const row = db.prepare('SELECT password_hash FROM users WHERE id = ?').get(user.id) as {
      password_hash: string;
    };

    if (!verifyPassword(current_password, row.password_hash)) {
      res.status(401).json({ error: 'Current password is incorrect.' });
      return;
    }

    const newHash = hashPassword(new_password);
    db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(newHash, user.id);
    logActivity(user.id, 'PASSWORD_CHANGED', user.username, 'Password changed', getClientIp(req));
    res.json({ message: 'Password updated successfully.' });
  });

  // Dashboard Statistics (all derived from SQLite records for the user)
  app.get('/api/dashboard/stats', requireAuth, (req: AuthedRequest, res) => {
    const userId = req.authUser!.id;

    const totalWebsitesRow = db
      .prepare('SELECT COUNT(*) AS count FROM websites WHERE user_id = ?')
      .get(userId) as { count: number };

    const assessments = db
      .prepare(
        `SELECT a.id, a.website_id, a.target_url, a.security_score, a.risk_level, a.total_findings,
                a.critical_count, a.high_count, a.medium_count, a.low_count, a.status, a.created_at,
                w.hostname, w.label
         FROM assessments a
         JOIN websites w ON w.id = a.website_id
         WHERE a.user_id = ?
         ORDER BY a.created_at DESC`
      )
      .all(userId) as Array<{
        id: number;
        website_id: number;
        target_url: string;
        security_score: number;
        risk_level: string;
        total_findings: number;
        critical_count: number;
        high_count: number;
        medium_count: number;
        low_count: number;
        status: string;
        created_at: string;
        hostname: string;
        label: string;
      }>;

    const completed = assessments.filter((a) => a.status === 'completed');
    const avgScore =
      completed.length > 0
        ? Math.round(completed.reduce((acc, a) => acc + a.security_score, 0) / completed.length)
        : 0;

    // Latest assessment per website for risk distribution across websites
    const latestByWebsite = new Map<number, (typeof assessments)[number]>();
    for (const a of completed) {
      if (!latestByWebsite.has(a.website_id)) {
        latestByWebsite.set(a.website_id, a);
      }
    }

    let lowRiskWebsites = 0;
    let moderateRiskWebsites = 0;
    let highRiskWebsites = 0;
    let criticalRiskWebsites = 0;

    for (const a of latestByWebsite.values()) {
      if (a.risk_level === 'Low Risk') lowRiskWebsites++;
      else if (a.risk_level === 'Moderate Risk') moderateRiskWebsites++;
      else if (a.risk_level === 'High Risk') highRiskWebsites++;
      else if (a.risk_level === 'Critical Risk') criticalRiskWebsites++;
    }

    const severityTotals = completed.reduce(
      (acc, a) => {
        acc.Critical += a.critical_count;
        acc.High += a.high_count;
        acc.Medium += a.medium_count;
        acc.Low += a.low_count;
        return acc;
      },
      { Critical: 0, High: 0, Medium: 0, Low: 0 }
    );

    const scoreTrend = [...completed]
      .slice(0, 12)
      .reverse()
      .map((a) => ({
        id: a.id,
        label: a.hostname,
        date: a.created_at,
        score: a.security_score,
      }));

    res.json({
      summary: {
        totalAssessments: assessments.length,
        totalWebsites: totalWebsitesRow.count,
        averageScore: avgScore,
        lowRiskWebsites,
        moderateRiskWebsites,
        highRiskWebsites,
        criticalRiskWebsites,
      },
      severityDistribution: [
        { severity: 'Critical', count: severityTotals.Critical },
        { severity: 'High', count: severityTotals.High },
        { severity: 'Medium', count: severityTotals.Medium },
        { severity: 'Low', count: severityTotals.Low },
      ],
      scoreTrend,
      recentAssessments: assessments.slice(0, 8),
    });
  });

  // Websites CRUD
  app.get('/api/websites', requireAuth, (req: AuthedRequest, res) => {
    const userId = req.authUser!.id;
    const rows = db
      .prepare(
        `SELECT w.*,
                (SELECT COUNT(*) FROM assessments a WHERE a.website_id = w.id) AS assessment_count,
                (SELECT a.security_score FROM assessments a WHERE a.website_id = w.id ORDER BY a.created_at DESC LIMIT 1) AS latest_score,
                (SELECT a.risk_level FROM assessments a WHERE a.website_id = w.id ORDER BY a.created_at DESC LIMIT 1) AS latest_risk_level,
                (SELECT a.created_at FROM assessments a WHERE a.website_id = w.id ORDER BY a.created_at DESC LIMIT 1) AS last_assessed_at
         FROM websites w
         WHERE w.user_id = ?
         ORDER BY w.updated_at DESC`
      )
      .all(userId);
    res.json({ websites: rows });
  });

  app.post('/api/websites', requireAuth, async (req: AuthedRequest, res) => {
    const userId = req.authUser!.id;
    const { url, label, authorized_confirmed } = req.body || {};

    if (authorized_confirmed !== true) {
      res.status(400).json({ error: 'You must confirm authorization to register and assess this website.' });
      return;
    }
    if (typeof url !== 'string' || !url.trim()) {
      res.status(400).json({ error: 'Website URL is required.' });
      return;
    }

    try {
      const validated = await validateAndResolveTarget(url);
      const cleanLabel = typeof label === 'string' && label.trim() ? label.trim().slice(0, 80) : validated.hostname;

      const existing = db
        .prepare('SELECT id FROM websites WHERE user_id = ? AND hostname = ?')
        .get(userId, validated.hostname) as { id: number } | undefined;

      if (existing) {
        res.status(409).json({ error: `Website "${validated.hostname}" is already registered in your workspace.` });
        return;
      }

      const result = db
        .prepare(
          `INSERT INTO websites (user_id, url, hostname, label, authorized_confirmed)
           VALUES (?, ?, ?, ?, 1)`
        )
        .run(userId, validated.normalizedUrl, validated.hostname, cleanLabel);

      const website = db.prepare('SELECT * FROM websites WHERE id = ?').get(Number(result.lastInsertRowid));
      logActivity(userId, 'WEBSITE_ADDED', validated.hostname, validated.normalizedUrl, getClientIp(req));
      res.status(201).json({ website });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid website URL.' });
    }
  });

  app.delete('/api/websites/:id', requireAuth, (req: AuthedRequest, res) => {
    const userId = req.authUser!.id;
    const websiteId = Number(req.params.id);
    if (!Number.isInteger(websiteId)) {
      res.status(400).json({ error: 'Invalid website ID.' });
      return;
    }

    const row = db
      .prepare('SELECT id, hostname FROM websites WHERE id = ? AND user_id = ?')
      .get(websiteId, userId) as { id: number; hostname: string } | undefined;

    if (!row) {
      res.status(404).json({ error: 'Website not found.' });
      return;
    }

    db.prepare('DELETE FROM websites WHERE id = ? AND user_id = ?').run(websiteId, userId);
    logActivity(userId, 'WEBSITE_DELETED', row.hostname, `Website ID ${websiteId} deleted`, getClientIp(req));
    res.json({ message: 'Website and associated assessments removed.' });
  });

  // Assessments List & Run
  app.get('/api/assessments', requireAuth, (req: AuthedRequest, res) => {
    const userId = req.authUser!.id;
    const websiteId = req.query.website_id ? Number(req.query.website_id) : null;

    let query = `
      SELECT a.*, w.hostname, w.label
      FROM assessments a
      JOIN websites w ON w.id = a.website_id
      WHERE a.user_id = ?
    `;
    const params: Array<number> = [userId];

    if (websiteId && Number.isInteger(websiteId)) {
      query += ' AND a.website_id = ?';
      params.push(websiteId);
    }
    query += ' ORDER BY a.created_at DESC';

    const rows = db.prepare(query).all(...params);
    res.json({ assessments: rows });
  });

  app.post('/api/assessments', requireAuth, async (req: AuthedRequest, res) => {
    const user = req.authUser!;
    const { url, label, authorized_confirmed, checks } = req.body || {};

    if (authorized_confirmed !== true) {
      res.status(400).json({
        error: 'Explicit authorization confirmation is required before running an assessment.',
      });
      return;
    }

    if (typeof url !== 'string' || !url.trim()) {
      res.status(400).json({ error: 'Target website URL is required.' });
      return;
    }

    if (!checkScanRateLimit(user.id)) {
      res.status(429).json({
        error: 'Assessment rate limit reached (15 assessments per hour). Please wait before scanning again.',
      });
      return;
    }

    const selectedChecks: SelectedChecks = {
      https_tls: checks?.https_tls !== false,
      security_headers: checks?.security_headers !== false,
      cookies: checks?.cookies !== false,
      info_disclosure: checks?.info_disclosure !== false,
      dns_info: checks?.dns_info !== false,
      port_assessment: checks?.port_assessment === true, // Disabled by default
    };

    if (
      !selectedChecks.https_tls &&
      !selectedChecks.security_headers &&
      !selectedChecks.cookies &&
      !selectedChecks.info_disclosure &&
      !selectedChecks.dns_info &&
      !selectedChecks.port_assessment
    ) {
      res.status(400).json({ error: 'Select at least one security check module.' });
      return;
    }

    // Validate target URL & resolve DNS with SSRF protection
    let validatedTarget;
    try {
      validatedTarget = await validateAndResolveTarget(url);
    } catch (err) {
      logActivity(
        user.id,
        'ASSESSMENT_BLOCKED',
        url.slice(0, 120),
        err instanceof Error ? err.message : 'Validation failed',
        getClientIp(req)
      );
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Target URL failed security validation.',
      });
      return;
    }

    const startedAt = Date.now();

    // Upsert website record for user
    let website = db
      .prepare('SELECT id FROM websites WHERE user_id = ? AND hostname = ?')
      .get(user.id, validatedTarget.hostname) as { id: number } | undefined;

    if (!website) {
      const cleanLabel =
        typeof label === 'string' && label.trim() ? label.trim().slice(0, 80) : validatedTarget.hostname;
      const wRes = db
        .prepare(
          `INSERT INTO websites (user_id, url, hostname, label, authorized_confirmed)
           VALUES (?, ?, ?, ?, 1)`
        )
        .run(user.id, validatedTarget.normalizedUrl, validatedTarget.hostname, cleanLabel);
      website = { id: Number(wRes.lastInsertRowid) };
    } else {
      db.prepare(`UPDATE websites SET url = ?, updated_at = datetime('now') WHERE id = ?`).run(
        validatedTarget.normalizedUrl,
        website.id
      );
    }

    try {
      const execResult = await executeSecurityAssessment(validatedTarget, selectedChecks);
      const scoreSummary = calculateWebShieldScore(execResult.findings);
      const durationMs = Date.now() - startedAt;

      const insertAssessment = db.prepare(
        `INSERT INTO assessments (
           user_id, website_id, target_url, resolved_ip, status, security_score, risk_level,
           total_findings, critical_count, high_count, medium_count, low_count,
           checks_selected, check_results, scoring_note, duration_ms, completed_at
         ) VALUES (?, ?, ?, ?, 'completed', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now'))`
      );

      const aRes = insertAssessment.run(
        user.id,
        website.id,
        execResult.finalUrl,
        execResult.resolvedIp,
        scoreSummary.securityScore,
        scoreSummary.riskLevel,
        scoreSummary.totalFindings,
        scoreSummary.criticalCount,
        scoreSummary.highCount,
        scoreSummary.mediumCount,
        scoreSummary.lowCount,
        JSON.stringify(selectedChecks),
        JSON.stringify(execResult.checkResults),
        scoreSummary.scoringNote,
        durationMs
      );

      const assessmentId = Number(aRes.lastInsertRowid);

      const insertFinding = db.prepare(
        `INSERT INTO security_findings (
           assessment_id, category, title, severity, status, description, evidence, recommendation, deduction_points
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
      );

      for (const f of execResult.findings) {
        insertFinding.run(
          assessmentId,
          f.category,
          f.title,
          f.severity,
          f.status,
          f.description,
          f.evidence,
          f.recommendation,
          f.status === 'Open' ? SEVERITY_DEDUCTIONS[f.severity] : 0
        );
      }

      const reportRef = `WS-${new Date().getUTCFullYear()}-${String(assessmentId).padStart(5, '0')}`;
      db.prepare(
        `INSERT INTO assessment_reports (assessment_id, user_id, report_reference) VALUES (?, ?, ?)`
      ).run(assessmentId, user.id, reportRef);

      logActivity(
        user.id,
        'ASSESSMENT_COMPLETED',
        validatedTarget.hostname,
        `Score ${scoreSummary.securityScore}/100 (${scoreSummary.riskLevel}), ${scoreSummary.totalFindings} findings`,
        getClientIp(req)
      );

      const createdAssessment = db
        .prepare(
          `SELECT a.*, w.hostname, w.label
           FROM assessments a JOIN websites w ON w.id = a.website_id
           WHERE a.id = ?`
        )
        .get(assessmentId);

      const findings = db
        .prepare('SELECT * FROM security_findings WHERE assessment_id = ? ORDER BY deduction_points DESC, id ASC')
        .all(assessmentId);

      res.status(201).json({
        assessment: createdAssessment,
        findings,
        reportReference: reportRef,
      });
    } catch (err) {
      logActivity(
        user.id,
        'ASSESSMENT_FAILED',
        validatedTarget.hostname,
        err instanceof Error ? err.message : 'Execution error',
        getClientIp(req)
      );
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Security assessment failed to execute.',
      });
    }
  });

  // Compare two assessments of the same website
  app.get('/api/assessments/compare', requireAuth, (req: AuthedRequest, res) => {
    const userId = req.authUser!.id;
    const firstId = Number(req.query.first);
    const secondId = Number(req.query.second);

    if (!Number.isInteger(firstId) || !Number.isInteger(secondId)) {
      res.status(400).json({ error: 'Provide valid first and second assessment IDs.' });
      return;
    }

    const first = db
      .prepare(
        `SELECT a.*, w.hostname, w.label FROM assessments a
         JOIN websites w ON w.id = a.website_id
         WHERE a.id = ? AND a.user_id = ?`
      )
      .get(firstId, userId) as Record<string, unknown> | undefined;

    const second = db
      .prepare(
        `SELECT a.*, w.hostname, w.label FROM assessments a
         JOIN websites w ON w.id = a.website_id
         WHERE a.id = ? AND a.user_id = ?`
      )
      .get(secondId, userId) as Record<string, unknown> | undefined;

    if (!first || !second) {
      res.status(404).json({ error: 'One or both assessments were not found.' });
      return;
    }

    if (first.website_id !== second.website_id) {
      res.status(400).json({ error: 'Comparison requires two assessments of the same website.' });
      return;
    }

    const firstFindings = db
      .prepare('SELECT * FROM security_findings WHERE assessment_id = ?')
      .all(firstId) as Array<{ title: string; category: string; severity: string }>;

    const secondFindings = db
      .prepare('SELECT * FROM security_findings WHERE assessment_id = ?')
      .all(secondId) as Array<{ title: string; category: string; severity: string }>;

    const firstTitles = new Set(firstFindings.map((f) => f.title));
    const secondTitles = new Set(secondFindings.map((f) => f.title));

    const resolved = firstFindings.filter((f) => !secondTitles.has(f.title));
    const introduced = secondFindings.filter((f) => !firstTitles.has(f.title));
    const persistent = secondFindings.filter((f) => firstTitles.has(f.title));

    res.json({
      baseline: first,
      comparison: second,
      scoreDelta: Number(second.security_score) - Number(first.security_score),
      resolvedFindings: resolved,
      newFindings: introduced,
      persistentFindings: persistent,
    });
  });

  // Assessment detail
  app.get('/api/assessments/:id', requireAuth, (req: AuthedRequest, res) => {
    const user = req.authUser!;
    const assessmentId = Number(req.params.id);
    if (!Number.isInteger(assessmentId)) {
      res.status(400).json({ error: 'Invalid assessment ID.' });
      return;
    }

    const query =
      user.role === 'admin'
        ? `SELECT a.*, w.hostname, w.label, r.report_reference
           FROM assessments a
           JOIN websites w ON w.id = a.website_id
           LEFT JOIN assessment_reports r ON r.assessment_id = a.id
           WHERE a.id = ?`
        : `SELECT a.*, w.hostname, w.label, r.report_reference
           FROM assessments a
           JOIN websites w ON w.id = a.website_id
           LEFT JOIN assessment_reports r ON r.assessment_id = a.id
           WHERE a.id = ? AND a.user_id = ?`;

    const assessment =
      user.role === 'admin'
        ? db.prepare(query).get(assessmentId)
        : db.prepare(query).get(assessmentId, user.id);

    if (!assessment) {
      res.status(404).json({ error: 'Assessment not found.' });
      return;
    }

    const findings = db
      .prepare('SELECT * FROM security_findings WHERE assessment_id = ? ORDER BY deduction_points DESC, id ASC')
      .all(assessmentId);

    res.json({ assessment, findings });
  });

  // Reports List & PDF Download
  app.get('/api/reports', requireAuth, (req: AuthedRequest, res) => {
    const userId = req.authUser!.id;
    const reports = db
      .prepare(
        `SELECT r.id, r.assessment_id, r.report_reference, r.generated_at,
                a.target_url, a.security_score, a.risk_level, a.total_findings, a.created_at,
                w.hostname
         FROM assessment_reports r
         JOIN assessments a ON a.id = r.assessment_id
         JOIN websites w ON w.id = a.website_id
         WHERE r.user_id = ?
         ORDER BY r.generated_at DESC`
      )
      .all(userId);
    res.json({ reports });
  });

  app.get('/api/reports/:assessmentId/pdf', requireAuth, async (req: AuthedRequest, res) => {
    const user = req.authUser!;
    const assessmentId = Number(req.params.assessmentId);
    if (!Number.isInteger(assessmentId)) {
      res.status(400).json({ error: 'Invalid assessment ID.' });
      return;
    }

    const assessment = (
      user.role === 'admin'
        ? db
            .prepare(
              `SELECT a.*, u.username, u.email, w.hostname, r.report_reference
               FROM assessments a
               JOIN users u ON u.id = a.user_id
               JOIN websites w ON w.id = a.website_id
               LEFT JOIN assessment_reports r ON r.assessment_id = a.id
               WHERE a.id = ?`
            )
            .get(assessmentId)
        : db
            .prepare(
              `SELECT a.*, u.username, u.email, w.hostname, r.report_reference
               FROM assessments a
               JOIN users u ON u.id = a.user_id
               JOIN websites w ON w.id = a.website_id
               LEFT JOIN assessment_reports r ON r.assessment_id = a.id
               WHERE a.id = ? AND a.user_id = ?`
            )
            .get(assessmentId, user.id)
    ) as Record<string, unknown> | undefined;

    if (!assessment) {
      res.status(404).json({ error: 'Assessment report not found.' });
      return;
    }

    const findings = db
      .prepare('SELECT * FROM security_findings WHERE assessment_id = ? ORDER BY deduction_points DESC, id ASC')
      .all(assessmentId) as Array<{
      category: string;
      title: string;
      severity: string;
      status: string;
      description: string;
      evidence: string;
      recommendation: string;
      deduction_points: number;
    }>;

    let checkResults: Record<string, { status: string; summary: string }> = {};
    try {
      checkResults = JSON.parse(String(assessment.check_results || '{}'));
    } catch {
      checkResults = {};
    }

    const reportReference =
      (assessment.report_reference as string) ||
      `WS-${new Date().getUTCFullYear()}-${String(assessmentId).padStart(5, '0')}`;

    try {
      const pdfBuffer = await generateAssessmentPdfBuffer({
        assessmentId,
        reportReference,
        targetUrl: String(assessment.target_url),
        resolvedIp: String(assessment.resolved_ip || ''),
        assessedAt: String(assessment.created_at),
        assessedBy: `${assessment.username} (${assessment.email})`,
        securityScore: Number(assessment.security_score),
        riskLevel: String(assessment.risk_level),
        totalFindings: Number(assessment.total_findings),
        criticalCount: Number(assessment.critical_count),
        highCount: Number(assessment.high_count),
        mediumCount: Number(assessment.medium_count),
        lowCount: Number(assessment.low_count),
        scoringNote: String(assessment.scoring_note),
        checkResults,
        findings,
      });

      logActivity(
        user.id,
        'REPORT_DOWNLOADED',
        String(assessment.hostname),
        `Downloaded PDF ${reportReference}`,
        getClientIp(req)
      );

      const safeFilename = `WebShield_Report_${String(assessment.hostname).replace(/[^a-zA-Z0-9.-]/g, '_')}_${assessmentId}.pdf`;
      res.setHeader('Content-Type', 'application/pdf');
      res.setHeader('Content-Disposition', `attachment; filename="${safeFilename}"`);
      res.send(pdfBuffer);
    } catch {
      res.status(500).json({ error: 'Failed to generate PDF report.' });
    }
  });

  // Administrator Endpoints
  app.get('/api/admin/overview', requireAuth, requireAdmin, (_req, res) => {
    const usersCount = (db.prepare('SELECT COUNT(*) AS c FROM users').get() as { c: number }).c;
    const activeUsersCount = (
      db.prepare('SELECT COUNT(*) AS c FROM users WHERE is_active = 1').get() as { c: number }
    ).c;
    const websitesCount = (db.prepare('SELECT COUNT(*) AS c FROM websites').get() as { c: number }).c;
    const assessmentsCount = (db.prepare('SELECT COUNT(*) AS c FROM assessments').get() as { c: number }).c;
    const avgScoreRow = db
      .prepare(`SELECT AVG(security_score) AS avg_score FROM assessments WHERE status = 'completed'`)
      .get() as { avg_score: number | null };

    const riskBreakdown = db
      .prepare(`SELECT risk_level, COUNT(*) AS count FROM assessments GROUP BY risk_level`)
      .all();

    const recentAssessments = db
      .prepare(
        `SELECT a.id, a.target_url, a.security_score, a.risk_level, a.total_findings, a.created_at,
                u.username, w.hostname
         FROM assessments a
         JOIN users u ON u.id = a.user_id
         JOIN websites w ON w.id = a.website_id
         ORDER BY a.created_at DESC
         LIMIT 15`
      )
      .all();

    res.json({
      stats: {
        totalUsers: usersCount,
        activeUsers: activeUsersCount,
        totalWebsites: websitesCount,
        totalAssessments: assessmentsCount,
        averageScore: avgScoreRow.avg_score !== null ? Math.round(avgScoreRow.avg_score) : 0,
      },
      riskBreakdown,
      recentAssessments,
    });
  });

  app.get('/api/admin/users', requireAuth, requireAdmin, (_req, res) => {
    const users = db
      .prepare(
        `SELECT u.id, u.username, u.email, u.full_name, u.organization, u.role, u.is_active, u.created_at, u.last_login,
                (SELECT COUNT(*) FROM websites w WHERE w.user_id = u.id) AS website_count,
                (SELECT COUNT(*) FROM assessments a WHERE a.user_id = u.id) AS assessment_count
         FROM users u
         ORDER BY u.created_at DESC`
      )
      .all();
    res.json({ users });
  });

  app.patch('/api/admin/users/:id', requireAuth, requireAdmin, (req: AuthedRequest, res) => {
    const targetId = Number(req.params.id);
    if (!Number.isInteger(targetId)) {
      res.status(400).json({ error: 'Invalid user ID.' });
      return;
    }

    if (targetId === req.authUser!.id) {
      res.status(400).json({ error: 'You cannot modify your own active status or administrator role here.' });
      return;
    }

    const target = db.prepare('SELECT id, username, role, is_active FROM users WHERE id = ?').get(targetId) as
      | { id: number; username: string; role: 'user' | 'admin'; is_active: number }
      | undefined;

    if (!target) {
      res.status(404).json({ error: 'User not found.' });
      return;
    }

    const { is_active, role } = req.body || {};
    const nextActive = typeof is_active === 'boolean' ? (is_active ? 1 : 0) : target.is_active;
    const nextRole = role === 'admin' || role === 'user' ? role : target.role;

    db.prepare('UPDATE users SET is_active = ?, role = ? WHERE id = ?').run(nextActive, nextRole, targetId);
    logActivity(
      req.authUser!.id,
      'ADMIN_USER_UPDATED',
      target.username,
      `Role=${nextRole}, Active=${Boolean(nextActive)}`,
      getClientIp(req)
    );

    const updated = db
      .prepare(
        'SELECT id, username, email, full_name, organization, role, is_active, created_at, last_login FROM users WHERE id = ?'
      )
      .get(targetId);

    res.json({ user: updated });
  });

  app.get('/api/admin/logs', requireAuth, requireAdmin, (_req, res) => {
    const logs = db
      .prepare(
        `SELECT l.*, u.username
         FROM activity_logs l
         LEFT JOIN users u ON u.id = l.user_id
         ORDER BY l.created_at DESC
         LIMIT 100`
      )
      .all();
    res.json({ logs });
  });

  // Vite integration in development / static dist in production
  const distDir = path.resolve(__dirname, 'dist');
  const isProd = process.env.NODE_ENV === 'production' && fs.existsSync(distDir);

  if (isProd) {
    app.use(express.static(distDir));
    app.get('*', (req, res, next) => {
      if (req.path.startsWith('/api/')) return next();
      res.sendFile(path.join(distDir, 'index.html'));
    });
  } else {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  const PORT = Number(process.env.PORT || 3000);
  app.listen(PORT, '0.0.0.0', () => {
    console.log(`WebShield server listening on http://0.0.0.0:${PORT}`);
  });
}

createServer().catch((err) => {
  console.error('Failed to start WebShield server:', err);
  process.exit(1);
});
