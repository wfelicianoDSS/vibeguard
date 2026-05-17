/**
 * VibeGuard Security Misconfiguration Detector
 * 
 * OWASP A05:2021 — Security Misconfiguration
 * Detects:
 *   - Debug mode enabled in production
 *   - Verbose error messages to clients
 *   - Default/hardcoded credentials
 *   - Missing security headers (Helmet, CSP, CORS)
 *   - Unrestricted CORS (allow origin: *)
 *   - Directory listing enabled
 *   - Insecure cookie configuration
 */

const path = require('path');
const fs = require('fs');

// ─── Detection rules ──────────────────────────────

const RULES = [
  // ── Debug mode ──
  {
    id: 'vibeguard-misconfig-001',
    name: 'Debug Mode Enabled',
    severity: 'high',
    patterns: [
      // Express debug mode
      { re: /\bDEBUG\s*=\s*(?:true|1|['"]true['"]|['"]on['"])/gi, context: 'Environment debug flag' },
      // Next.js dev mode in production config
      { re: /\bNODE_ENV\s*=\s*['"]development['"]/gi, context: 'Node environment set to development' },
      // Django DEBUG = True
      { re: /\bDEBUG\s*=\s*True\b/g, context: 'Django DEBUG mode enabled' },
      // Flask debug
      { re: /app\.run\s*\([^)]*debug\s*=\s*True/gi, context: 'Flask app running with debug=True' },
      // FastAPI debug
      { re: /uvicorn\.run\s*\([^)]*debug\s*=\s*True/gi, context: 'FastAPI/uvicorn debug mode' },
      // Express error handler leaking stack
      { re: /res\.send\s*\(\s*err\.stack\s*\)/gi, context: 'Express error handler sending full stack trace to client' },
    ]
  },

  // ── Default credentials ──
  {
    id: 'vibeguard-misconfig-002',
    name: 'Default or Hardcoded Credentials',
    severity: 'critical',
    patterns: [
      // Common default passwords
      { re: /(?:password|pwd|pass|secret)\s*[=:]['\"]\s*(?:admin|password|123456|changeme|root|test|guest|default)\s*['\"]/gi,
        context: 'Default/hardcoded password found — ' },
      // Admin user with default password
      { re: /(?:ADMIN|DEFAULT)_PASSWORD\s*=\s*['\"][^'\"]+['\"]/gi, context: 'Admin password hardcoded as constant' },
      // JWT secret as literal string
      { re: /(?:JWT|SECRET|ENCRYPTION)_KEY\s*[=:]\s*['\"](?:secret|changeme|my.?secret|super.?secret|dev|test)['\"]/gi,
        context: 'JWT/encryption key is a weak literal string' },
      // Database URL with embedded credentials
      { re: /(?:DATABASE_URL|DB_URL|MONGO_URI|REDIS_URL)\s*=\s*['\"].*:\/\/[^:]+:[^@]+@/gi, context: 'Database connection string contains embedded credentials in code' },
    ]
  },

  // ── CORS misconfiguration ──
  {
    id: 'vibeguard-misconfig-003',
    name: 'Insecure CORS Configuration',
    severity: 'high',
    patterns: [
      // Wildcard origin (CORS)
      { re: /(?:Access-Control-Allow-Origin|cors\s*\(\s*\{[^}]*origin)\s*[=:]\s*['\"*]['\"]/gi,
        context: 'CORS configured with wildcard origin (*) — any website can make authenticated requests' },
      // Reflect-origin pattern (vibe-code: mirrors the requesting origin)
      { re: /origin\s*[=:]\s*(?:req|request)\.(?:header|get)\s*\(\s*['\"]origin['\"]\s*\)/gi,
        context: 'CORS origin reflects the request origin — attacker\'s domain accepted, enables CSRF + credential theft' },
      // CORS credentials with wildcard
      { re: /credentials\s*[=:]\s*true.*origin\s*[=:]\s*['\"*]['\"]/gis,
        context: 'CORS credentials:true with origin:* — browsers will reject this, indicating broken config; app likely relies on broken CORS middleware' },
    ]
  },

  // ── Directory listing ──
  {
    id: 'vibeguard-misconfig-004',
    name: 'Directory Listing Enabled',
    severity: 'medium',
    patterns: [
      // Express serve-index / directory listing
      { re: /(?:serveIndex|serve-index|express\.static)\s*\(/gi, context: 'Static file serving without index:false — may expose directory listings' },
      // Nginx autoindex on
      { re: /autoindex\s+on\s*;/gi, context: 'Nginx autoindex enabled — directory contents visible to anyone' },
    ]
  },

  // ── Insecure cookies ──
  {
    id: 'vibeguard-misconfig-005',
    name: 'Insecure Cookie Configuration',
    severity: 'high',
    patterns: [
      // Missing httpOnly (JS-accessible cookies = XSS target)
      { re: /res\.cookie\s*\([^)]*secure\s*:\s*false/gi, context: 'Cookie set with secure:false — transmitted over unencrypted HTTP' },
      // SameSite lax/missing (CSRF vector)
      { re: /res\.cookie\s*\([^)]*(?:sameSite\s*:\s*['\"]none['\"]|sameSite\s*:\s*['\"]lax['\"])/gi,
        context: 'Cookie SameSite set to None/Lax — vulnerable to CSRF if not combined with CSRF tokens' },
      // Python session cookie config
      { re: /SESSION_COOKIE_SECURE\s*=\s*False/gi, context: 'Django session cookie secure=False — session IDs sent over HTTP' },
      { re: /SESSION_COOKIE_HTTPONLY\s*=\s*False/gi, context: 'Django session cookie httpOnly=False — JS can read session ID, XSS = full session theft' },
    ]
  },

  // ── Security middleware missing ──
  {
    id: 'vibeguard-misconfig-006',
    name: 'Missing Security Middleware',
    severity: 'medium',
    patterns: [
      // No Helmet in Express (deduced from absence — checked in scanner)
      // No CSP header
      { re: /Content-Security-Policy\s*[=:]\s*['\"](?:.*unsafe-inline.*unsafe-eval|.*['\"]\s*allow)/gi,
        context: 'CSP allows unsafe-inline and/or unsafe-eval — defeats XSS protection' },
    ]
  },

  // ── Rate limiting missing ──
  {
    id: 'vibeguard-misconfig-007',
    name: 'No Rate Limiting on Auth Endpoints',
    severity: 'high',
    patterns: [
      { re: /(?:app|router)\.post\s*\(\s*['\"](?:\/auth\/|\/login|\/signup|\/api\/auth)/gi,
        context: 'Authentication endpoint defined without visible rate limiter middleware. Check that brute-force protection is applied (express-rate-limit, django-ratelimit, etc.)' },
    ]
  },

  // ── Verbose error messages ──
  {
    id: 'vibeguard-misconfig-008',
    name: 'Verbose Error Messages to Users',
    severity: 'medium',
    patterns: [
      // Stack trace exposure
      { re: /error\.stack|err\.stack|traceback\.format_exc|print_exc\(\)/gi, context: 'Stack trace being serialized/sent — reveals internal paths, library versions, and sometimes secrets' },
      // SQL error propagation
      { re: /\.catch\s*\(\s*(?:err|error|e)\s*\)\s*=>\s*(?:res\.(?:status|json|send)|throw\s+.*(?:err|error)\.message)/gi,
        context: 'Error handler passes raw database/model errors to response — may leak schema, connection strings, or query details' },
      // Python: exception as response
      { re: /raise\s+HTTPException\s*\([^)]*str\s*\(\s*(?:err|e|error|ex)\s*\)/gi, context: 'Python raises HTTPException with raw error string — may leak internal details' },
    ]
  },
];

// ─── Project-level checks (not per-file) ──────────

/**
 * Check project-level misconfigurations (package.json, app config, etc.)
 * @param {string} scanDir - Project root
 * @returns {object[]} Findings
 */
function checkProjectConfig(scanDir) {
  const findings = [];

  // Check package.json for missing Helmet
  const pkgPath = path.join(scanDir, 'package.json');
  if (fs.existsSync(pkgPath)) {
    try {
      const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf-8'));
      const deps = { ...pkg.dependencies, ...pkg.devDependencies };

      // Has express but no helmet
      if (deps.express && !deps.helmet) {
        findings.push({
          rule_id: 'vibeguard-misconfig-006',
          name: 'Missing Helmet Security Headers',
          severity: 'high',
          file: 'package.json',
          line: 1,
          description: 'Express detected but helmet is not installed. Helmet sets 11 security headers (CSP, HSTS, X-Frame-Options, etc.) that prevent XSS, clickjacking, and MIME sniffing.',
          source: 'local-detector',
          category: 'misconfiguration',
          owasp: 'A05:2021 — Security Misconfiguration',
          evidence: 'express found in dependencies, helmet not found',
          recommendation: 'npm install helmet && add app.use(helmet()) to your Express app',
        });
      }

      // Has express but no cors (cors is fine, but flag if missing for awareness)
      if (deps.express && !deps.cors && !deps.helmet) {
        findings.push({
          rule_id: 'vibeguard-misconfig-003',
          name: 'CORS Not Configured',
          severity: 'medium',
          file: 'package.json',
          line: 1,
          description: 'Express app detected without explicit CORS configuration. While this blocks cross-origin requests by default (good), if your API needs cross-origin access, you should use the `cors` package with explicit allowed origins.',
          source: 'local-detector',
          category: 'misconfiguration',
          owasp: 'A05:2021 — Security Misconfiguration',
        });
      }

      // Has express-rate-limit?
      if (deps.express && !deps['express-rate-limit']) {
        findings.push({
          rule_id: 'vibeguard-misconfig-007',
          name: 'No Rate Limiting Detected',
          severity: 'medium',
          file: 'package.json',
          line: 1,
          description: 'Express app without express-rate-limit — auth endpoints vulnerable to brute-force attacks.',
          source: 'local-detector',
          category: 'misconfiguration',
          owasp: 'A05:2021 — Security Misconfiguration',
          recommendation: 'npm install express-rate-limit',
        });
      }
    } catch {}
  }

  // Check Python projects for debug mode
  const settingsPath = path.join(scanDir, 'settings.py');
  if (fs.existsSync(settingsPath)) {
    try {
      const content = fs.readFileSync(settingsPath, 'utf-8');
      if (/\bDEBUG\s*=\s*True\b/.test(content)) {
        findings.push({
          rule_id: 'vibeguard-misconfig-001',
          name: 'Django DEBUG = True',
          severity: 'critical',
          file: 'settings.py',
          line: 1,
          description: 'Django DEBUG mode is enabled. This leaks: full stack traces with local variables, all settings including SECRET_KEY, database queries, and template context to every visitor on every error.',
          source: 'local-detector',
          category: 'misconfiguration',
          owasp: 'A05:2021 — Security Misconfiguration',
          evidence: 'DEBUG = True',
          recommendation: 'Set DEBUG = False in production and configure ALLOWED_HOSTS',
        });
      }
    } catch {}
  }

  return findings;
}

// ─── Per-file scan ────────────────────────────────

/**
 * Scan a single file for misconfigurations.
 * @param {string} content - File content
 * @param {string} filePath - File path
 * @returns {object[]} Findings
 */
function scanFile(content, filePath) {
  const findings = [];
  const ext = path.extname(filePath).toLowerCase();

  // Only scan relevant file types
  const relevant = ['.js', '.jsx', '.ts', '.tsx', '.mjs', '.py', '.env', '.json', '.config.js', '.conf'];
  const isRelevant = relevant.some(e => filePath.endsWith(e));
  if (!isRelevant) return findings;

  for (const rule of RULES) {
    for (const { re, context: ctx } of rule.patterns) {
      re.lastIndex = 0;
      let match;
      while ((match = re.exec(content)) !== null) {
        const lineNum = content.substring(0, match.index).split('\n').length;
        const lineStart = content.lastIndexOf('\n', match.index) + 1;
        const lineEnd = content.indexOf('\n', match.index);
        const line = content.substring(lineStart, lineEnd === -1 ? content.length : lineEnd).trim();

        findings.push({
          rule_id: rule.id,
          name: rule.name,
          severity: rule.severity,
          file: filePath,
          line: lineNum,
          description: ctx + match[0].substring(0, 80),
          source: 'local-detector',
          category: 'misconfiguration',
          owasp: 'A05:2021 — Security Misconfiguration',
          evidence: line.substring(0, 200),
        });

        if (findings.filter(f => f.rule_id === rule.id && f.file === filePath).length >= 3) {
          re.lastIndex = content.length;
        }
      }
    }
  }

  return findings;
}

module.exports = { scanFile, checkProjectConfig };
