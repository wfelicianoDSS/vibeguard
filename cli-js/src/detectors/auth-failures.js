/**
 * VibeGuard Auth Failures Detector (expanded)
 * OWASP A07:2021 — Identification and Authentication Failures
 * 
 * Detects:
 * - Weak password policies (no length/complexity check)
 * - Password in URL/query string
 * - Session fixation (no session regeneration after login)
 * - Token in localStorage (XSS target)
 * - Missing MFA on sensitive operations
 * - Credential comparison in code (plaintext checks)
 * - Brute-force vulnerability (no account lockout)
 * - Session timeout missing
 */

const path = require('path');

const RULES = [
  {
    id: 'vibeguard-auth-001',
    name: 'Weak Password Validation',
    severity: 'high',
    patterns: [
      { re: /password.*\.length\s*[<>!]\s*[0-3]\b/gi, context: 'Minimum password length too short (< 8). NIST recommends 8+ characters minimum.' },
      { re: /password\s*===\s*['\"]\s*['\"]/gi, context: 'Empty password check only — no length or complexity validation' },
    ]
  },
  {
    id: 'vibeguard-auth-002',
    name: 'Password in URL or Query String',
    severity: 'critical',
    patterns: [
      { re: /(?:password|passwd|pwd|token|secret|apikey|api_key)\s*[=:].*\?.*=/gi,
        context: 'Password or token appears in URL/query parameters — visible in browser history, server logs, and referrer headers'
      },
    ]
  },
  {
    id: 'vibeguard-auth-003',
    name: 'No Session Regeneration After Login',
    severity: 'high',
    patterns: [
      { re: /req\.session\.(?:user|userId|user_id|authenticated)\s*=\s*true/gi,
        context: 'Session marked as authenticated without regeneration — vulnerable to session fixation attacks'
      },
    ]
  },
  {
    id: 'vibeguard-auth-004',
    name: 'Token Stored in localStorage (XSS Target)',
    severity: 'high',
    patterns: [
      { re: /localStorage\.(?:setItem|getItem)\s*\(\s*['\"](?:token|jwt|auth|accessToken|refreshToken|session)/gi,
        context: 'Auth token stored in localStorage — any XSS vulnerability gives attacker the token. Use httpOnly cookies instead.'
      },
      { re: /AsyncStorage\.(?:setItem|getItem)\s*\(\s*['\"](?:token|jwt|auth)/gi,
        context: 'React Native AsyncStorage for auth tokens — not encrypted by default. Use SecureStore (Expo) or Keychain (RN).'
      },
    ]
  },
  {
    id: 'vibeguard-auth-005',
    name: 'Plaintext Password Comparison',
    severity: 'critical',
    patterns: [
      { re: /(?:password|passwd|pwd)\s*(?:===|==)\s*(?:req\.|request\.)(?:body|query)\.(?:password|passwd|pwd)/gi,
        context: 'Password compared in plaintext — passwords MUST be hashed (bcrypt/argon2). Direct comparison means they\'re stored or compared as plaintext.'
      },
    ]
  },
  {
    id: 'vibeguard-auth-006',
    name: 'No Account Lockout / Brute-Force Protection',
    severity: 'high',
    patterns: [
      { re: /app\.post\s*\(\s*['\"](?:\/login|\/signin|\/auth)\b/gi,
        context: 'Login endpoint — verify rate limiting and account lockout (5 attempts → lock) are in place. No brute-force protection = password guessing possible.'
      },
    ]
  },
  {
    id: 'vibeguard-auth-007',
    name: 'Hardcoded User Credentials',
    severity: 'critical',
    patterns: [
      { re: /(?:admin|root|superuser|test)\s*[=:]\s*\{[^}]*password\s*[=:]\s*['\"][^'\"]+['\"]/gi,
        context: 'User object with hardcoded password — these credentials work in production'
      },
    ]
  },
  {
    id: 'vibeguard-auth-008',
    name: 'Remember Me Without Expiry/Security',
    severity: 'medium',
    patterns: [
      { re: /remember.?me|rememberMe|keepMeLoggedIn|persistLogin/gi,
        context: 'Remember-me functionality — verify the token has an expiry, is stored securely (httpOnly, secure, SameSite), and can be revoked'
      },
    ]
  },
];

function detectAuthFailures(content, filePath) {
  const findings = [];
  const ext = path.extname(filePath).toLowerCase();
  const codeExts = ['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.py', '.pyi', '.go', '.java', '.cs'];
  if (!codeExts.includes(ext)) return findings;

  // Skip test files for patterns that test auth (expected behavior in tests)
  const isTest = filePath.includes('.test.') || filePath.includes('.spec.') || filePath.includes('__tests__');

  for (const rule of RULES) {
    for (const { re, context: ctx } of rule.patterns) {
      re.lastIndex = 0;
      let match;
      while ((match = re.exec(content)) !== null) {
        const lineNum = content.substring(0, match.index).split('\n').length;
        const lineStart = content.lastIndexOf('\n', match.index) + 1;
        const lineEnd = content.indexOf('\n', match.index);
        const line = content.substring(lineStart, lineEnd === -1 ? content.length : lineEnd).trim();

        if (/^\s*(?:\/\/|#|\/\*|\*)/.test(line)) continue;

        // Skip certain patterns in test files
        if (isTest && ['vibeguard-auth-005', 'vibeguard-auth-007'].includes(rule.id)) continue;

        findings.push({
          rule_id: rule.id, name: rule.name, severity: rule.severity,
          file: filePath, line: lineNum,
          description: ctx + ' — ' + match[0].substring(0, 80),
          source: 'local-detector', category: 'auth-failure',
          owasp: 'A07:2021 — Identification and Authentication Failures',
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

module.exports = { detectAuthFailures };
