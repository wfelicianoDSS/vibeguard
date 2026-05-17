/**
 * VibeGuard Logging & Monitoring Detector
 * OWASP A09:2021 — Security Logging and Monitoring Failures
 * 
 * Detects:
 * - Sensitive data in log messages (passwords, tokens, PII)
 * - Log injection via unsanitized user input in log calls
 * - Missing audit logging on auth events
 * - console.log in production code
 * - Error details exposed in responses (stack traces)
 * - No centralized logging / log aggregation
 */

const path = require('path');

const SENSITIVE_PATTERNS = [
  'password', 'passwd', 'pwd', 'secret', 'token', 'jwt', 'api.?key',
  'credit.?card', 'ccv', 'cvv', 'ssn', 'social.?security',
  'access.?token', 'refresh.?token', 'bearer', 'authorization',
  'private.?key', 'session.?id', 'cookie',
];

const RULES = [
  {
    id: 'vibeguard-logging-001',
    name: 'Sensitive Data in Console/Debug Output',
    severity: 'critical',
    patterns: SENSITIVE_PATTERNS.map(keyword => ({
      re: new RegExp(`console\\.(?:log|debug|info|warn|error|dir|trace)\\s*\\([^)]*${keyword}[^)]*\\)`, 'gi'),
      context: `Potential ${keyword} logged to console — sensitive data in stdout logs may be captured by monitoring systems, error trackers, or log aggregation`
    }))
  },
  {
    id: 'vibeguard-logging-002',
    name: 'Log Injection via Unsanitized Input',
    severity: 'high',
    patterns: [{
      re: /(?:console\.log|logger\.(?:info|warn|error|debug|log)|log\.(?:info|warn|error|debug))\s*\([^)]*(?:req\.|request\.)(?:body|params|query)/gi,
      context: 'User input passed directly to log function — attacker can inject newlines to forge log entries (CRLF injection), corrupt log files, or exploit log viewers'
    }]
  },
  {
    id: 'vibeguard-logging-003',
    name: 'Missing Audit Logging on Auth Events',
    severity: 'medium',
    patterns: [
      { re: /app\.post\s*\(\s*['\"](?:\/login|\/signin|\/signup|\/register|\/auth\/login)/gi,
        context: 'Auth endpoint — verify successful AND failed attempts are logged (timestamp, IP, username, result) for audit trail and attack detection'
      },
    ]
  },
  {
    id: 'vibeguard-logging-004',
    name: 'Exception Details in Client Response',
    severity: 'high',
    patterns: [
      { re: /res\.(?:json|send|status)\s*\(\s*(?:err|error|e)\.(?:message|stack|toString)\s*\(\s*\)\s*\)/gi,
        context: 'Error details sent to client — exposes internal logic, library paths, and potentially secrets. Return generic error messages instead.'
      },
      { re: /res\.(?:json|send|status)\s*\(\s*\{\s*(?:error|message|err)\s*[=:]\s*(?:err|error|e)\.message/gi,
        context: 'Error message sent directly to client — attacker learns internal details from every error'
      },
    ]
  },
  {
    id: 'vibeguard-logging-005',
    name: 'No Structured Logging',
    severity: 'low',
    patterns: [
      { re: /console\.log\s*\(\s*['\"][^'\"]+['\"]\s*\)/gi,
        context: 'Plain string console.log — unstructured logs are hard to search, alert on, and parse in incident response. Use a logging library (winston, pino, bunyan).'
      },
    ]
  },
  {
    id: 'vibeguard-logging-006',
    name: 'console.log in Production Code',
    severity: 'medium',
    patterns: [{
      re: /console\.log\s*\(/gi,
      context: 'console.log in source file — in production, console.log writes to stdout which may be captured by cloud providers, container orchestrators, and log aggregators. Use a proper logger with level controls.'
    }]
  },
  {
    id: 'vibeguard-logging-007',
    name: 'Python: print() for Logging',
    severity: 'medium',
    patterns: [{
      re: /print\s*\(\s*.*?(?:request|response|error|err|exception|user|token|password|secret)/gi,
      context: 'Python print() used for application logging — use logging module with proper levels, formatters, and handlers'
    }]
  },
];

function detectLoggingFailures(content, filePath) {
  const findings = [];
  const ext = path.extname(filePath).toLowerCase();
  const codeExts = ['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.py', '.pyi', '.go', '.java', '.cs'];
  if (!codeExts.includes(ext)) return findings;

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

        // Skip test files for sensitive data patterns (tests often log expected data)
        if (isTest && rule.id === 'vibeguard-logging-001') continue;

        // Skip console.log in test files
        if (isTest && rule.id === 'vibeguard-logging-006') continue;

        findings.push({
          rule_id: rule.id, name: rule.name, severity: rule.severity,
          file: filePath, line: lineNum,
          description: ctx + ' — ' + match[0].substring(0, 80),
          source: 'local-detector', category: 'logging',
          owasp: 'A09:2021 — Security Logging and Monitoring Failures',
          evidence: line.substring(0, 200),
        });

        if (findings.filter(f => f.rule_id === rule.id && f.file === filePath).length >= 5) {
          re.lastIndex = content.length;
        }
      }
    }
  }
  return findings;
}

module.exports = { detectLoggingFailures };
