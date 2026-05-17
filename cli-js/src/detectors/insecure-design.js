/**
 * VibeGuard Insecure Design Detector
 * OWASP A04:2021 — Insecure Design
 * 
 * Detects:
 * - Missing input validation (trusting user input)
 * - Overly permissive defaults (CORS *, allow-all)
 * - Trust-by-default patterns (no checks, just passes through)
 * - Missing rate limiting on sensitive endpoints
 * - No CSRF protection
 * - Unsafe deserialization patterns that imply design flaws
 * - Vibe-code patterns: "it works in dev" code in production
 */

const path = require('path');

const RULES = [
  {
    id: 'vibeguard-design-001',
    name: 'Missing Input Validation',
    severity: 'high',
    patterns: [{
      re: /(?:req\.|request\.)(?:body|params|query)\.\w+\s*[^.]*\.(?!some|every|map|filter|length)/gi,
      context: 'User input used without visible validation or sanitization. Verify input is validated before use (length, type, format, range).'
    }]
  },
  {
    id: 'vibeguard-design-002',
    name: 'No CSRF Protection',
    severity: 'high',
    patterns: [
      { re: /app\.post\s*\(\s*['\"][^'\"]+['\"](?![\s\S]*csrf)/gi,
        context: 'POST route without CSRF protection visible. For state-changing operations, implement CSRF tokens (csurf, SameSite cookies).'
      },
      { re: /(?:app|router)\.(?:put|delete|patch)\s*\(\s*['\"][^'\"]+['\"]/gi,
        context: 'State-changing HTTP method without visible CSRF protection.'
      },
    ]
  },
  {
    id: 'vibeguard-design-003',
    name: 'Overly Permissive Defaults',
    severity: 'high',
    patterns: [
      { re: /allowAllOrigins\s*[=:]\s*true/gi, context: 'CORS configured to allow all origins — any website can make authenticated requests' },
      { re: /permitAll\s*\(\s*\)/gi, context: 'Spring Security permitAll() — open access without authentication' },
      { re: /\.allow\s*\(\s*\)/gi, context: 'Flask/MongoEngine allow() without restrictions' },
    ]
  },
  {
    id: 'vibeguard-design-004',
    name: 'Vibe-Code: Production Feature Flag Missing',
    severity: 'medium',
    patterns: [
      { re: /(?:console\.log|console\.debug|console\.dir)\s*\(\s*(?:req\.|request\.|user|token|password|secret|key)/gi,
        context: 'Console.log of sensitive data in production code — use structured logging with level controls'
      },
      { re: /TODO.*?fix|FIXME.*?hack|XXX.*?temp/gi,
        context: 'TODO/FIXME/XXX comment suggesting temporary/untested code — verify this isn\'t a security bypass left in production'
      },
    ]
  },
  {
    id: 'vibeguard-design-005',
    name: 'Missing Pagination/Limits',
    severity: 'medium',
    patterns: [
      { re: /(?:find|findAll|findMany|select|query)\s*\(\s*\{\s*\}\s*\)/gi,
        context: 'Database query with empty filter and no LIMIT — attacker can dump entire table. Add pagination or row limit.',
      },
      { re: /\.all\s*\(\s*\)/gi, context: 'Query.all() without limit — entire table returned in one call' },
    ]
  },
  {
    id: 'vibeguard-design-006',
    name: 'Trusting Client-Side Validation Only',
    severity: 'high',
    patterns: [
      { re: /\/\/.* validated (?:on|by) (?:client|frontend|UI|browser|form)/gi,
        context: 'Comment suggests validation is only client-side — server MUST re-validate all input. Client validation is UX, not security.',
      },
    ]
  },
  {
    id: 'vibeguard-design-007',
    name: 'Vibe-Code: No Error Handling',
    severity: 'medium',
    patterns: [
      { re: /\.then\s*\([^)]*\)\s*;\s*$/gm, context: 'Promise without .catch() — unhandled rejections may crash the process or leak data in stack traces' },
    ]
  },
];

function detectInsecureDesign(content, filePath) {
  const findings = [];
  const ext = path.extname(filePath).toLowerCase();
  const codeExts = ['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.py', '.pyi', '.go', '.java', '.cs'];
  if (!codeExts.includes(ext)) return findings;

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

        // Skip test files for some patterns
        if (filePath.includes('.test.') || filePath.includes('.spec.') || filePath.includes('__tests__')) {
          if (rule.id === 'vibeguard-design-001') continue; // Test fixtures expected to have raw input
        }

        findings.push({
          rule_id: rule.id, name: rule.name, severity: rule.severity,
          file: filePath, line: lineNum,
          description: ctx + ' — ' + match[0].substring(0, 80),
          source: 'local-detector', category: 'insecure-design',
          owasp: 'A04:2021 — Insecure Design',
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

module.exports = { detectInsecureDesign };
