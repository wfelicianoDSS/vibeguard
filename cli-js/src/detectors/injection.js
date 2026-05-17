/**
 * VibeGuard Injection Detector
 * 
 * OWASP A03:2021 — Injection
 * Detects patterns for:
 *   - SQL injection (string concatenation, unsanitized interpolation)
 *   - NoSQL injection ($where, $regex with user input)
 *   - Command injection (exec, spawn with concatenated strings)
 *   - Template injection (EJS, Handlebars, Lodash template with user data)
 * 
 * Both JS/TS and Python patterns included.
 */

const path = require('path');
const fs = require('fs');

// ─── SQL Injection Patterns ───────────────────────

const SQL_INJECTION_PATTERNS = [
  // String concatenation with variables (most common vibe-code pattern)
  {
    id: 'vibeguard-sql-001',
    name: 'SQL Injection via String Concatenation',
    severity: 'critical',
    rule: /(?:query|execute|sql)\s*\(\s*(?:\'|"|`)[^'"`]*\$\{[^}]*\}\s*[^)]*\)/gi,
    description: 'SQL query built with template literal interpolation — attacker controls any part of the expression',
  },
  {
    id: 'vibeguard-sql-002',
    name: 'SQL Injection via + Concatenation',
    severity: 'critical',
    rule: /(?:query|execute|sql)\s*\(\s*(?:\'|"|`)[^'"`]*(?:\]\s*\+\s*|[^)]*\+\s*['"`])/gi,
    description: 'SQL query built with string concatenation — parameter values spliced directly into query',
  },
  {
    id: 'vibeguard-sql-003',
    name: 'SQL Injection via format/printf',
    severity: 'high',
    rule: /(?:query|execute|sql)\s*\(\s*(?:sprintf|format|`)\s*\(?\s*(?:\'|"|`)[^'"`]*%(?:s|d|i|f)[^)]*\)/gi,
    description: 'SQL query built with printf-style formatting — %s placeholders filled with unsanitized input',
  },
  // Raw SQL with dynamic table/column names (can't be parameterized)
  {
    id: 'vibeguard-sql-004',
    name: 'Dynamic SQL Identifiers (table/column from variable)',
    severity: 'high',
    rule: /(?:SELECT|INSERT|UPDATE|DELETE|CREATE|ALTER|DROP)\s+(?:.*\$\{[^}]*(?:table|column|field|sort|order)\s*[^}]*\}|.*\b(?:table|column|field|sort|order)\s*\+\s*)/gi,
    description: 'SQL identifier (table/column name) from user-controlled variable — cannot be parameterized, must be whitelisted',
  },
  // Python-specific SQLi
  {
    id: 'vibeguard-sql-005',
    name: 'Python SQL Injection (f-string / %)',
    severity: 'critical',
    rule: /(?:execute|cursor\.execute|\.raw)\s*\(\s*f['\"].*?\{.*?\}.*?['\"]|(?:execute|cursor\.execute)\s*\(\s*['\"].*?%\s*\(?.*?(?:request|input|body|params|args|form|GET|POST)\s*\[/gi,
    description: 'Python cursor.execute() with f-string or %-formatting — user input spliced directly into SQL',
  },
];

// ─── NoSQL Injection Patterns ─────────────────────

const NOSQL_INJECTION_PATTERNS = [
  {
    id: 'vibeguard-nosql-001',
    name: 'NoSQL Injection via $where with user input',
    severity: 'critical',
    rule: /\$where\s*[:\s=]+\s*(?:req\.|request\.|params\.|body\.|query\.|input|JSON\.parse)/gi,
    description: 'MongoDB $where clause with unsanitized user input — attacker can inject arbitrary JavaScript',
  },
  {
    id: 'vibeguard-nosql-002',
    name: 'NoSQL Injection via unvalidated query operators',
    severity: 'high',
    rule: /(?:find|findOne|updateOne|updateMany|deleteOne|deleteMany)\s*\(\s*(?:req\.|request\.)(?:body|query|params)\b/i,
    description: 'MongoDB query with entire request body/query passed directly — attacker can inject $gt, $ne, $regex operators to bypass auth or exfiltrate data',
  },
  {
    id: 'vibeguard-nosql-003',
    name: 'NoSQL Injection in Authentication Query',
    severity: 'critical',
    rule: /(?:findOne|find)\s*\(\s*\{\s*(?:username|email|user)\s*:\s*(?:req\.|request\.)(?:body|query)\.(?:username|email|user)/i,
    description: 'Authentication query passes raw user input — attacker sends { "$gt": "" } as password to bypass login',
  },
];

// ─── Command Injection Patterns ───────────────────

const COMMAND_INJECTION_PATTERNS = [
  {
    id: 'vibeguard-cmd-001',
    name: 'Command Injection via exec() with concatenation',
    severity: 'critical',
    rule: /(?:exec|execSync|execFile|spawn|spawnSync)\s*\(\s*(?:'|"|`)[^'"`]*(?:\$\{[^}]*\}|\]\s*\+\s*[^)]*['"`])/gi,
    description: 'child_process exec/spawn with user input concatenated into command string — attacker can inject arbitrary shell commands',
  },
  {
    id: 'vibeguard-cmd-002',
    name: 'Command Injection via eval()',
    severity: 'critical',
    rule: /\beval\s*\(\s*(?:\$\{|req\.|request\.|params\.|body\.|query\.|input|JSON\.parse|atob|Buffer\.from)/gi,
    description: 'eval() with dynamic input — complete arbitrary code execution',
  },
  {
    id: 'vibeguard-cmd-003',
    name: 'Python Command Injection (os.system / subprocess)',
    severity: 'critical',
    rule: /(?:os\.system|os\.popen|subprocess\.(?:call|run|Popen|check_output|getoutput))\s*\(.*?(?:request|input|body|params|args|form|GET|POST|\+|f['\"])/gi,
    description: 'Python shell execution with unsanitized user input',
  },
  {
    id: 'vibeguard-cmd-004',
    name: 'Dangerous use of Function() constructor',
    severity: 'high',
    rule: /\bnew\s+Function\s*\(\s*(?:\$\{|req\.|request\.|params\.|body\.|query\.|input)/gi,
    description: 'new Function() with dynamic input — equivalent to eval(), arbitrary code execution',
  },
];

// ─── Template Injection Patterns ──────────────────

const TEMPLATE_INJECTION_PATTERNS = [
  {
    id: 'vibeguard-tmpl-001',
    name: 'Server-Side Template Injection (EJS)',
    severity: 'critical',
    rule: /(?:ejs\.render|res\.render)\s*\([^,]*,\s*\{[^}]*(?:req\.|request\.)(?:body|query|params)/gi,
    description: 'EJS render with raw user input in template data — attacker can inject <% %> tags for RCE',
  },
  {
    id: 'vibeguard-tmpl-002',
    name: 'Lodash _.template with User Input',
    severity: 'critical',
    rule: /_\.template\s*\(.*?\).*?\{.*?(?:req\.|request\.|params\.|body\.|query\.|input)/gi,
    description: 'Lodash template compiled with user data — code injection via template interpolation (CVSS 8.1)',
  },
  {
    id: 'vibeguard-tmpl-003',
    name: 'Handlebars compile with User Input',
    severity: 'high',
    rule: /(?:Handlebars|hbs)\.compile\s*\(.*?(?:req\.|request\.|params\.|body\.|query\.|input)/gi,
    description: 'Handlebars template compiled from user input — attacker can inject helpers for data access',
  },
];

// ─── Scan function ────────────────────────────────

/**
 * Scan file content for injection vulnerabilities.
 * @param {string} content - File contents
 * @param {string} filePath - Relative file path
 * @returns {object[]} Findings
 */
function detectInjections(content, filePath) {
  const findings = [];
  const ext = path.extname(filePath).toLowerCase();

  // Skip non-code files
  const codeExts = ['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.py', '.pyi', '.pyx'];
  if (!codeExts.includes(ext)) return findings;

  // Determine language context
  const isPython = ext.startsWith('.py');

  const allPatterns = [
    ...SQL_INJECTION_PATTERNS,
    ...NOSQL_INJECTION_PATTERNS,
    ...COMMAND_INJECTION_PATTERNS,
    ...TEMPLATE_INJECTION_PATTERNS,
  ];

  // Skip Python-specific patterns for JS/TS files and vice versa
  const pythonOnly = ['vibeguard-sql-005', 'vibeguard-cmd-003'];
  const jsOnly = ['vibeguard-tmpl-001', 'vibeguard-tmpl-002', 'vibeguard-nosql-001', 'vibeguard-nosql-002', 'vibeguard-nosql-003'];

  for (const pattern of allPatterns) {
    // Skip inapplicable language patterns
    if (!isPython && pythonOnly.includes(pattern.id)) continue;
    if (isPython && jsOnly.includes(pattern.id) && !pattern.id.startsWith('vibeguard-cmd')) continue;

    // Reset regex state
    pattern.rule.lastIndex = 0;

    let match;
    while ((match = pattern.rule.exec(content)) !== null) {
      // Calculate line number
      const lineNum = content.substring(0, match.index).split('\n').length;

      // Get context (the matching line)
      const lineStart = content.lastIndexOf('\n', match.index) + 1;
      const lineEnd = content.indexOf('\n', match.index);
      const line = content.substring(lineStart, lineEnd === -1 ? content.length : lineEnd).trim();

      findings.push({
        rule_id: pattern.id,
        name: pattern.name,
        severity: pattern.severity,
        file: filePath,
        line: lineNum,
        description: pattern.description,
        source: 'local-detector',
        category: 'injection',
        owasp: 'A03:2021 — Injection',
        evidence: line.substring(0, 200),
        match: match[0].substring(0, 100),
      });

      // Limit matches per file to avoid flooding
      if (findings.filter(f => f.rule_id === pattern.id && f.file === filePath).length >= 3) {
        pattern.rule.lastIndex = content.length; // Stop scanning this pattern
      }
    }
  }

  return findings;
}

module.exports = { detectInjections };
