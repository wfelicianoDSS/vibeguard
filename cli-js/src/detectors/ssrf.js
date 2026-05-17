/**
 * VibeGuard SSRF Detector
 * 
 * OWASP A10:2021 — Server-Side Request Forgery (SSRF)
 * Detects:
 *   - User-controlled URLs passed to HTTP clients (fetch, axios, request, got, etc.)
 *   - URL parsing from request bodies/params without validation
 *   - Unsanitized redirect following
 *   - Access to internal IPs and metadata endpoints
 *   - Python requests.get() with dynamic URLs
 */

const path = require('path');

// ─── Detection rules ──────────────────────────────

const RULES = [
  // ── Unsanitized fetch/axios with user input ──
  {
    id: 'vibeguard-ssrf-001',
    name: 'SSRF: User-Controlled URL in HTTP Request',
    severity: 'critical',
    patterns: [
      // fetch/axios/request/got with any request parameter as URL
      {
        re: /(?:fetch|axios|request|got|superagent|node-fetch)\s*\(\s*(?:req\.|request\.)(?:body|query|params)\s*\.\s*\w+|(?:fetch|axios|request|got)\s*\(\s*`[^`]*\$\{(?:req\.|request\.)/gi,
        context: 'HTTP request destination from user input — attacker can target internal services (metadata, admin panels, databases)'
      },
      // Python requests.get() etc. with user input
      {
        re: /requests\.(?:get|post|put|delete|patch|head|options)\s*\(.*?(?:request|input|body|params|args|form|GET|POST)\./gi,
        context: 'Python requests with user-controlled URL — internal network accessible to attacker'
      },
      // urllib with user input
      {
        re: /urllib\.(?:request|parse)\.(?:urlopen|urlretrieve)\s*\(.*?(?:request|input|body|params|args)/gi,
        context: 'Python urllib with user-controlled URL'
      },
      // C# HttpClient with dynamic URL
      {
        re: /(?:HttpClient|WebClient|WebRequest)\..*(?:Get|Post|Send).*\(.*?(?:Request|Form|Query)\[/gi,
        context: 'C# HTTP request with dynamic URL from request — SSRF risk'
      },
    ]
  },

  // ── URL parsing from request without validation ──
  {
    id: 'vibeguard-ssrf-002',
    name: 'SSRF: URL Parameter Without Validation',
    severity: 'high',
    patterns: [
      // Any endpoint that takes a "url" parameter and uses it directly
      {
        re: /(?:req\.(?:body|query|params)\.url|req\.(?:body|query|params)\['url'\]|req\.(?:body|query|params)\.(?:target|endpoint|redirect|callback|webhook)\b)/gi,
        context: 'URL/target/endpoint parameter from user input — likely used to make server-side requests without validation'
      },
      // Express route handler extracting URL from body
      {
        re: /app\.(?:get|post|put|delete)\s*\([^,]*,\s*(?:async\s*)?\(.*\)\s*=>[^}]*\.url\b/gi,
        context: 'Route handler with .url access — may pass user-controlled URL to HTTP client'
      },
    ]
  },

  // ── Unsanitized redirect following ──
  {
    id: 'vibeguard-ssrf-003',
    name: 'SSRF: Unsafe Redirect Following',
    severity: 'high',
    patterns: [
      // fetch with redirect: 'follow' and user URL
      {
        re: /redirect\s*:\s*['\"]follow['\"]/gi,
        context: 'HTTP client configured to follow redirects — if combined with SSRF, attacker can chain through multiple hosts'
      },
      // Python allow_redirects=True with user URL
      {
        re: /allow_redirects\s*=\s*True/gi,
        context: 'Python requests follows redirects — amplifies SSRF impact'
      },
    ]
  },

  // ── Internal IP / metadata endpoint access ──
  {
    id: 'vibeguard-ssrf-004',
    name: 'Potential Internal Network Access',
    severity: 'medium',
    patterns: [
      // References to metadata endpoints
      {
        re: /169\.254\.169\.254/gi,
        context: 'Cloud metadata endpoint referenced in code — SSRF target that exposes cloud credentials'
      },
      // Localhost references in HTTP context
      {
        re: /(?:localhost|127\.0\.0\.1|0\.0\.0\.0)\s*.*(?:fetch|axios|request|curl|http)/gi,
        context: 'Localhost target in HTTP request context — may enable internal service access if combined with user-controlled URLs'
      },
    ]
  },

  // ── Vibe-code SSRF patterns ──
  {
    id: 'vibeguard-ssrf-005',
    name: 'SSRF: Webhook/Screenshot/Preview Endpoint',
    severity: 'critical',
    patterns: [
      // Common vibe-code SSRF: "take a screenshot of this URL" or "fetch this webhook"
    {
      re: /(?:webhook|screenshot|preview|fetch.?url|proxy|thumbnail|og.?image|scrape)/gi,
      context: 'Endpoint name suggests server-side URL fetching — SSRF goldmine if URL is user-controlled without validation',
      requireServerContext: true,
    },
    ]
  },

  // ── URL construction with user input (incomplete validation) ──
  {
    id: 'vibeguard-ssrf-006',
    name: 'SSRF: URL Construction from User Input',
    severity: 'high',
    patterns: [
      // Building URL from components but one is user-controlled
      {
        re: /new\s+URL\s*\(.*(?:req\.|request\.)(?:body|query|params)/gi,
        context: 'URL constructor with user input — path/host manipulation possible'
      },
      // Template literal URL with user component
      {
        re: /`https?:\/\/\$\{(?:req\.|request\.)[^}]*\}/gi,
        context: 'URL built via template literal with user-controlled component — attacker controls scheme, host, or path'
      },
    ]
  },
];

// ─── Scan function ────────────────────────────────

/**
 * Scan file content for SSRF vulnerabilities.
 * @param {string} content - File content
 * @param {string} filePath - File path
 * @returns {object[]} Findings
 */
function detectSSRF(content, filePath) {
  const findings = [];
  const ext = path.extname(filePath).toLowerCase();

  const codeExts = ['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.py', '.pyi', '.go', '.java', '.cs', '.rs'];
  if (!codeExts.includes(ext)) return findings;

  // Detect if this is server-side code
  const isServerSide = isServerContext(content, filePath);

  for (const rule of RULES) {
    for (const { re, context: ctx, requireServerContext } of rule.patterns) {
      // Skip client-side-only patterns if we're not in server code
      if (requireServerContext && !isServerSide) continue;

      re.lastIndex = 0;
      let match;
      while ((match = re.exec(content)) !== null) {
        const lineNum = content.substring(0, match.index).split('\n').length;
        const lineStart = content.lastIndexOf('\n', match.index) + 1;
        const lineEnd = content.indexOf('\n', match.index);
        const line = content.substring(lineStart, lineEnd === -1 ? content.length : lineEnd).trim();

        // Skip comments
        if (line.trim().startsWith('//') || line.trim().startsWith('#') || line.trim().startsWith('/*') || line.trim().startsWith('*')) {
          continue;
        }

        // Skip TypeScript interface/type definitions
        if (/^\s*(?:interface|type|export\s+interface|export\s+type)\s/.test(line)) continue;

        findings.push({
          rule_id: rule.id,
          name: rule.name,
          severity: rule.severity,
          file: filePath,
          line: lineNum,
          description: ctx + ' — matched: ' + match[0].substring(0, 80),
          source: 'local-detector',
          category: 'ssrf',
          owasp: 'A10:2021 — Server-Side Request Forgery',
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

/**
 * Heuristic to detect if a file is server-side code.
 * Checks for server framework imports and runtime patterns.
 */
function isServerContext(content, filePath) {
  // Python files are typically server-side (or scripts)
  if (filePath.endsWith('.py')) return true;
  if (filePath.endsWith('.go')) return true;
  if (filePath.endsWith('.cs')) return true;
  if (filePath.endsWith('.java')) return true;
  if (filePath.endsWith('.rs')) return true;

  // JS/TS: check for server-side markers
  const serverPatterns = [
    /require\s*\(\s*['\"]express['\"]\s*\)/i,
    /from\s+['\"]express['\"]/i,
    /require\s*\(\s*['\"]http['\"]\s*\)/i,
    /require\s*\(\s*['\"]child_process['\"]\s*\)/i,
    /app\.(?:get|post|put|delete|patch|use)\s*\(/i,
    /router\.(?:get|post|put|delete|patch|use)\s*\(/i,
    /module\.exports\s*=\s*(?:router|app)/i,
    /server\.listen\s*\(/i,
    /next\s*\(\s*\)\s*;?\s*\}?\s*\)/i,  // Express middleware
    /res\.(?:json|send|status|redirect|render)\s*\(/i,
  ];

  return serverPatterns.some(p => p.test(content));
}

module.exports = { detectSSRF };
