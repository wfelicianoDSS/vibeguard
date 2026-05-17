/**
 * VibeGuard Broken Access Control Detector
 * OWASP A01:2021 — Broken Access Control
 * 
 * Detects:
 * - Routes without auth middleware
 * - Insecure Direct Object References (IDOR)
 * - Path traversal vulnerabilities
 * - JWT verification gaps (alg:none, no signature check)
 * - Missing role/permission checks
 * - CORS misconfig as access control failure
 */

const path = require('path');

const RULES = [
  {
    id: 'vibeguard-access-001',
    name: 'Route Without Authentication Middleware',
    severity: 'critical',
    patterns: [{
      re: /(?:app|router)\.(?:get|post|put|delete|patch)\s*\(\s*['\"][^'\"]+['\"]\s*,\s*(?:async\s*)?\(/gi,
      context: 'Route handler defined without visible auth middleware. Verify this endpoint checks authentication and authorization.',
      // Don't flag routes that have auth middleware in the next line
    }]
  },
  {
    id: 'vibeguard-access-002',
    name: 'Insecure Direct Object Reference (IDOR)',
    severity: 'high',
    patterns: [
      {
        re: /(?:findById|findOne|findByPk|get|fetch)\s*\(\s*(?:req\.|request\.)(?:params|body|query)\.(?:id|userId|user_id)\s*\)/gi,
        context: 'Resource fetched by user-supplied ID without ownership verification — attacker can access other users\' data by changing the ID'
      },
      {
        re: /req\.params\.\w+\s*.*(?:find|select|query|get|fetch|read|load|retrieve)/gi,
        context: 'URL parameter used directly in data access — IDOR risk if ownership not checked'
      },
    ]
  },
  {
    id: 'vibeguard-access-003',
    name: 'Path Traversal Vulnerability',
    severity: 'critical',
    patterns: [
      {
        re: /(?:fs\.(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync)|path\.(?:join|resolve))\s*\([^)]*(?:req\.|request\.)(?:params|body|query)/gi,
        context: 'File system operation with user-controlled path — attacker can read/write any file via ../ traversal'
      },
      {
        re: /(?:sendFile|download|res\.sendFile)\s*\(\s*(?:req\.|request\.)(?:params|body|query)/gi,
        context: 'File served from user-controlled path — path traversal allows access to any file on the server'
      },
      {
        re: /(?:open|read|write)\s*\(\s*(?:req\.|request\.)(?:params|body|query)/gi,
        context: 'Python file operation with user-controlled path'
      },
    ]
  },
  {
    id: 'vibeguard-access-004',
    name: 'JWT Verification Gap',
    severity: 'critical',
    patterns: [
      {
        re: /jwt\.(?:verify|decode)\s*\([^,]*,\s*(?:null|undefined|['\"]['\"])\s*[,)]/gi,
        context: 'JWT verified without a secret key or with null/empty secret — any token will pass verification'
      },
      {
        re: /algorithms\s*:\s*\[[^\]]*['\"]none['\"][^\]]*\]/gi,
        context: 'JWT allows "none" algorithm — attacker can forge tokens with any payload, no signature required'
      },
      {
        re: /jwt\.decode\s*\(\s*(?:req\.|request\.)/gi,
        context: 'Using jwt.decode() instead of jwt.verify() — decode does NOT verify the signature, attacker can forge tokens'
      },
    ]
  },
  {
    id: 'vibeguard-access-005',
    name: 'Missing Role/Authorization Check',
    severity: 'high',
    patterns: [
      {
        re: /(?:isAdmin|is_admin|role|roles|isMod|is_mod)\s*(?:==|===)\s*(?:true|['\"]admin['\"])\s*/gi,
        context: 'Role check that might be incomplete — verify it runs before any data access, not just as a UI guard'
      },
      {
        re: /if\s*\(\s*!(?:req|request)\.(?:user|session)\s*\)\s*(?:return|throw|res\.)/gi,
        context: 'Auth check found — verify all routes in this file have this check (or middleware equivalent)'
      },
    ]
  },
  {
    id: 'vibeguard-access-006',
    name: 'Express Static Files Without Auth',
    severity: 'high',
    patterns: [
      {
        re: /express\.static\s*\(\s*['\"](?!\/public|\/assets)/gi,
        context: 'Express static middleware serving from non-standard path — verify these files don\'t require authentication'
      },
      {
        re: /app\.use\s*\(\s*['\"][^'\"]+['\"]\s*,\s*express\.static/gi,
        context: 'Static files mounted on a route without auth middleware — anyone can access these files'
      },
    ]
  },
  {
    id: 'vibeguard-access-007',
    name: 'GraphQL Without Access Control',
    severity: 'high',
    patterns: [
      {
        re: /graphqlHTTP\s*\(\s*\{/gi,
        context: 'GraphQL endpoint created — GraphQL resolvers each need their own auth checks; verify resolvers aren\'t trusting the route-level auth'
      },
    ]
  },
  {
    id: 'vibeguard-access-008',
    name: 'Mass Assignment Vulnerability',
    severity: 'high',
    patterns: [
      {
        re: /(?:Object\.assign|_.extend|_.merge)\s*\(\s*\w+\s*,\s*(?:req\.|request\.)body\s*\)/gi,
        context: 'Entire request body merged into database object — attacker can set isAdmin, role, balance, or any other field'
      },
      {
        re: /(?:create|update|save|insert|upsert)\s*\(\s*(?:req\.|request\.)body\s*\)/gi,
        context: 'Raw request body passed to database operation — mass assignment: attacker sets any column/field'
      },
    ]
  },
];

function detectAccessControl(content, filePath) {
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

        // For route-without-auth, check if the NEXT line has auth middleware
        if (rule.id === 'vibeguard-access-001') {
          const afterMatch = content.substring(match.index + match[0].length, match.index + match[0].length + 200);
          if (/\b(?:auth|authenticate|middleware|guard|protect|isAuthenticated|requireAuth|authorize|verifyToken|validateJWT)\b/i.test(afterMatch)) {
            continue; // Auth middleware present, skip
          }
        }

        findings.push({
          rule_id: rule.id,
          name: rule.name,
          severity: rule.severity,
          file: filePath,
          line: lineNum,
          description: ctx + ' — ' + match[0].substring(0, 80),
          source: 'local-detector',
          category: 'access-control',
          owasp: 'A01:2021 — Broken Access Control',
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

module.exports = { detectAccessControl };
