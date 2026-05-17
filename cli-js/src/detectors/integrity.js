/**
 * VibeGuard Software & Data Integrity Detector
 * OWASP A08:2021 — Software and Data Integrity Failures
 * 
 * Detects:
 * - Unpinned dependencies (^/~ ranges that auto-upgrade to vulnerable versions)
 * - Unsafe deserialization (eval of JSON, pickle, unserialize)
 * - Missing integrity checks (no hash verification for downloads)
 * - Auto-update without signature verification
 * - CDN scripts without SRI (Subresource Integrity)
 * - npm scripts that curl | bash (biggest vibe-code integrity fail)
 */

const path = require('path');

const RULES = [
  {
    id: 'vibeguard-integrity-001',
    name: 'Unsafe Deserialization',
    severity: 'critical',
    patterns: [
      { re: /eval\s*\(\s*(?:JSON\.parse|JSON\.stringify)?\s*\(/gi,
        context: 'JSON parsed then evaled — if JSON contains function strings, this is arbitrary code execution'
      },
      { re: /\.unserialize\s*\(\s*(?:req\.|request\.|input|data|body)/gi,
        context: 'PHP unserialize() on user input — classic object injection, can lead to RCE'
      },
      { re: /pickle\.(?:loads|load)\s*\(/gi,
        context: 'Python pickle.loads() — arbitrary code execution if input is attacker-controlled. NEVER unpickle untrusted data.'
      },
      { re: /yaml\.load\s*\(\s*(?:req\.|request\.|input|data|body)/gi,
        context: 'PyYAML yaml.load() without SafeLoader — arbitrary code execution via !!python/object YAML tags'
      },
      { re: /(?:parseInt|Number|parseFloat)\s*\(\s*(?:req\.|request\.)(?:body|params|query)/gi,
        context: 'Type coercion without validation — NaN, Infinity, or unexpected values can bypass logic checks'
      },
    ]
  },
  {
    id: 'vibeguard-integrity-002',
    name: 'CI/CD Pipeline Integrity Risk',
    severity: 'high',
    patterns: [
      { re: /curl\s+.*\|\s*(?:bash|sh|zsh)\b/gi,
        context: 'curl piped to shell — if the remote script is compromised or the connection is MITM\'d, attacker code runs with full privileges'
      },
      { re: /wget\s+.*-O\s*-\s*\|/gi, context: 'wget piped to another command — same risk as curl | bash' },
    ]
  },
  {
    id: 'vibeguard-integrity-003',
    name: 'Unpinned Dependency Versions',
    severity: 'high',
    patterns: [
      { re: /['\"][~^]\s*\d/gi,
        context: 'Dependency with ^ or ~ range — auto-upgrades can pull in compromised versions. Pin exact versions in production.'
      },
    ]
  },
  {
    id: 'vibeguard-integrity-004',
    name: 'Missing Subresource Integrity (SRI)',
    severity: 'medium',
    patterns: [
      { re: /<script[^>]*src\s*=\s*['\"](?:https?:)?\/\/(?!\/\/)[^'\"]+['\"][^>]*>(?![\s\S]*integrity\s*=)/gi,
        context: 'CDN-hosted script without integrity attribute — if CDN is compromised, attacker\'s script runs. Add integrity="sha384-..."'
      },
    ]
  },
  {
    id: 'vibeguard-integrity-005',
    name: 'npm postinstall Script Risk',
    severity: 'medium',
    patterns: [
      { re: /['\"]postinstall['\"]\s*[=:]\s*['\"][^'\"]+/gi,
        context: 'npm postinstall script — runs after every npm install with full privileges. Verify what this script does.'
      },
    ]
  },
  {
    id: 'vibeguard-integrity-006',
    name: 'Unverified Download / Auto-Update',
    severity: 'high',
    patterns: [
      { re: /(?:download|fetch)\s*\([^)]*\.(?:exe|dmg|pkg|deb|rpm|msi|bin)[^)]*\)/gi,
        context: 'Binary download — verify the integrity with a known hash before executing'
      },
      { re: /auto.?update|autoUpdate|checkForUpdates/gi,
        context: 'Auto-update mechanism — verify updates are served over HTTPS with signature verification'
      },
    ]
  },
  {
    id: 'vibeguard-integrity-007',
    name: 'Dynamic require() / import()',
    severity: 'high',
    patterns: [
      { re: /require\s*\(\s*(?:req\.|request\.)\w+/gi, context: 'Dynamic require with user input — attacker can load arbitrary modules' },
      { re: /import\s*\(\s*(?:req\.|request\.)\w+/gi, context: 'Dynamic import with user input — attacker can load arbitrary modules' },
    ]
  },
];

function detectIntegrityFailures(content, filePath) {
  const findings = [];
  const ext = path.extname(filePath).toLowerCase();
  const codeExts = ['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.py', '.pyi', '.go', '.java', '.cs',
                     '.json', '.yml', '.yaml', '.html', '.htm', '.sh', '.bash', '.dockerfile', '.yml'];
  if (!codeExts.includes(ext) && !filePath.includes('Dockerfile') && !filePath.includes('.github/workflows')) {
    return findings;
  }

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

        // For unpinned deps: only flag in package.json
        if (rule.id === 'vibeguard-integrity-003' && !filePath.includes('package.json')) continue;

        findings.push({
          rule_id: rule.id, name: rule.name, severity: rule.severity,
          file: filePath, line: lineNum,
          description: ctx + ' — ' + match[0].substring(0, 80),
          source: 'local-detector', category: 'integrity',
          owasp: 'A08:2021 — Software and Data Integrity Failures',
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

module.exports = { detectIntegrityFailures };
