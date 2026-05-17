/**
 * VibeGuard Weak Cryptography Detector
 * 
 * OWASP A02:2021 — Cryptographic Failures
 * Detects:
 *   - Weak hash algorithms (MD5, SHA1 for security purposes)
 *   - Weak encryption (DES, RC4, 3DES)
 *   - ECB mode (reveals data patterns)
 *   - Hardcoded IVs / salts / keys
 *   - Insufficient key sizes (< 2048-bit RSA, < 128-bit AES)
 *   - Broken random number generators (Math.random() for crypto)
 *   - Custom/"homemade" crypto (vibe-code special)
 */

const path = require('path');

// ─── Detection rules ──────────────────────────────

const RULES = [
  // ── Weak hash algorithms ──
  {
    id: 'vibeguard-crypto-001',
    name: 'Weak Hash Algorithm: MD5',
    severity: 'high',
    patterns: [
      // JS crypto.createHash('md5')
      { re: /createHash\s*\(\s*['\"](md5|MD5)['\"]/gi, context: 'MD5 used for hashing — collisions can be generated in seconds, broken since 2004' },
      // Python hashlib.md5()
      { re: /hashlib\.(md5|MD5)\s*\(/gi, context: 'Python MD5 hashing — trivially broken, use SHA-256 minimum' },
      // Java MessageDigest MD5
      { re: /MessageDigest\.getInstance\s*\(\s*['\"]MD5['\"]/gi, context: 'Java MD5 hashing' },
      // C# MD5
      { re: /MD5\.(Create|ComputeHash)\s*\(/gi, context: 'C# MD5 hashing' },
      // md5 npm package
      { re: /require\s*\(\s*['\"]md5['\"]/gi, context: 'md5 npm package imported — use crypto.createHash(\'sha256\') instead' },
    ]
  },
  {
    id: 'vibeguard-crypto-002',
    name: 'Weak Hash Algorithm: SHA-1',
    severity: 'high',
    patterns: [
      { re: /createHash\s*\(\s*['\"](sha1|SHA1)['\"]/gi, context: 'SHA-1 used for hashing — collision attacks practical since 2017 (SHAttered). Use SHA-256 or SHA-3.' },
      { re: /hashlib\.(sha1|SHA1)\s*\(/gi, context: 'Python SHA-1 hashing' },
    ]
  },

  // ── Weak encryption algorithms ──
  {
    id: 'vibeguard-crypto-003',
    name: 'Weak Encryption: DES / 3DES / RC4',
    severity: 'critical',
    patterns: [
      { re: /createCipher(?:iv)?\s*\(\s*['\"](?:des|DES|des-ede|des-ede3|3des|rc4|RC4|rc2)/gi,
        context: 'Broken cipher used — DES/3DES/RC4 are all practically broken. Use AES-256-GCM.' },
      { re: /['\"](?:des|DES|des-ede|des-ede3|3des|rc4|RC4|rc2)['\"]/gi,
        context: 'Cipher name suggests DES/3DES/RC4 — verify this is not for security purposes' },
      { re: /(?:Crypto|Cipher)\.DES\b/gi, context: 'DES cipher reference' },
    ]
  },

  // ── ECB mode ──
  {
    id: 'vibeguard-crypto-004',
    name: 'ECB Encryption Mode',
    severity: 'high',
    patterns: [
      { re: /['\"](?:aes|AES)[^'\"]*ecb\b/gi, context: 'AES in ECB mode — identical plaintext blocks produce identical ciphertext blocks. The ECB penguin is not a meme, it\'s a real vulnerability.' },
      { re: /createCipher(?:iv)?\s*\(\s*['\"][^'\"]*ecb/gi, context: 'Cipher created with ECB mode' },
      { re: /MODE_ECB\b/gi, context: 'Python ECB mode' },
    ]
  },

  // ── Hardcoded IVs ──
  {
    id: 'vibeguard-crypto-005',
    name: 'Hardcoded Initialization Vector (IV)',
    severity: 'high',
    patterns: [
      { re: /(?:IV|iv|initVector|initialization.?vector)\s*[=:]\s*(?:['\"][a-zA-Z0-9+\/=]{8,}['\"]|Buffer\.from\s*\(\s*['\"][^'\"]+['\"])/gi,
        context: 'Hardcoded IV — IVs must be random and unique per encryption. A fixed IV turns CBC mode into deterministic encryption (effectively ECB).' },
    ]
  },

  // ── Hardcoded crypto keys ──
  {
    id: 'vibeguard-crypto-006',
    name: 'Hardcoded Encryption Key',
    severity: 'critical',
    patterns: [
      { re: /(?:ENCRYPTION_KEY|AES_KEY|CIPHER_KEY|PRIVATE_KEY)\s*[=:]\s*['\"][a-zA-Z0-9+\/=]{16,}['\"]/gi,
        context: 'Encryption key hardcoded as string literal — anyone with access to your repo can decrypt all data' },
      { re: /(?:secret|key)\s*[=:]\s*['\"][a-fA-F0-9]{32,}['\"]/gi,
        context: 'Hex string that looks like a crypto key — verify this is not a production secret' },
    ]
  },

  // ── Insufficient key size ──
  {
    id: 'vibeguard-crypto-007',
    name: 'Insufficient Key Size',
    severity: 'high',
    patterns: [
      { re: /(?:RSA|rsa).*(?:1024|512)\b/gi, context: 'RSA key size < 2048 bits — 1024-bit RSA was factored in academic settings, 2048 is minimum' },
    ]
  },

  // ── Insecure RNG for crypto ──
  {
    id: 'vibeguard-crypto-008',
    name: 'Math.random() Used for Cryptography',
    severity: 'high',
    patterns: [
      { re: /Math\.random\s*\(\s*\)\s*.*(?:token|key|secret|password|nonce|iv|salt)/gi,
        context: 'Math.random() near crypto-related variable — Math.random() is NOT cryptographically secure. Use crypto.randomBytes().' },
      { re: /random\.(?:randint|random|choice|choices)\s*\(.*?(?:token|key|secret|password|nonce|iv|salt)/gi,
        context: 'Python random module used for crypto — use secrets module or os.urandom() instead' },
    ]
  },

  // ── Custom / homemade crypto ──
  {
    id: 'vibeguard-crypto-009',
    name: 'Custom/Homemade Cryptography',
    severity: 'critical',
    patterns: [
      { re: /(?:custom|homemade|my|simple|basic)\s*(?:encrypt|decrypt|cipher|crypto|hash)/gi,
        context: 'Name suggests custom crypto implementation — NEVER roll your own crypto. Use well-audited libraries (libsodium, Web Crypto API, OpenSSL).' },
      { re: /(?:xor|XOR)\s*(?:encrypt|cipher|key|password)/gi,
        context: 'XOR "encryption" detected — this is NOT encryption, it\'s trivial to break with known-plaintext' },
      { re: /(?:rot13|ROT13|caesar|base64)\s*(?:encrypt|encode)\b/gi,
        context: 'ROT13/Caesar/base64 presented as encryption — encoding != encryption, no key = no security' },
    ]
  },
];

// ─── Scan function ────────────────────────────────

/**
 * Scan file content for weak cryptography patterns.
 * @param {string} content - File content
 * @param {string} filePath - File path
 * @returns {object[]} Findings
 */
function detectWeakCrypto(content, filePath) {
  const findings = [];
  const ext = path.extname(filePath).toLowerCase();

  const codeExts = ['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.py', '.pyi', '.java', '.cs', '.go', '.rs'];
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

        // Skip if it's clearly in a comment (basic heuristic)
        if (line.trim().startsWith('//') || line.trim().startsWith('#') || line.trim().startsWith('/*') || line.trim().startsWith('*')) {
          continue;
        }

        findings.push({
          rule_id: rule.id,
          name: rule.name,
          severity: rule.severity,
          file: filePath,
          line: lineNum,
          description: ctx + ' — ' + match[0].substring(0, 80),
          source: 'local-detector',
          category: 'cryptography',
          owasp: 'A02:2021 — Cryptographic Failures',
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

module.exports = { detectWeakCrypto };
