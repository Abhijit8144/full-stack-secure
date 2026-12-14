export type Finding = {
  title: string;
  severity: string;
  line: number;
  description: string;
  recommendation: string;
  cwe: string;
};

type Rule = {
  pattern: RegExp;
  title: string;
  severity: string;
  description: string;
  recommendation: string;
  cwe: string;
};

const RULES: Rule[] = [
  {
    pattern: /\b(?:eval|execScript)\s*\(|\bnew\s+Function\s*\(|\bvm\.runIn(?:New|This)?Context\s*\(/,
    title: "Dynamic code execution",
    severity: "high",
    description: "Dynamic evaluation can execute attacker-controlled input.",
    recommendation: "Avoid eval/Function/vm execution; use explicit parsing and allowlisted operations.",
    cwe: "CWE-95"
  },
  {
    pattern: /\b(?:exec|execSync|execFile)\s*\([^)]*(?:\$\{|\+\s*\w|req\.|request\.|input|user)|\b(?:os\.system|os\.popen)\s*\(|\bsubprocess\.\w+\([^)]*shell\s*=\s*True/,
    title: "Possible command injection",
    severity: "critical",
    description: "Shell command execution appears to incorporate dynamic or untrusted input.",
    recommendation: "Use parameterized process APIs (e.g. execFile/spawn without shell) and validate arguments.",
    cwe: "CWE-78"
  },
  {
    pattern: /["'](?:SELECT|INSERT|UPDATE|DELETE)\b[^"'\n]*["']\s*\+|`(?:SELECT|INSERT|UPDATE|DELETE)\b[^`\n]*\$\{[^}]+\}|f["'](?:SELECT|INSERT|UPDATE|DELETE)\b[^"'\n]*\{/i,
    title: "Possible SQL injection",
    severity: "critical",
    description: "SQL appears to be constructed via string concatenation or interpolation.",
    recommendation: "Use parameterized queries or prepared statements instead of interpolating values.",
    cwe: "CWE-89"
  },
  {
    pattern: /(?:password|passwd|pwd|api[_-]?key|secret|jwt[_-]?secret|access[_-]?token|auth[_-]?token|private[_-]?key)\s*[:=]\s*['"][^'"]{4,}['"]|\b(?:sk-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,})\b/i,
    title: "Possible hardcoded secret",
    severity: "critical",
    description: "A credential-like value or API key appears directly in source code.",
    recommendation: "Rotate the credential and load it from a secret manager or environment variable.",
    cwe: "CWE-798"
  },
  {
    pattern: /(?:innerHTML|outerHTML)\s*=|\bdocument\.write(?:ln)?\s*\(|\bdangerouslySetInnerHTML\b|\binsertAdjacentHTML\s*\(/,
    title: "Potential unsafe HTML injection",
    severity: "high",
    description: "Inserting unescaped HTML content can enable cross-site scripting (XSS).",
    recommendation: "Prefer textContent or sanitize HTML with a trusted sanitizer.",
    cwe: "CWE-79"
  },
  {
    pattern: /\b(?:readFile|readFileSync|writeFile|writeFileSync|createReadStream|sendFile|open)\s*\([^)]*(?:req\.|request\.|params\.|query\.|body\.|userInput)/,
    title: "Potential path traversal",
    severity: "high",
    description: "A file operation uses request-controlled input without visible path normalization.",
    recommendation: "Resolve paths against an allowlisted base directory and reject traversal sequences.",
    cwe: "CWE-22"
  },
  {
    pattern: /rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0['"]?|\bverify\s*=\s*False\b/,
    title: "Disabled TLS certificate verification",
    severity: "high",
    description: "TLS certificate verification appears disabled, exposing connections to MITM attacks.",
    recommendation: "Keep certificate validation enabled and configure trusted CA certificates properly.",
    cwe: "CWE-295"
  },
  {
    pattern: /\b(?:createHash\s*\(\s*['"](?:md5|sha1)['"]\s*\)|hashlib\.(?:md5|sha1)\s*\()/i,
    title: "Weak cryptographic hash",
    severity: "medium",
    description: "MD5 and SHA-1 are cryptographically weak and unsuitable for security-sensitive hashing.",
    recommendation: "Use SHA-256/SHA-512 for integrity checks or bcrypt/scrypt/Argon2 for passwords.",
    cwe: "CWE-328"
  },
  {
    pattern: /\b(?:pickle\.loads?|marshal\.loads?|yaml\.load)\s*\(/,
    title: "Unsafe deserialization",
    severity: "high",
    description: "Deserializing untrusted data with pickle, marshal, or yaml.load can execute arbitrary code.",
    recommendation: "Use safe formats like JSON or yaml.safe_load instead.",
    cwe: "CWE-502"
  },
  {
    pattern: /http:\/\/(?!localhost|127\.0\.0\.1)/i,
    title: "Insecure HTTP URL",
    severity: "low",
    description: "A non-local HTTP URL may expose traffic without transport encryption.",
    recommendation: "Use HTTPS where supported.",
    cwe: "CWE-319"
  }
];

export function scanSource(source: string): Finding[] {
  const findings: Finding[] = [];
  const lines = source.split(/\r?\n/);
  lines.forEach((line, index) => {
    for (const rule of RULES) {
      if (rule.pattern.test(line)) {
        findings.push({
          title: rule.title,
          severity: rule.severity,
          line: index + 1,
          description: rule.description,
          recommendation: rule.recommendation,
          cwe: rule.cwe
        });
      }
    }
  });
  return findings;
}
