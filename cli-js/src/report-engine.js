/**
 * VibeGuard Report Engine
 * 
 * Rich terminal renderer with:
 * - Color-coded severity headers with box-drawing borders
 * - Grouped findings (by severity, then by package)
 * - Attack scenario walkthroughs
 * - Step-by-step fix guides with code blocks
 * - Verification commands
 * - Markdown export mode
 * - JSON structured export mode
 */

const chalk = require('chalk');
const path = require('path');
const { lookup, sortBySeverity, SEVERITY_ORDER } = require('./knowledge-base');

// ─── Terminal width helpers ────────────────────────

const WIDTH = process.stdout.columns || 100;
const BAR = '─'.repeat(Math.min(WIDTH - 2, 78));

function hr() { return chalk.gray(BAR); }

function box(title, color) {
  const c = typeof color === 'function' ? color : chalk.white;
  const pad = '─'.repeat(Math.max(WIDTH - title.length - 4, 2));
  return c(`┌─ ${title} ${pad}`);
}

function boxEnd() { return chalk.gray('└' + '─'.repeat(Math.min(WIDTH - 2, 78))); }

// ─── Severity config ───────────────────────────────

const SEVERITY = {
  critical: { color: chalk.bold.bgRed.white, label: 'CRITICAL', icon: '🚨', emoji: '🔴' },
  high:     { color: chalk.bold.bgYellow.black, label: 'HIGH',     icon: '⚠️',  emoji: '🟠' },
  medium:   { color: chalk.bold.bgCyan.black,   label: 'MEDIUM',   icon: '🔶', emoji: '🟡' },
  low:      { color: chalk.bold.gray,            label: 'LOW',      icon: 'ℹ️',  emoji: '🟢' },
};

function severityLabel(sev) {
  const s = SEVERITY[sev] || SEVERITY.low;
  return s.color(` ${s.label} `);
}

function severityColor(sev, text) {
  const s = SEVERITY[sev] || SEVERITY.low;
  return s.color(text);
}

// ─── Main render function ─────────────────────────

/**
 * Render a full rich scan report to the terminal.
 * @param {object[]} findings - Array of finding objects
 * @param {object} meta - Scan metadata { scanDir, framework, duration }
 */
function renderReport(findings, meta = {}) {
  const sorted = sortBySeverity(findings);

  // ─── HEADER ──────────────────────────────────
  console.log(chalk.bold.blue(`\n┌${'─'.repeat(WIDTH - 2)}┐`));
  console.log(chalk.bold.blue('│') + chalk.bold.white(' 🔐  VibeGuard Security Audit Report') + ' '.repeat(Math.max(WIDTH - 38, 1)) + chalk.bold.blue('│'));
  console.log(chalk.bold.blue(`├${'─'.repeat(WIDTH - 2)}┤`));

  const project = meta.framework || path.basename(meta.scanDir || '.');
  console.log(chalk.bold.blue('│') + chalk.gray(`  Project:  ${project}`) + ' '.repeat(Math.max(WIDTH - project.length - 14, 1)) + chalk.bold.blue('│'));
  console.log(chalk.bold.blue('│') + chalk.gray(`  Date:     ${new Date().toISOString().split('T')[0]}`) + ' '.repeat(Math.max(WIDTH - 24, 1)) + chalk.bold.blue('│'));
  console.log(chalk.bold.blue('│') + chalk.gray(`  Findings: ${findings.length} vulnerabilities`) + ' '.repeat(Math.max(WIDTH - findings.length.toString().length - 24, 1)) + chalk.bold.blue('│'));
  console.log(chalk.bold.blue(`└${'─'.repeat(WIDTH - 2)}┘\n`));

  if (findings.length === 0) {
    console.log(chalk.green.bold('  ✅ No vulnerabilities found. Your code is clean.'));
    return;
  }

  // ─── EXECUTIVE SUMMARY ───────────────────────
  const bySev = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) { bySev[f.severity] = (bySev[f.severity] || 0) + 1; }

  console.log(chalk.bold.white('┌─ EXECUTIVE SUMMARY'));
  const sevLine = Object.entries(SEVERITY)
    .filter(([k]) => bySev[k] > 0)
    .map(([k, s]) => `  ${s.color(s.label)} ×${bySev[k]}`)
    .join('  ');
  console.log(sevLine);
  console.log(chalk.gray('│'));
  console.log(chalk.gray('│  Each finding below includes:'));
  console.log(chalk.gray('│    » What can happen (attack scenario)'));
  console.log(chalk.gray('│    » Business impact'));
  console.log(chalk.gray('│    » Step-by-step fix with code'));
  console.log(chalk.gray('│    » Verification command'));
  console.log(boxEnd() + '\n');

  // ─── FINDINGS ────────────────────────────────
  // Group by package name for deduplication
  const seen = new Set();
  let findingNum = 0;

  for (const finding of sorted) {
    const kb = lookup(finding);
    const pkgKey = finding.package || finding.rule_id || finding.file;
    
    // Only show full detail once per package/rule
    const isFirst = !seen.has(pkgKey);
    seen.add(pkgKey);
    findingNum++;

    // ── Finding header ─────────────────────────
    const sev = SEVERITY[finding.severity] || SEVERITY.low;
    const ruleName = kb ? kb.name : (finding.rule_id || finding.package || 'Unknown');

    console.log(box(`FINDING #${findingNum}: ${ruleName}  ${sev.emoji}`, sev.color.bold));

    // ── Quick info block ───────────────────────
    if (finding.package) {
      console.log(chalk.white(`  Package:  ${chalk.yellow(finding.package)}`));
    }
    if (finding.file) {
      console.log(chalk.white(`  File:     ${chalk.cyan(finding.file)}${finding.line ? chalk.gray(`:${finding.line}`) : ''}`));
    }
    if (finding.cvss) {
      console.log(chalk.white(`  CVSS:     ${chalk.red(finding.cvss)}`));
    }
    if (finding.dependency_type) {
      const type = finding.dependency_type === 'direct' ? chalk.red('direct') : chalk.gray('transitive');
      console.log(chalk.white(`  Type:     ${type}`));
    }
    if (finding.cve_id) {
      console.log(chalk.white(`  CVE:      ${chalk.yellow(finding.cve_id)}`));
    }
    console.log('');

    // If this is a repeat of the same package, show abbreviated
    if (!isFirst) {
      console.log(chalk.gray('  (See above for full details on this package)'));
      console.log(boxEnd() + '\n');
      continue;
    }

    // ── No KB entry? Show basic info ───────────
    if (!kb) {
      if (finding.description) {
        console.log(chalk.white('  Description:'));
        console.log(chalk.gray(`    ${finding.description.slice(0, 200)}`));
      }
      if (finding.fix_available) {
        console.log(chalk.green(`  Fix available: ${finding.fix_available}`));
      }
      if (finding.recommendation) {
        console.log(chalk.cyan(`  Recommendation: ${finding.recommendation}`));
      }
      console.log(boxEnd() + '\n');
      continue;
    }

    // ── Overview ───────────────────────────────
    console.log(chalk.bold.white('  Overview:'));
    for (const line of (kb.overview || [])) {
      console.log(chalk.white(`    ${line}`));
    }
    console.log('');

    // ── Risk ───────────────────────────────────
    console.log(chalk.bold.yellow('  What Can Happen:'));
    for (const line of (kb.risk || [])) {
      console.log(chalk.gray(`    ${line}`));
    }
    console.log('');

    // ── Scenario ───────────────────────────────
    if (kb.scenario && kb.scenario.length > 0) {
      console.log(chalk.bold.red('  Attack Scenario:'));
      for (const line of kb.scenario) {
        if (line.startsWith('•')) {
          console.log(chalk.red(`    ${line}`));
        } else if (/^\d/.test(line)) {
          console.log(chalk.white(`    ${line}`));
        } else {
          console.log(chalk.gray(`    ${line}`));
        }
      }
      console.log('');
    }

    // ── Impact ─────────────────────────────────
    if (kb.impact && kb.impact.length > 0) {
      console.log(chalk.bold.red('  Business Impact:'));
      for (const line of kb.impact) {
        console.log(chalk.yellow(`    ${line}`));
      }
      console.log('');
    }

    // ── Fix ────────────────────────────────────
    if (kb.fix) {
      console.log(box('How to Fix', chalk.green.bold));
      console.log(chalk.green.bold(`  ${kb.fix.title}`));
      console.log('');

      for (const s of (kb.fix.steps || [])) {
        console.log(chalk.bold.cyan(`  Step ${s.step}: ${s.title}`));
        
        if (s.code) {
          console.log(chalk.bgBlack.white('  ┌─ Code ─'));
          for (const line of s.code.split('\n')) {
            console.log(chalk.gray('  │ ') + chalk.white(line));
          }
          console.log(chalk.bgBlack.white('  └' + '─'.repeat(10)));
        }
        
        if (s.command) {
          console.log(chalk.bgBlack.green(`  $ ${s.command}`));
        }
        
        console.log(chalk.gray(`    ${s.explanation}`));
        console.log('');
      }

      // ── Verify ───────────────────────────────
      if (kb.fix.verify && kb.fix.verify.length > 0) {
        console.log(chalk.bold.cyan('  Verification:'));
        for (const v of kb.fix.verify) {
          if (v.command) {
            console.log(chalk.bgBlack.white(`  $ ${v.command}`));
          }
          if (v.expect) {
            console.log(chalk.green(`    Expected: ${v.expect}`));
          }
        }
        console.log('');
      }
    }

    console.log(boxEnd() + '\n');
  }

  // ─── FOOTER ──────────────────────────────────
  console.log(hr());
  if (meta.scanDir) {
    console.log(chalk.gray(`  Scanned: ${meta.scanDir}  |  Framework: ${meta.framework || 'auto'}  |  VibeGuard v0.2.0`));
  }
  console.log(chalk.gray(`  Run 'vibeguard --json' for machine-readable output.`));
  console.log('');
}

// ─── Markdown (for CI/docs) ────────────────────────

/**
 * Generate a markdown report string.
 */
function renderMarkdown(findings, meta = {}) {
  const sorted = sortBySeverity(findings);
  const bySev = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) bySev[f.severity] = (bySev[f.severity] || 0) + 1;

  let md = '';

  md += `# 🔐 VibeGuard Security Audit Report\n\n`;
  md += `**Project:** ${meta.framework || 'unknown'}  \n`;
  md += `**Date:** ${new Date().toISOString().split('T')[0]}  \n`;
  md += `**Findings:** ${findings.length} vulnerabilities  \n`;
  md += `**Severity:** Critical: ${bySev.critical} | High: ${bySev.high} | Medium: ${bySev.medium} | Low: ${bySev.low}\n\n`;

  if (findings.length === 0) {
    md += `✅ **No vulnerabilities found.**\n`;
    return md;
  }

  md += `---\n\n`;
  md += `## 📊 Executive Summary\n\n`;

  md += Object.entries(SEVERITY)
    .filter(([k]) => bySev[k] > 0)
    .map(([k, s]) => `- **${s.label}:** ${bySev[k]}`)
    .join('\n');
  md += '\n\n---\n\n';

  const seen = new Set();
  let num = 0;

  for (const finding of sorted) {
    const pkgKey = finding.package || finding.rule_id || finding.file;
    const isFirst = !seen.has(pkgKey);
    seen.add(pkgKey);
    num++;

    const kb = lookup(finding);
    const sev = SEVERITY[finding.severity] || SEVERITY.low;

    md += `## Finding #${num}: ${kb ? kb.name : (finding.rule_id || 'Unknown')} ${sev.icon}\n\n`;
    md += `**Severity:** ${sev.label}  \n`;

    if (finding.package) md += `**Package:** \`${finding.package}\`  \n`;
    if (finding.file)     md += `**File:** \`${finding.file}\`${finding.line ? `:${finding.line}` : ''}  \n`;
    if (finding.cvss)      md += `**CVSS:** ${finding.cvss}  \n`;
    md += '\n';

    if (!isFirst) {
      md += `*(See Finding #${num - 1} for full details on this package.)*\n\n---\n\n`;
      continue;
    }

    if (!kb) {
      if (finding.description) md += `${finding.description.slice(0, 300)}\n\n`;
      md += `---\n\n`;
      continue;
    }

    if (kb.overview)    md += `### Overview\n\n${kb.overview.map(l => `> ${l}`).join('\n> ')}\n\n`;
    if (kb.risk)        md += `### ⚠️ Risk\n\n${kb.risk.filter(l => l).map(l => l).join('\n')}\n\n`;
    if (kb.scenario)    md += `### 🎯 Attack Scenario\n\n${kb.scenario.map(l => l).join('\n')}\n\n`;
    if (kb.impact)      md += `### 💥 Business Impact\n\n${kb.impact.map(l => l).join('\n')}\n\n`;

    if (kb.fix) {
      md += `### ✅ How to Fix\n\n**${kb.fix.title}**\n\n`;
      for (const s of (kb.fix.steps || [])) {
        md += `#### Step ${s.step}: ${s.title}\n\n`;
        if (s.code)     md += `\`\`\`${finding.language || 'javascript'}\n${s.code}\n\`\`\`\n\n`;
        if (s.command)  md += `\`\`\`bash\n${s.command}\n\`\`\`\n\n`;
        md += `${s.explanation}\n\n`;
      }
      if (kb.fix.verify) {
        md += `#### Verification\n\n`;
        for (const v of kb.fix.verify) {
          if (v.command) md += `\`\`\`bash\n${v.command}\n\`\`\`\n`;
          if (v.expect)  md += `**Expected:** ${v.expect}\n\n`;
        }
      }
    }

    md += `---\n\n`;
  }

  md += `\n📋 *Generated by VibeGuard v0.2.0 — AI pen tester for vibe-coded apps.*\n`;
  return md;
}

// ─── JSON (structured, includes KB data) ───────────

/**
 * Generate a structured JSON report with embedded knowledge base data.
 */
function renderJSON(findings, meta = {}) {
  const sorted = sortBySeverity(findings);
  const bySev = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) bySev[f.severity] = (bySev[f.severity] || 0) + 1;

  const seen = new Set();
  const enriched = [];

  for (const finding of sorted) {
    const pkgKey = finding.package || finding.rule_id || finding.file;
    const isFirst = !seen.has(pkgKey);
    seen.add(pkgKey);

    const kb = lookup(finding);
    const entry = { ...finding };

    if (kb) {
      entry.knowledge = {
        name: kb.name,
        overview: kb.overview,
        risk: kb.risk,
        scenario: kb.scenario,
        impact: kb.impact,
        fix: kb.fix,
      };
      entry.expanded = isFirst;
    }

    enriched.push(entry);
  }

  return JSON.stringify({
    meta: {
      project: meta.framework || 'unknown',
      scan_dir: meta.scanDir || '.',
      date: new Date().toISOString(),
      total_findings: findings.length,
      by_severity: bySev,
      engine_version: '0.2.0',
    },
    findings: enriched,
  }, null, 2);
}

// ─── Exports ───────────────────────────────────────

module.exports = {
  renderReport,
  renderMarkdown,
  renderJSON,
  severityLabel,
  severityColor,
};
