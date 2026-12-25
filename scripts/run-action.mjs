#!/usr/bin/env node
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  CsvParseError,
  KeyColumnNotFoundError,
  auditCsvInputs,
} from '../src/audit.mjs';

const IGNORED_DIRS = new Set([
  '.git',
  '.hg',
  '.svn',
  '.github',
  'node_modules',
  '.venv',
  'venv',
  '__pycache__',
  '.cache',
  '.next',
  '.nuxt',
  '.svelte-kit',
  '.turbo',
  '.wrangler',
  'coverage',
]);

const SUPPORTED_EXTENSIONS = new Set(['.csv', '.tsv']);
const MAX_SUMMARY_FILES = 30;
const MAX_SUMMARY_FINDINGS = 50;
const MAX_ANNOTATIONS = 10;

export function parseBoolean(raw, defaultValue, inputName) {
  if (raw === undefined || raw === null || String(raw).trim() === '') {
    return defaultValue;
  }
  const normalized = String(raw).trim().toLowerCase();
  if (normalized === 'true' || normalized === '1' || normalized === 'yes') return true;
  if (normalized === 'false' || normalized === '0' || normalized === 'no') return false;
  throw new Error(
    `Invalid boolean value for "${inputName}": ${JSON.stringify(raw)}. Expected "true" or "false".`,
  );
}

export function parseActionConfig(env = process.env) {
  const rawPath = env.INPUT_PATH !== undefined ? String(env.INPUT_PATH).trim() : '';
  const dedupeKey = env.INPUT_DEDUPE_KEY !== undefined ? String(env.INPUT_DEDUPE_KEY).trim() : '';

  return {
    pathInput: rawPath || '.',
    dedupeKey: dedupeKey || null,
    failOnIssues: parseBoolean(env.INPUT_FAIL_ON_ISSUES, true, 'fail-on-issues'),
    writeSummary: parseBoolean(env.INPUT_WRITE_SUMMARY, true, 'write-summary'),
    githubOutput: env.GITHUB_OUTPUT ? String(env.GITHUB_OUTPUT) : null,
    githubStepSummary: env.GITHUB_STEP_SUMMARY ? String(env.GITHUB_STEP_SUMMARY) : null,
    githubActions: String(env.GITHUB_ACTIONS ?? '').toLowerCase() === 'true',
  };
}

function toPosixPath(p) {
  return p.split(path.sep).join('/');
}

async function pathExists(p) {
  try {
    await fs.access(p);
    return true;
  } catch {
    return false;
  }
}

export async function parsePathTargets(rawPath, cwd = process.cwd()) {
  const lines = String(rawPath ?? '.')
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);

  if (lines.length === 0) return ['.'];

  const targets = [];
  for (const line of lines) {
    if (line.includes(',')) {
      const exactAbs = path.resolve(cwd, line);
      if (await pathExists(exactAbs)) {
        targets.push(line);
      } else {
        const parts = line
          .split(',')
          .map((part) => part.trim())
          .filter(Boolean);
        targets.push(...parts);
      }
    } else {
      targets.push(line);
    }
  }
  return targets;
}

async function walkDirectory(dirPath, collected) {
  const entries = await fs.readdir(dirPath, { withFileTypes: true });
  entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));

  for (const entry of entries) {
    if (entry.isSymbolicLink()) continue;
    const fullPath = path.join(dirPath, entry.name);
    if (entry.isDirectory()) {
      if (IGNORED_DIRS.has(entry.name)) continue;
      await walkDirectory(fullPath, collected);
    } else if (entry.isFile()) {
      const ext = path.extname(entry.name).toLowerCase();
      if (SUPPORTED_EXTENSIONS.has(ext)) {
        collected.push(fullPath);
      }
    }
  }
}

function computeDisplayName(absPath, cwd, targetRoot) {
  const relToCwd = path.relative(cwd, absPath);
  if (relToCwd && !relToCwd.startsWith('..') && !path.isAbsolute(relToCwd)) {
    return toPosixPath(relToCwd);
  }
  if (targetRoot) {
    const relToRoot = path.relative(targetRoot, absPath);
    if (relToRoot && !relToRoot.startsWith('..') && !path.isAbsolute(relToRoot)) {
      return toPosixPath(relToRoot);
    }
  }
  return toPosixPath(path.basename(absPath));
}

export async function discoverCsvFiles(rawPath, cwd = process.cwd()) {
  const targets = await parsePathTargets(rawPath, cwd);
  const discoveredByAbs = new Map();

  for (const target of targets) {
    const absTarget = path.resolve(cwd, target);
    let stat;
    try {
      stat = await fs.stat(absTarget);
    } catch (err) {
      throw new Error(`Path not found or unreadable: "${target}" (${err.code ?? err.message})`);
    }

    if (stat.isFile()) {
      if (!discoveredByAbs.has(absTarget)) {
        discoveredByAbs.set(absTarget, {
          absPath: absTarget,
          displayName: computeDisplayName(absTarget, cwd, null),
        });
      }
    } else if (stat.isDirectory()) {
      const found = [];
      await walkDirectory(absTarget, found);
      for (const filePath of found) {
        if (!discoveredByAbs.has(filePath)) {
          discoveredByAbs.set(filePath, {
            absPath: filePath,
            displayName: computeDisplayName(filePath, cwd, absTarget),
          });
        }
      }
    } else {
      throw new Error(`Unsupported file type at path "${target}"`);
    }
  }

  const list = [...discoveredByAbs.values()];

  // Ensure display names are unique when files come from different roots outside cwd
  const nameCounts = new Map();
  for (const item of list) {
    nameCounts.set(item.displayName, (nameCounts.get(item.displayName) ?? 0) + 1);
  }
  for (const item of list) {
    if ((nameCounts.get(item.displayName) ?? 0) > 1) {
      item.displayName = toPosixPath(item.absPath);
    }
  }

  list.sort((a, b) => (a.displayName < b.displayName ? -1 : a.displayName > b.displayName ? 1 : 0));
  return list;
}

export function escapeMarkdownText(value, maxLen = 120) {
  const normalized = String(value ?? '')
    .replace(/\t/g, '\\t')
    .replace(/\r/g, '\\r')
    .replace(/\n/g, '\\n');
  const clipped =
    normalized.length <= maxLen ? normalized : `${normalized.slice(0, maxLen - 3)}...`;
  return clipped
    .replace(/\\/g, '\\\\')
    .replace(/\|/g, '\\|')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

export function formatMarkdownCodeCell(value, maxLen = 64) {
  const normalized = String(value ?? '')
    .replace(/\t/g, '\\t')
    .replace(/\r/g, '\\r')
    .replace(/\n/g, '\\n');
  const clipped =
    normalized.length <= maxLen ? normalized : `${normalized.slice(0, maxLen - 3)}...`;
  // Escape pipe so GFM tables never split inside inline code spans (e.g. DDE =cmd|...)
  const tableSafe = clipped.replace(/\|/g, '\\|');
  const longestRun = (tableSafe.match(/`+/g) || []).reduce((m, s) => Math.max(m, s.length), 0);
  const fence = '`'.repeat(longestRun + 1);
  const needsPadding =
    tableSafe.startsWith('`') ||
    tableSafe.endsWith('`') ||
    tableSafe.startsWith(' ') ||
    tableSafe.endsWith(' ');
  return needsPadding ? `${fence} ${tableSafe} ${fence}` : `${fence}${tableSafe}${fence}`;
}

function escapeAnnotationData(value) {
  return String(value ?? '')
    .replace(/%/g, '%25')
    .replace(/\r/g, '%0D')
    .replace(/\n/g, '%0A');
}

function escapeAnnotationProp(value) {
  return escapeAnnotationData(value).replace(/:/g, '%3A').replace(/,/g, '%2C');
}

export function formatAnnotation(level, message, props = {}) {
  const propPairs = Object.entries(props)
    .filter(([, v]) => v !== undefined && v !== null && v !== '')
    .map(([k, v]) => `${k}=${escapeAnnotationProp(v)}`);
  const header = propPairs.length > 0 ? `::${level} ${propPairs.join(',')}::` : `::${level}::`;
  return `${header}${escapeAnnotationData(message)}`;
}

export function formatStepSummary(report, config, errorMessage = null) {
  const lines = [];

  if (errorMessage) {
    lines.push('## CSV Formula Injection Audit — ERROR', '');
    lines.push('| Metric | Value |');
    lines.push('| :--- | :--- |');
    lines.push('| Status | `fail` |');
    lines.push(`| Target Path | ${formatMarkdownCodeCell(config.pathInput, 80)} |`);
    lines.push(`| Error | ${escapeMarkdownText(errorMessage, 240)} |`);
    lines.push('');
    return `${lines.join('\n')}\n`;
  }

  const { summary, findings, files } = report;
  const statusLabel = report.passed ? 'PASS' : 'FAIL';
  const statusBadge = report.passed ? 'PASS' : `FAIL (${summary.totalIssues} issue${summary.totalIssues === 1 ? '' : 's'})`;
  const structuralCount = summary.headerIssueCount + summary.raggedRowCount;

  lines.push(`## CSV Formula Injection Audit — ${statusLabel}`, '');
  lines.push('| Metric | Value |');
  lines.push('| :--- | ---: |');
  lines.push(`| Verdict | **${statusBadge}** |`);
  lines.push(`| Target Path | ${formatMarkdownCodeCell(config.pathInput, 80)} |`);
  if (config.dedupeKey) {
    lines.push(`| Dedupe Key | ${formatMarkdownCodeCell(config.dedupeKey, 64)} |`);
  }
  lines.push(`| Files Scanned | ${summary.filesAudited} |`);
  lines.push(`| Rows Audited | ${summary.totalRows} |`);
  lines.push(`| OWASP Formula Injections | ${summary.formulaInjectionCount} |`);
  lines.push(`| Total Issues | ${summary.totalIssues} |`);
  lines.push(`| UTF-8 BOM Files | ${summary.bomFileCount} |`);
  lines.push(`| Schema Header Drift | ${summary.schemaDriftCount} |`);
  lines.push(`| Structural CSV Issues | ${structuralCount} |`);
  lines.push(`| Mixed Date Columns | ${summary.mixedDateColumnCount} |`);
  if (config.dedupeKey) {
    lines.push(
      `| Exact / Fuzzy Duplicates | ${summary.exactDuplicateCount} / ${summary.fuzzyDuplicateCount} |`,
    );
  }
  lines.push('');

  if (summary.filesAudited === 0) {
    lines.push(
      `No \`.csv\` or \`.tsv\` files were found under ${formatMarkdownCodeCell(config.pathInput, 80)}.`,
      '',
    );
    return `${lines.join('\n')}\n`;
  }

  if (!report.passed && !config.failOnIssues) {
    lines.push(
      '> **Note:** `fail-on-issues` is set to `false`, so this workflow step succeeded despite detected issues.',
      '',
    );
  }

  // Per-file inventory table
  lines.push('### Files Audited', '');
  lines.push('| File | Rows | Columns | Delimiter | UTF-8 BOM | SHA-256 |');
  lines.push('| :--- | ---: | ---: | :---: | :---: | :--- |');
  for (const f of files.slice(0, MAX_SUMMARY_FILES)) {
    lines.push(
      `| ${formatMarkdownCodeCell(f.fileName, 64)} | ${f.rowCount} | ${f.headerCount} | ${formatMarkdownCodeCell(f.delimiter, 8)} | ${f.bomDetected ? 'YES' : 'no'} | \`${f.sha256.slice(0, 12)}\` |`,
    );
  }
  if (files.length > MAX_SUMMARY_FILES) {
    lines.push(
      '',
      `_Showing ${MAX_SUMMARY_FILES} of ${files.length} files._`,
    );
  }
  lines.push('');

  // Formula injection details
  if (findings.formulaInjections.length > 0) {
    lines.push(`### OWASP Formula Injection Findings (${findings.formulaInjections.length})`, '');
    lines.push('| Severity | File | Location | Trigger | Category | Payload | Neutralized |');
    lines.push('| :---: | :--- | :--- | :---: | :--- | :--- | :--- |');
    for (const item of findings.formulaInjections.slice(0, MAX_SUMMARY_FINDINGS)) {
      const location = item.isHeader
        ? `Header col #${item.columnIndex + 1} (line ${item.csvLine})`
        : `Row #${item.rowNumber} col "${item.column}" (line ${item.csvLine})`;
      lines.push(
        `| **${item.severity.toUpperCase()}** | ${formatMarkdownCodeCell(item.file, 48)} | ${escapeMarkdownText(location, 64)} | ${formatMarkdownCodeCell(item.trigger, 8)} | ${formatMarkdownCodeCell(item.category, 24)} | ${formatMarkdownCodeCell(item.raw, 48)} | ${formatMarkdownCodeCell(item.sanitized, 48)} |`,
      );
    }
    if (findings.formulaInjections.length > MAX_SUMMARY_FINDINGS) {
      lines.push(
        '',
        `_Showing ${MAX_SUMMARY_FINDINGS} of ${findings.formulaInjections.length} formula injection findings._`,
      );
    }
    lines.push('');
  }

  // Hygiene summary bullets
  const hygieneNotes = [];
  for (const b of findings.bomFiles) {
    hygieneNotes.push(`- **UTF-8 BOM:** ${formatMarkdownCodeCell(b.file, 64)} — ${escapeMarkdownText(b.message)}`);
  }
  for (const d of findings.schemaDrift) {
    const parts = [];
    if (d.missingColumns.length) parts.push(`missing: ${d.missingColumns.join(', ')}`);
    if (d.extraColumns.length) parts.push(`extra: ${d.extraColumns.join(', ')}`);
    if (d.casingOrFormatDrift.length) {
      parts.push(
        `casing: ${d.casingOrFormatDrift.map((p) => `${p.baseline} -> ${p.actual}`).join(', ')}`,
      );
    }
    if (d.reorderedOnly) parts.push('column order differs');
    hygieneNotes.push(
      `- **Schema Drift:** ${formatMarkdownCodeCell(d.file, 48)} vs ${formatMarkdownCodeCell(d.baselineFile, 48)} (${escapeMarkdownText(parts.join('; '), 120)})`,
    );
  }
  for (const h of findings.headerIssues) {
    hygieneNotes.push(`- **Header Issue:** ${formatMarkdownCodeCell(h.file, 48)} (line ${h.csvLine}) — ${escapeMarkdownText(h.message)}`);
  }
  for (const r of findings.raggedRows.slice(0, 10)) {
    hygieneNotes.push(`- **Ragged Row:** ${formatMarkdownCodeCell(r.file, 48)} — ${escapeMarkdownText(r.message)}`);
  }
  if (findings.raggedRows.length > 10) {
    hygieneNotes.push(`- _...and ${findings.raggedRows.length - 10} more ragged row(s)._`);
  }
  for (const m of findings.mixedDateFormats) {
    const fmts = Object.entries(m.formats)
      .map(([k, v]) => `${k} (${v})`)
      .join(', ');
    hygieneNotes.push(
      `- **Mixed Date Formats:** column ${formatMarkdownCodeCell(m.column, 40)} mixes ${escapeMarkdownText(fmts, 120)}`,
    );
  }
  for (const dup of findings.duplicates.exactDuplicates.slice(0, 10)) {
    hygieneNotes.push(
      `- **Exact Duplicate (${escapeMarkdownText(findings.duplicates.keyColumn, 32)}):** ${formatMarkdownCodeCell(dup.key, 48)} ×${dup.count}`,
    );
  }
  for (const fuzzy of findings.duplicates.fuzzyDuplicates.slice(0, 10)) {
    hygieneNotes.push(
      `- **Fuzzy Duplicate (${escapeMarkdownText(findings.duplicates.keyColumn, 32)}):** ${fuzzy.keys.map((k) => formatMarkdownCodeCell(k, 36)).join(' ↔ ')} (${escapeMarkdownText(fuzzy.reason, 32)}, sim=${fuzzy.similarity})`,
    );
  }

  if (hygieneNotes.length > 0) {
    lines.push('### Spreadsheet Hygiene Findings', '', ...hygieneNotes, '');
  }

  lines.push(
    '---',
    '_Audited offline by [csv-formula-audit](https://github.com/CHInatsuShita/csv-formula-audit) · Need visual multi-file `.xlsx`/`.csv`/`.tsv` schema mapping and offline cleanup? Try [SheetMerge](https://sheetmerge.pages.dev) ([ZeroUpload Studio](https://zeroupload-hub.pages.dev))._',
    '',
  );

  return `${lines.join('\n')}\n`;
}

export async function writeGithubOutputs(outputs, outputFile) {
  if (!outputFile) return;
  const payload = [
    `formula-injections=${outputs.formulaInjections}`,
    `issues-found=${outputs.issuesFound}`,
    `files-scanned=${outputs.filesScanned}`,
    `status=${outputs.status}`,
  ].join('\n');
  await fs.appendFile(outputFile, `${payload}\n`, 'utf8');
}

export async function writeStepSummaryFile(markdown, summaryFile) {
  if (!summaryFile) return;
  await fs.appendFile(summaryFile, markdown, 'utf8');
}

function createEmptyReport() {
  return {
    tool: 'csv-formula-audit',
    version: '1.0.0',
    passed: true,
    files: [],
    summary: {
      filesAudited: 0,
      totalRows: 0,
      formulaInjectionCount: 0,
      bomFileCount: 0,
      schemaDriftCount: 0,
      headerIssueCount: 0,
      raggedRowCount: 0,
      mixedDateColumnCount: 0,
      exactDuplicateCount: 0,
      fuzzyDuplicateCount: 0,
      totalIssues: 0,
    },
    findings: {
      formulaInjections: [],
      bomFiles: [],
      schemaDrift: [],
      headerIssues: [],
      raggedRows: [],
      mixedDateFormats: [],
      duplicates: {
        keyColumn: null,
        missingKeyFiles: [],
        exactDuplicates: [],
        fuzzyDuplicates: [],
      },
    },
  };
}

export async function runAction(options = {}) {
  const env = options.env ?? process.env;
  const cwd = options.cwd ?? process.cwd();
  const log = options.log ?? ((msg) => console.log(msg));
  const errLog = options.errLog ?? ((msg) => console.error(msg));

  let config;
  try {
    config = parseActionConfig(env);
  } catch (err) {
    errLog(`Error: ${err.message}`);
    const fallbackOutput = env.GITHUB_OUTPUT ? String(env.GITHUB_OUTPUT) : null;
    await writeGithubOutputs(
      { formulaInjections: 0, issuesFound: 0, filesScanned: 0, status: 'fail' },
      fallbackOutput,
    );
    return {
      exitCode: 1,
      outputs: { formulaInjections: 0, issuesFound: 0, filesScanned: 0, status: 'fail' },
      error: err.message,
    };
  }

  let discoveredFiles;
  try {
    discoveredFiles = await discoverCsvFiles(config.pathInput, cwd);
  } catch (err) {
    const outputs = { formulaInjections: 0, issuesFound: 0, filesScanned: 0, status: 'fail' };
    await writeGithubOutputs(outputs, config.githubOutput);
    if (config.writeSummary && config.githubStepSummary) {
      await writeStepSummaryFile(formatStepSummary(null, config, err.message), config.githubStepSummary);
    }
    if (config.githubActions) {
      log(formatAnnotation('error', err.message, { title: 'CSV Formula Injection Audit' }));
    } else {
      errLog(`Error: ${err.message}`);
    }
    return { exitCode: 1, outputs, error: err.message };
  }

  if (discoveredFiles.length === 0) {
    const emptyReport = createEmptyReport();
    const outputs = { formulaInjections: 0, issuesFound: 0, filesScanned: 0, status: 'pass' };
    await writeGithubOutputs(outputs, config.githubOutput);
    if (config.writeSummary && config.githubStepSummary) {
      await writeStepSummaryFile(formatStepSummary(emptyReport, config), config.githubStepSummary);
    }
    log(`csv-formula-audit: PASS — No .csv or .tsv files found under "${config.pathInput}".`);
    return { exitCode: 0, outputs, report: emptyReport };
  }

  let inputs;
  try {
    inputs = await Promise.all(
      discoveredFiles.map(async (item) => {
        const rawBuffer = await fs.readFile(item.absPath);
        return {
          fileName: item.displayName,
          text: rawBuffer.toString('utf8'),
          rawBuffer,
        };
      }),
    );
  } catch (err) {
    const outputs = { formulaInjections: 0, issuesFound: 0, filesScanned: 0, status: 'fail' };
    await writeGithubOutputs(outputs, config.githubOutput);
    if (config.writeSummary && config.githubStepSummary) {
      await writeStepSummaryFile(formatStepSummary(null, config, err.message), config.githubStepSummary);
    }
    if (config.githubActions) {
      log(formatAnnotation('error', err.message, { title: 'CSV Formula Injection Audit' }));
    } else {
      errLog(`Error: ${err.message}`);
    }
    return { exitCode: 1, outputs, error: err.message };
  }

  let report;
  try {
    report = auditCsvInputs(inputs, {
      key: config.dedupeKey,
    });
  } catch (err) {
    const message =
      err instanceof CsvParseError || err instanceof KeyColumnNotFoundError
        ? err.message
        : `Unexpected audit failure: ${err?.message ?? err}`;
    const outputs = {
      formulaInjections: 0,
      issuesFound: 0,
      filesScanned: inputs.length,
      status: 'fail',
    };
    await writeGithubOutputs(outputs, config.githubOutput);
    if (config.writeSummary && config.githubStepSummary) {
      await writeStepSummaryFile(formatStepSummary(null, config, message), config.githubStepSummary);
    }
    if (config.githubActions) {
      log(formatAnnotation('error', message, { title: 'CSV Formula Injection Audit' }));
    } else {
      errLog(`Error: ${message}`);
    }
    return { exitCode: 1, outputs, error: message };
  }

  const outputs = {
    formulaInjections: report.summary.formulaInjectionCount,
    issuesFound: report.summary.totalIssues,
    filesScanned: report.summary.filesAudited,
    status: report.passed ? 'pass' : 'fail',
  };

  await writeGithubOutputs(outputs, config.githubOutput);

  if (config.writeSummary && config.githubStepSummary) {
    const summaryMd = formatStepSummary(report, config);
    await writeStepSummaryFile(summaryMd, config.githubStepSummary);
  }

  log(
    `csv-formula-audit: ${outputs.status.toUpperCase()} — files=${outputs.filesScanned}, rows=${report.summary.totalRows}, formula-injections=${outputs.formulaInjections}, issues-found=${outputs.issuesFound}`,
  );

  for (const f of report.files) {
    log(
      `  • ${f.fileName} (${f.rowCount} rows, ${f.headerCount} cols, delim="${f.delimiter}", BOM=${f.bomDetected ? 'YES' : 'no'})`,
    );
  }

  if (config.githubActions && !report.passed) {
    const level = config.failOnIssues ? 'error' : 'warning';
    let emitted = 0;
    for (const item of report.findings.formulaInjections) {
      if (emitted >= MAX_ANNOTATIONS) break;
      const loc = item.isHeader
        ? `Header col #${item.columnIndex + 1}`
        : `Row #${item.rowNumber} col "${item.column}"`;
      log(
        formatAnnotation(
          level,
          `${loc}: ${item.reason} (trigger: ${item.trigger}, category: ${item.category})`,
          {
            file: item.file,
            line: item.csvLine,
            title: `CSV Formula Injection (${item.severity.toUpperCase()})`,
          },
        ),
      );
      emitted += 1;
    }
  } else if (!report.passed) {
    for (const item of report.findings.formulaInjections) {
      const loc = item.isHeader
        ? `Header col #${item.columnIndex + 1} (line ${item.csvLine})`
        : `Row #${item.rowNumber} col "${item.column}" (line ${item.csvLine})`;
      log(`  ✗ [${item.severity.toUpperCase()}] ${item.file} | ${loc} | ${item.reason}`);
    }
  }

  const exitCode = !report.passed && config.failOnIssues ? 1 : 0;
  return { exitCode, outputs, report };
}

const isDirectExecution =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isDirectExecution) {
  runAction()
    .then(({ exitCode }) => {
      process.exit(exitCode);
    })
    .catch((err) => {
      console.error(`Fatal action error: ${err?.message ?? err}`);
      process.exit(1);
    });
}
