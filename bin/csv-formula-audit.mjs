#!/usr/bin/env node
import fs from 'node:fs/promises';
import path from 'node:path';
import {
  CsvParseError,
  KeyColumnNotFoundError,
  auditCsvInputs,
  auditCsvText,
  getDemoInputs,
  normalizeDelimiterArg,
  sanitizeCsvInputs,
} from '../src/audit.mjs';

const USE_COLOR = !process.env.NO_COLOR && process.env.TERM !== 'dumb';
const C = USE_COLOR
  ? {
      reset: '\x1b[0m',
      bold: '\x1b[1m',
      dim: '\x1b[2m',
      red: '\x1b[31m',
      green: '\x1b[32m',
      yellow: '\x1b[33m',
      cyan: '\x1b[36m',
      magenta: '\x1b[35m',
    }
  : {
      reset: '',
      bold: '',
      dim: '',
      red: '',
      green: '',
      yellow: '',
      cyan: '',
      magenta: '',
    };

function printHelp() {
  console.log(`
csv-formula-audit v1.0.0 — Zero-dependency offline CSV/TSV formula-injection & hygiene auditor

Usage:
  csv-formula-audit <file1.csv> [file2.tsv ...] [options]
  csv-formula-audit --demo

Options:
  --key <column>            Detect exact & fuzzy duplicate keys in <column> (e.g. --key email)
  --fuzzy-threshold <num>   Fuzzy similarity threshold in (0.5, 1.0] (default: 0.85)
  --delimiter <char>        Override delimiter: ",", "\\t" (or "tab"), ";", or "|"
  --sanitize                Neutralize OWASP formula injections with leading ' and strip UTF-8 BOM
  --out <file>              Output path for clean RFC 4180 CSV (required with --sanitize)
  --json                    Emit machine-readable JSON audit report (great for CI pipelines)
  --demo                    Run built-in multi-file demo (formulas, BOM, schema drift, dates, dupes)
  --expect-fail             Invert exit code (1 -> 0, 0 -> 1) for CI demo verification
  -h, --help                Show this help text
  -v, --version             Show version

Exit Codes:
  0  CLEAN — No formula injections or hygiene errors found (or all issues fixed by --sanitize)
  1  FAIL  — Formula injections or spreadsheet hygiene issues detected
  2  ERROR — Invalid CLI usage, unreadable/binary file, malformed CSV, or missing --key column

Need to visually map schemas, merge .xlsx/.csv/.tsv, and resolve duplicates offline in your browser?
  SheetMerge:       https://sheetmerge.pages.dev
  ZeroUpload Suite: https://zeroupload-hub.pages.dev
`);
}

function takeValue(argv, idx, flagName) {
  const next = argv[idx + 1];
  if (next === undefined || next.startsWith('-')) {
    throw new Error(`${flagName} requires a value`);
  }
  return next;
}

function parseArgs(argv) {
  const opts = {
    files: [],
    key: null,
    fuzzyThreshold: 0.85,
    delimiter: undefined,
    sanitize: false,
    out: null,
    json: false,
    demo: false,
    expectFail: false,
    help: false,
    version: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') {
      opts.help = true;
    } else if (arg === '-v' || arg === '--version') {
      opts.version = true;
    } else if (arg === '--json') {
      opts.json = true;
    } else if (arg === '--demo') {
      opts.demo = true;
    } else if (arg === '--sanitize') {
      opts.sanitize = true;
    } else if (arg === '--expect-fail') {
      opts.expectFail = true;
    } else if (arg === '--key' || arg.startsWith('--key=')) {
      const val = arg.startsWith('--key=') ? arg.slice('--key='.length) : takeValue(argv, i++, '--key');
      if (!val.trim()) throw new Error('--key cannot be empty');
      opts.key = val.trim();
    } else if (arg === '--out' || arg.startsWith('--out=')) {
      const val = arg.startsWith('--out=') ? arg.slice('--out='.length) : takeValue(argv, i++, '--out');
      if (!val.trim()) throw new Error('--out cannot be empty');
      opts.out = val;
    } else if (arg === '--delimiter' || arg.startsWith('--delimiter=')) {
      const val = arg.startsWith('--delimiter=')
        ? arg.slice('--delimiter='.length)
        : takeValue(argv, i++, '--delimiter');
      opts.delimiter = normalizeDelimiterArg(val);
    } else if (arg === '--fuzzy-threshold' || arg.startsWith('--fuzzy-threshold=')) {
      const raw = arg.startsWith('--fuzzy-threshold=')
        ? arg.slice('--fuzzy-threshold='.length)
        : takeValue(argv, i++, '--fuzzy-threshold');
      const num = Number(raw);
      if (!Number.isFinite(num) || num <= 0.5 || num > 1.0) {
        throw new Error('--fuzzy-threshold must be a number in (0.5, 1.0]');
      }
      opts.fuzzyThreshold = num;
    } else if (arg === '--') {
      for (let j = i + 1; j < argv.length; j += 1) {
        opts.files.push(argv[j]);
      }
      break;
    } else if (arg.startsWith('-')) {
      throw new Error(`Unknown option: ${arg}`);
    } else {
      opts.files.push(arg);
    }
  }

  if (opts.sanitize && !opts.out) {
    throw new Error('--sanitize requires --out <file>');
  }
  if (opts.out && !opts.sanitize) {
    throw new Error('--out can only be used together with --sanitize');
  }

  return opts;
}

function formatSnippet(str, maxLen = 72) {
  const escaped = str.replace(/\t/g, '\\t').replace(/\r/g, '\\r').replace(/\n/g, '\\n');
  if (escaped.length <= maxLen) return escaped;
  return `${escaped.slice(0, maxLen - 3)}...`;
}

function severityColor(sev) {
  if (sev === 'critical') return C.red;
  if (sev === 'high') return C.yellow;
  return C.magenta;
}

function printHumanReport(report, isDemo) {
  const effectivePassed = report.sanitized ? report.sanitized.clean : report.passed;
  const verdict = effectivePassed
    ? `${C.green}${C.bold}PASS — CLEAN SPREADSHEET AUDIT (0 ISSUES)${C.reset}`
    : `${C.red}${C.bold}FAIL — ${report.summary.totalIssues} SECURITY / HYGIENE ISSUE(S) DETECTED${C.reset}`;

  console.log('');
  console.log(
    `${C.bold}csv-formula-audit${C.reset}${isDemo ? ' (built-in multi-file security & hygiene demo)' : ''}`,
  );
  console.log(
    `${C.dim}Files: ${report.summary.filesAudited} | Rows: ${report.summary.totalRows} | Issues: ${report.summary.totalIssues}${C.reset}`,
  );
  for (const f of report.files) {
    console.log(
      `${C.dim}  • ${f.fileName} (${f.rowCount} rows, ${f.headerCount} cols, delim="${f.delimiter}", BOM=${f.bomDetected ? 'YES' : 'no'}, sha256=${f.sha256.slice(0, 16)}…)${C.reset}`,
    );
  }
  console.log(`Verdict: ${verdict}`);
  console.log('');

  const { findings } = report;

  if (findings.formulaInjections.length > 0) {
    console.log(
      `${C.red}${C.bold}OWASP Formula Injection Payloads (${findings.formulaInjections.length}):${C.reset}`,
    );
    for (const f of findings.formulaInjections) {
      const loc = f.isHeader
        ? `Header col #${f.columnIndex + 1} (line ${f.csvLine})`
        : `Row #${f.rowNumber} (line ${f.csvLine}) col "${f.column}"`;
      const col = severityColor(f.severity);
      console.log(
        `  ✗ [${col}${f.severity.toUpperCase()}${C.reset}] ${f.file} | ${loc} | trigger ${f.trigger} (${f.category})`,
      );
      console.log(`    Value:     ${formatSnippet(f.raw)}`);
      console.log(`    Reason:    ${f.reason}`);
      console.log(`    Neutral:   ${C.green}${formatSnippet(f.sanitized)}${C.reset}`);
    }
    console.log('');
  }

  if (findings.bomFiles.length > 0) {
    console.log(`${C.yellow}${C.bold}UTF-8 BOM Detected (${findings.bomFiles.length}):${C.reset}`);
    for (const b of findings.bomFiles) {
      console.log(`  ! ${b.file} — ${b.message}`);
    }
    console.log('');
  }

  if (findings.schemaDrift.length > 0) {
    console.log(
      `${C.yellow}${C.bold}Schema Header Drift (${findings.schemaDrift.length} file(s) differ from baseline):${C.reset}`,
    );
    for (const d of findings.schemaDrift) {
      console.log(`  ! ${d.file} vs baseline ${d.baselineFile}`);
      if (d.missingColumns.length > 0) {
        console.log(`    Missing columns: ${d.missingColumns.join(', ')}`);
      }
      if (d.extraColumns.length > 0) {
        console.log(`    Extra columns:   ${d.extraColumns.join(', ')}`);
      }
      if (d.casingOrFormatDrift.length > 0) {
        const pairs = d.casingOrFormatDrift.map((p) => `"${p.baseline}" -> "${p.actual}"`).join(', ');
        console.log(`    Casing/format:   ${pairs}`);
      }
      if (d.likelyRenames.length > 0) {
        const pairs = d.likelyRenames
          .map((p) => `"${p.baseline}" -> "${p.actual}" (${Math.round(p.confidence * 100)}%)`)
          .join(', ');
        console.log(`    Likely renames:  ${pairs}`);
      }
      if (d.reorderedOnly) {
        console.log(`    Column order differs from baseline`);
      }
    }
    console.log('');
  }

  if (findings.headerIssues.length > 0 || findings.raggedRows.length > 0) {
    const count = findings.headerIssues.length + findings.raggedRows.length;
    console.log(`${C.yellow}${C.bold}Structural CSV Issues (${count}):${C.reset}`);
    for (const h of findings.headerIssues) {
      console.log(`  ! ${h.file} (line ${h.csvLine}) — ${h.message}`);
    }
    for (const r of findings.raggedRows) {
      console.log(`  ! ${r.file} — ${r.message}`);
    }
    console.log('');
  }

  if (findings.mixedDateFormats.length > 0) {
    console.log(
      `${C.yellow}${C.bold}Mixed Date Formats (${findings.mixedDateFormats.length} column(s)):${C.reset}`,
    );
    for (const m of findings.mixedDateFormats) {
      const fmtSummary = Object.entries(m.formats)
        .map(([fmt, cnt]) => `${fmt} (${cnt})`)
        .join(', ');
      console.log(`  ! Column "${m.column}" mixes: ${fmtSummary}`);
      for (const ex of m.examples) {
        console.log(
          `    e.g. ${ex.format}: "${ex.value}" (${ex.file}, row #${ex.rowNumber}, line ${ex.csvLine})`,
        );
      }
    }
    console.log('');
  }

  const { duplicates } = findings;
  if (duplicates.keyColumn) {
    if (duplicates.missingKeyFiles.length > 0) {
      console.log(
        `${C.dim}Note: Key column "${duplicates.keyColumn}" absent in: ${duplicates.missingKeyFiles.join(', ')}${C.reset}`,
      );
      console.log('');
    }
    if (duplicates.exactDuplicates.length > 0) {
      console.log(
        `${C.yellow}${C.bold}Exact Duplicate Keys on "${duplicates.keyColumn}" (${duplicates.exactDuplicates.length}):${C.reset}`,
      );
      for (const dup of duplicates.exactDuplicates) {
        const locs = dup.occurrences
          .map((o) => `${o.file}:row#${o.rowNumber} ("${o.value}")`)
          .join(', ');
        console.log(`  ! "${dup.key}" ×${dup.count} -> ${locs}`);
      }
      console.log('');
    }
    if (duplicates.fuzzyDuplicates.length > 0) {
      console.log(
        `${C.yellow}${C.bold}Fuzzy Duplicate Keys on "${duplicates.keyColumn}" (${duplicates.fuzzyDuplicates.length} cluster(s)):${C.reset}`,
      );
      for (const cluster of duplicates.fuzzyDuplicates) {
        console.log(
          `  ~ [${cluster.reason}, sim=${cluster.similarity}] ${cluster.keys.join('  <->  ')}`,
        );
        const locs = cluster.occurrences
          .map((o) => `${o.file}:row#${o.rowNumber} ("${o.value}")`)
          .join(', ');
        console.log(`    Occurrences: ${locs}`);
      }
      console.log('');
    }
  }

  if (report.sanitized) {
    console.log(`${C.green}${C.bold}Sanitized RFC 4180 Output Written:${C.reset}`);
    console.log(`  Output file:       ${report.sanitized.outputPath}`);
    console.log(`  Cells neutralized: ${report.sanitized.cellsNeutralized}`);
    console.log(`  BOMs stripped:     ${report.sanitized.bomStrippedCount}`);
    console.log(`  Rows written:      ${report.sanitized.rowCount}`);
    console.log(`  Remaining issues:  ${report.sanitized.remainingIssues}`);
    console.log('');
  }

  if (!effectivePassed) {
    console.log(
      `${C.cyan}Tip:${C.reset} Need to visually map drifted schemas, resolve fuzzy duplicates, normalize dates, and export clean .xlsx/.csv offline?`,
    );
    console.log(
      `     Try SheetMerge (100% browser-local): https://sheetmerge.pages.dev | Suite: https://zeroupload-hub.pages.dev`,
    );
    console.log('');
  }
}

async function loadInputFiles(filePaths) {
  const inputs = [];
  for (const rawPath of filePaths) {
    const resolved = path.resolve(rawPath);
    let stat;
    try {
      stat = await fs.stat(resolved);
    } catch (err) {
      throw new Error(`Cannot access "${rawPath}": ${err.message}`);
    }
    if (!stat.isFile()) {
      throw new Error(`"${rawPath}" is not a regular file`);
    }
    const rawBuffer = await fs.readFile(resolved);
    const text = rawBuffer.toString('utf8');
    inputs.push({
      fileName: rawPath,
      text,
      rawBuffer,
    });
  }
  return inputs;
}

async function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`Error: ${err.message}`);
    printHelp();
    process.exit(2);
  }

  if (opts.help) {
    printHelp();
    process.exit(0);
  }
  if (opts.version) {
    console.log('1.0.0');
    process.exit(0);
  }

  let inputs;
  let effectiveKey = opts.key;
  if (opts.demo) {
    inputs = getDemoInputs();
    if (!effectiveKey) effectiveKey = 'email';
  } else {
    if (opts.files.length === 0) {
      console.error('Error: Provide at least one CSV/TSV file path or run with --demo');
      printHelp();
      process.exit(2);
    }
    try {
      inputs = await loadInputFiles(opts.files);
    } catch (err) {
      console.error(`Error: ${err.message}`);
      process.exit(2);
    }
  }

  let report;
  try {
    report = auditCsvInputs(inputs, {
      key: effectiveKey,
      fuzzyThreshold: opts.fuzzyThreshold,
      delimiter: opts.delimiter,
    });
  } catch (err) {
    if (err instanceof CsvParseError || err instanceof KeyColumnNotFoundError) {
      console.error(`Error: ${err.message}`);
      process.exit(2);
    }
    throw err;
  }

  let finalPassed = report.passed;

  if (opts.sanitize) {
    const sanitized = sanitizeCsvInputs(inputs, { delimiter: opts.delimiter });
    const resolvedOut = path.resolve(opts.out);
    try {
      await fs.mkdir(path.dirname(resolvedOut), { recursive: true });
      await fs.writeFile(resolvedOut, sanitized.csv, 'utf8');
    } catch (err) {
      console.error(`Error writing sanitized file "${opts.out}": ${err.message}`);
      process.exit(2);
    }

    const verifyReport = auditCsvText(sanitized.csv, {
      fileName: opts.out,
      key: effectiveKey,
      fuzzyThreshold: opts.fuzzyThreshold,
      delimiter: ',',
    });

    report.sanitized = {
      outputPath: opts.out,
      cellsNeutralized: sanitized.cellsNeutralized,
      bomStrippedCount: sanitized.bomStrippedCount,
      rowCount: sanitized.rowCount,
      remainingIssues: verifyReport.summary.totalIssues,
      clean: verifyReport.passed,
    };
    finalPassed = verifyReport.passed;
  }

  if (opts.json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    printHumanReport(report, opts.demo);
  }

  if (opts.expectFail) {
    process.exit(finalPassed ? 1 : 0);
  }
  process.exit(finalPassed ? 0 : 1);
}

main().catch((err) => {
  console.error(`Fatal error: ${err?.message ?? err}`);
  process.exit(2);
});
