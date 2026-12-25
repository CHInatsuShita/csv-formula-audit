import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import {
  discoverCsvFiles,
  escapeMarkdownText,
  formatAnnotation,
  formatMarkdownCodeCell,
  formatStepSummary,
  parseActionConfig,
  parseBoolean,
} from '../scripts/run-action.mjs';

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const ACTION_YML_PATH = path.join(REPO_ROOT, 'action.yml');
const RUN_ACTION_PATH = path.join(REPO_ROOT, 'scripts/run-action.mjs');

function parseKeyValueFile(text) {
  const result = {};
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim()) continue;
    const eq = line.indexOf('=');
    assert.ok(eq > 0, `Expected key=value line in GITHUB_OUTPUT, got: ${line}`);
    result[line.slice(0, eq)] = line.slice(eq + 1);
  }
  return result;
}

async function execActionScript(envOverrides, cwd = REPO_ROOT) {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'csv-formula-audit-action-'));
  const outputFile = path.join(tmpDir, 'github_output.txt');
  const summaryFile = path.join(tmpDir, 'github_summary.md');
  await fs.writeFile(outputFile, '', 'utf8');
  await fs.writeFile(summaryFile, '', 'utf8');

  const env = {
    ...process.env,
    GITHUB_OUTPUT: outputFile,
    GITHUB_STEP_SUMMARY: summaryFile,
    GITHUB_ACTIONS: 'false',
    ...envOverrides,
  };

  let code = 0;
  let stdout = '';
  let stderr = '';
  try {
    const res = await execFileAsync(process.execPath, [RUN_ACTION_PATH], { cwd, env });
    stdout = res.stdout;
    stderr = res.stderr;
  } catch (err) {
    code = typeof err.code === 'number' ? err.code : 1;
    stdout = err.stdout ?? '';
    stderr = err.stderr ?? '';
  }

  const rawOutput = await fs.readFile(outputFile, 'utf8');
  const summary = await fs.readFile(summaryFile, 'utf8');
  await fs.rm(tmpDir, { recursive: true, force: true });

  return {
    code,
    stdout,
    stderr,
    outputs: parseKeyValueFile(rawOutput),
    summary,
  };
}

describe('action.yml Marketplace metadata & executable runner contract', () => {
  it('defines valid Marketplace metadata, <=125-char description, branding, inputs, outputs, and safe composite env bindings', async () => {
    const yml = await fs.readFile(ACTION_YML_PATH, 'utf8');

    assert.match(yml, /^name:\s*'CSV Formula Injection Audit'/m);
    assert.match(yml, /^author:\s*'CHInatsuShita'/m);

    const descMatch = yml.match(/^description:\s*'([^']+)'/m);
    assert.ok(descMatch, 'action.yml must define a single-quoted description');
    assert.ok(
      descMatch[1].length > 20 && descMatch[1].length <= 125,
      `description length must be <= 125 chars, got ${descMatch[1].length}`,
    );

    assert.match(yml, /branding:\s*\n\s+icon:\s*'table'\s*\n\s+color:\s*'purple'/m);
    assert.match(yml, /using:\s*'composite'/);

    // Required inputs & defaults
    assert.match(yml, /\n  path:\n[\s\S]*?default:\s*'\.'/);
    assert.match(yml, /\n  dedupe-key:\n[\s\S]*?default:\s*''/);
    assert.match(yml, /\n  fail-on-issues:\n[\s\S]*?default:\s*'true'/);
    assert.match(yml, /\n  write-summary:\n[\s\S]*?default:\s*'true'/);

    // Required outputs
    for (const outName of ['formula-injections', 'issues-found', 'files-scanned', 'status']) {
      assert.match(
        yml,
        new RegExp(`\\n  ${outName}:\\n[\\s\\S]*?steps\\.audit\\.outputs\\.${outName}`),
        `action.yml must expose output "${outName}"`,
      );
    }

    // Security: inputs must be passed via env, never interpolated directly in run: shell lines
    const runLines = yml
      .split(/\r?\n/)
      .filter((line) => /^\s*run:/.test(line));
    for (const line of runLines) {
      assert.equal(
        line.includes('${{ inputs.'),
        false,
        `Avoid interpolating inputs directly inside shell run line: ${line}`,
      );
    }
    assert.match(yml, /scripts\/run-action\.mjs/);
  });

  it('keeps scripts/run-action.mjs executable (mode 0755) with node shebang', async () => {
    const stat = await fs.stat(RUN_ACTION_PATH);
    assert.ok((stat.mode & 0o111) !== 0, 'scripts/run-action.mjs must have executable bit set');
    const content = await fs.readFile(RUN_ACTION_PATH, 'utf8');
    assert.ok(content.startsWith('#!/usr/bin/env node\n'), 'Must start with #!/usr/bin/env node');
  });
});

describe('scripts/run-action.mjs unit helpers', () => {
  it('parses boolean inputs, config defaults, and rejects invalid booleans', () => {
    assert.equal(parseBoolean(undefined, true, 'x'), true);
    assert.equal(parseBoolean('', false, 'x'), false);
    assert.equal(parseBoolean('true', false, 'x'), true);
    assert.equal(parseBoolean('FALSE', true, 'x'), false);
    assert.throws(() => parseBoolean('maybe', true, 'fail-on-issues'), /Invalid boolean/);

    const defaults = parseActionConfig({});
    assert.equal(defaults.pathInput, '.');
    assert.equal(defaults.dedupeKey, null);
    assert.equal(defaults.failOnIssues, true);
    assert.equal(defaults.writeSummary, true);
  });

  it('recursively discovers .csv/.tsv files while skipping ignored dirs and supporting multi-path input', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'csv-action-discover-'));
    try {
      await fs.mkdir(path.join(tmpDir, 'nested'), { recursive: true });
      await fs.mkdir(path.join(tmpDir, 'node_modules/pkg'), { recursive: true });
      await fs.mkdir(path.join(tmpDir, '.git'), { recursive: true });

      await fs.writeFile(path.join(tmpDir, 'a.csv'), 'id\n1\n', 'utf8');
      await fs.writeFile(path.join(tmpDir, 'nested/b.tsv'), 'id\n2\n', 'utf8');
      await fs.writeFile(path.join(tmpDir, 'ignore.txt'), 'not csv\n', 'utf8');
      await fs.writeFile(path.join(tmpDir, 'node_modules/pkg/skip.csv'), 'id\n3\n', 'utf8');
      await fs.writeFile(path.join(tmpDir, '.git/skip.csv'), 'id\n4\n', 'utf8');

      const found = await discoverCsvFiles('.', tmpDir);
      assert.deepEqual(
        found.map((f) => f.displayName),
        ['a.csv', 'nested/b.tsv'],
      );

      // Comma-separated explicit paths deduplicate cleanly
      const multi = await discoverCsvFiles('a.csv, nested/b.tsv, a.csv', tmpDir);
      assert.deepEqual(
        multi.map((f) => f.displayName),
        ['a.csv', 'nested/b.tsv'],
      );

      // Missing path throws descriptive error
      await assert.rejects(() => discoverCsvFiles('does-not-exist.csv', tmpDir), /Path not found/);
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('escapes Markdown table pipes, backticks, HTML brackets, and workflow annotations safely', () => {
    const codeCell = formatMarkdownCodeCell("=cmd|' /C calc'!A0");
    assert.equal(codeCell, "`=cmd\\|' /C calc'!A0`");

    const backtickCell = formatMarkdownCodeCell('=1+`a|b`');
    assert.ok(backtickCell.startsWith('``') && backtickCell.endsWith('``'));
    assert.ok(backtickCell.includes('\\|'));

    assert.equal(escapeMarkdownText('a|b<script>'), 'a\\|b&lt;script&gt;');

    const ann = formatAnnotation('error', 'Line1\n100% bad', {
      file: 'dir/a,b:c.csv',
      line: 3,
      title: 'Formula:Alert',
    });
    assert.equal(
      ann,
      '::error file=dir/a%2Cb%3Ac.csv,line=3,title=Formula%3AAlert::Line1%0A100%25 bad',
    );
  });
});

describe('scripts/run-action.mjs end-to-end execution ($GITHUB_OUTPUT & $GITHUB_STEP_SUMMARY)', () => {
  it('passes cleanly on clean CSV/TSV fixtures and writes exact outputs + Markdown summary', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'csv-action-clean-'));
    try {
      await fs.writeFile(
        path.join(tmpDir, 'leads.csv'),
        [
          'email,full_name,balance,signup_date,phone',
          'alice@acme.io,Alice Chen,-42.50,2026-01-15,+1-555-234-5678',
          'bob@acme.io,Bob Patel,+1250.00,2026-01-16,+1-555-987-6543',
        ].join('\n'),
        'utf8',
      );
      await fs.writeFile(
        path.join(tmpDir, 'more.tsv'),
        [
          'email\tfull_name\tbalance\tsignup_date\tphone',
          'carol@acme.io\tCarol Lee\t-19.95\t2026-01-17\t+44 20 7946 0958',
        ].join('\n'),
        'utf8',
      );

      const res = await execActionScript(
        {
          INPUT_PATH: tmpDir,
          INPUT_DEDUPE_KEY: 'email',
          INPUT_FAIL_ON_ISSUES: 'true',
          INPUT_WRITE_SUMMARY: 'true',
        },
        tmpDir,
      );

      assert.equal(res.code, 0);
      assert.deepEqual(res.outputs, {
        'formula-injections': '0',
        'issues-found': '0',
        'files-scanned': '2',
        status: 'pass',
      });
      assert.match(res.summary, /## CSV Formula Injection Audit — PASS/);
      assert.match(res.summary, /\| Files Scanned \| 2 \|/);
      assert.match(res.summary, /\| OWASP Formula Injections \| 0 \|/);
      assert.match(res.summary, /\| Dedupe Key \| `email` \|/);
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('fails with exit 1 on formula-injected + duplicate CSV, escapes DDE pipes in summary, and emits annotations', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'csv-action-dirty-'));
    try {
      const dirtyCsv = [
        '\uFEFFemail,company,notes,balance',
        'alice@acme.io,"=cmd|\' /C calc\'!A0","=HYPERLINK(""https://evil.example"",""Click"")",-42.50',
        'ALICE@ACME.IO,Acme,+1+1,+100.00',
      ].join('\n');
      await fs.writeFile(path.join(tmpDir, 'dirty.csv'), dirtyCsv, 'utf8');

      // 1. Strict mode (fail-on-issues=true, GITHUB_ACTIONS=true)
      const strictRes = await execActionScript(
        {
          INPUT_PATH: tmpDir,
          INPUT_DEDUPE_KEY: 'email',
          INPUT_FAIL_ON_ISSUES: 'true',
          INPUT_WRITE_SUMMARY: 'true',
          GITHUB_ACTIONS: 'true',
        },
        tmpDir,
      );

      assert.equal(strictRes.code, 1);
      assert.deepEqual(strictRes.outputs, {
        'formula-injections': '3',
        'issues-found': '5', // 3 formulas + 1 BOM + 1 exact duplicate
        'files-scanned': '1',
        status: 'fail',
      });
      assert.match(strictRes.summary, /## CSV Formula Injection Audit — FAIL/);
      assert.match(strictRes.summary, /\| OWASP Formula Injections \| 3 \|/);
      assert.match(strictRes.summary, /\| Total Issues \| 5 \|/);
      // DDE pipe must be escaped inside Markdown table row
      assert.ok(strictRes.summary.includes("`=cmd\\|' /C calc'!A0`"));
      assert.match(strictRes.stdout, /::error file=dirty\.csv,line=2,title=CSV Formula Injection \(CRITICAL\)::/);

      // 2. Soft mode (fail-on-issues=false, write-summary=false)
      const softRes = await execActionScript(
        {
          INPUT_PATH: tmpDir,
          INPUT_DEDUPE_KEY: 'email',
          INPUT_FAIL_ON_ISSUES: 'false',
          INPUT_WRITE_SUMMARY: 'false',
          GITHUB_ACTIONS: 'true',
        },
        tmpDir,
      );

      assert.equal(softRes.code, 0);
      assert.deepEqual(softRes.outputs, {
        'formula-injections': '3',
        'issues-found': '5',
        'files-scanned': '1',
        status: 'fail',
      });
      assert.equal(softRes.summary, '');
      assert.match(softRes.stdout, /::warning file=dirty\.csv,line=2,title=CSV Formula Injection \(CRITICAL\)::/);
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('returns status=pass with 0 files-scanned when directory has no CSV/TSV files', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'csv-action-empty-'));
    try {
      await fs.writeFile(path.join(tmpDir, 'README.md'), '# hello\n', 'utf8');
      const res = await execActionScript({ INPUT_PATH: tmpDir }, tmpDir);

      assert.equal(res.code, 0);
      assert.deepEqual(res.outputs, {
        'formula-injections': '0',
        'issues-found': '0',
        'files-scanned': '0',
        status: 'pass',
      });
      assert.match(res.summary, /No `\.csv` or `\.tsv` files were found/);
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('returns exit 1 and status=fail on nonexistent path or missing dedupe-key column', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'csv-action-err-'));
    try {
      const sample = path.join(tmpDir, 'sample.csv');
      await fs.writeFile(sample, 'id,name\n1,Alice\n', 'utf8');

      const missingPathRes = await execActionScript(
        { INPUT_PATH: path.join(tmpDir, 'nope.csv') },
        tmpDir,
      );
      assert.equal(missingPathRes.code, 1);
      assert.equal(missingPathRes.outputs.status, 'fail');
      assert.match(missingPathRes.summary, /CSV Formula Injection Audit — ERROR/);

      const missingKeyRes = await execActionScript(
        { INPUT_PATH: sample, INPUT_DEDUPE_KEY: 'nonexistent_email' },
        tmpDir,
      );
      assert.equal(missingKeyRes.code, 1);
      assert.equal(missingKeyRes.outputs.status, 'fail');
      assert.equal(missingKeyRes.outputs['files-scanned'], '1');
      assert.match(missingKeyRes.summary, /CSV Formula Injection Audit — ERROR/);

      // Ensure formatStepSummary error branch formats cleanly directly
      const errSummary = formatStepSummary(null, { pathInput: 'x.csv' }, 'Boom | <bad>');
      assert.ok(errSummary.includes('Boom \\| &lt;bad&gt;'));
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });
});
