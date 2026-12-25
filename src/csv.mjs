import crypto from 'node:crypto';

export class CsvParseError extends Error {
  constructor(message, details = {}) {
    super(message);
    this.name = 'CsvParseError';
    this.code = 'CSV_PARSE_ERROR';
    this.details = details;
  }
}

export function hasUtf8Bom(input) {
  if (input instanceof Uint8Array || Buffer.isBuffer(input)) {
    return input.length >= 3 && input[0] === 0xef && input[1] === 0xbb && input[2] === 0xbf;
  }
  if (typeof input === 'string') {
    return input.startsWith('\uFEFF');
  }
  return false;
}

export function detectBinaryBuffer(buf) {
  if (!buf || buf.length === 0) return null;
  if (
    buf.length >= 4 &&
    buf[0] === 0x50 &&
    buf[1] === 0x4b &&
    buf[2] === 0x03 &&
    buf[3] === 0x04
  ) {
    return 'zip_or_xlsx';
  }
  const sampleLen = Math.min(buf.length, 8192);
  for (let i = 0; i < sampleLen; i += 1) {
    if (buf[i] === 0x00) {
      return 'binary';
    }
  }
  return null;
}

export function normalizeDelimiterArg(raw) {
  if (raw === undefined || raw === null) return undefined;
  const lower = String(raw).toLowerCase();
  if (lower === 'tab' || lower === '\\t' || raw === '\t') return '\t';
  if (lower === 'comma' || raw === ',') return ',';
  if (lower === 'semicolon' || raw === ';') return ';';
  if (lower === 'pipe' || raw === '|') return '|';
  if (String(raw).length === 1 && raw !== '"' && raw !== '\r' && raw !== '\n') {
    return String(raw);
  }
  throw new CsvParseError(`Unsupported --delimiter value: "${raw}". Use ",", "\\t" (or "tab"), ";", or "|".`);
}

export function detectDelimiter(text, fileName = '') {
  const lowerName = fileName.toLowerCase();
  if (lowerName.endsWith('.tsv') || lowerName.endsWith('.tab')) {
    return '\t';
  }

  let inQuotes = false;
  let comma = 0;
  let tab = 0;
  let semicolon = 0;
  let pipe = 0;

  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (ch === '"') {
      if (inQuotes && text[i + 1] === '"') {
        i += 1;
      } else {
        inQuotes = !inQuotes;
      }
      continue;
    }
    if (!inQuotes && (ch === '\n' || ch === '\r')) {
      break;
    }
    if (!inQuotes) {
      if (ch === ',') comma += 1;
      else if (ch === '\t') tab += 1;
      else if (ch === ';') semicolon += 1;
      else if (ch === '|') pipe += 1;
    }
  }

  const best = Math.max(comma, tab, semicolon, pipe);
  if (best === 0) return ',';
  if (tab === best && tab > comma) return '\t';
  if (semicolon === best && semicolon > comma) return ';';
  if (pipe === best && pipe > comma) return '|';
  return ',';
}

/**
 * Strict RFC 4180 CSV/TSV state-machine parser preserving physical 1-indexed line numbers
 * and raw cell values for accurate formula-injection and hygiene auditing.
 */
export function parseDelimited(rawText, options = {}) {
  const fileName = options.fileName ?? 'input.csv';
  const rawBuffer = options.rawBuffer ?? null;

  if (rawBuffer) {
    const binaryKind = detectBinaryBuffer(rawBuffer);
    if (binaryKind === 'zip_or_xlsx') {
      throw new CsvParseError(
        `"${fileName}" appears to be a ZIP/Excel (.xlsx) binary file, not plain-text CSV/TSV. For offline .xlsx auditing and merging, try SheetMerge (https://sheetmerge.pages.dev).`,
        { fileName, binaryKind },
      );
    }
    if (binaryKind === 'binary') {
      throw new CsvParseError(
        `"${fileName}" appears to be a binary file (NUL bytes detected), not plain-text CSV/TSV.`,
        { fileName, binaryKind },
      );
    }
  }

  if (typeof rawText !== 'string') {
    throw new CsvParseError(`Expected UTF-8 text input for "${fileName}".`, { fileName });
  }

  const sha256 = crypto
    .createHash('sha256')
    .update(rawBuffer ?? Buffer.from(rawText, 'utf8'))
    .digest('hex');

  const bomDetected = (rawBuffer ? hasUtf8Bom(rawBuffer) : false) || hasUtf8Bom(rawText);
  const text = rawText.startsWith('\uFEFF') ? rawText.slice(1) : rawText;

  const delimiter = options.delimiter ?? detectDelimiter(text, fileName);

  const records = [];
  let currentRow = [];
  let currentField = '';
  let inQuotes = false;
  let justClosedQuote = false;
  let fieldWasQuoted = false;
  let rowHasQuotedCell = false;
  let lineNumber = 1;
  let recordStartLine = 1;
  let quoteStartLine = 1;

  let i = 0;
  const len = text.length;

  const flushRecord = () => {
    currentRow.push(currentField);
    const isBlankLine =
      currentRow.length === 1 && currentRow[0].trim() === '' && !rowHasQuotedCell;
    if (!isBlankLine) {
      records.push({
        csvLine: recordStartLine,
        cells: currentRow,
      });
    }
    currentRow = [];
    currentField = '';
    justClosedQuote = false;
    fieldWasQuoted = false;
    rowHasQuotedCell = false;
  };

  while (i < len) {
    const ch = text[i];

    if (inQuotes) {
      if (ch === '"') {
        if (i + 1 < len && text[i + 1] === '"') {
          currentField += '"';
          i += 2;
        } else {
          inQuotes = false;
          justClosedQuote = true;
          i += 1;
        }
      } else {
        if (ch === '\r') {
          lineNumber += 1;
          if (i + 1 < len && text[i + 1] === '\n') {
            currentField += '\r\n';
            i += 2;
          } else {
            currentField += '\r';
            i += 1;
          }
        } else if (ch === '\n') {
          lineNumber += 1;
          currentField += '\n';
          i += 1;
        } else {
          currentField += ch;
          i += 1;
        }
      }
      continue;
    }

    if (justClosedQuote) {
      if (ch === delimiter) {
        currentRow.push(currentField);
        currentField = '';
        justClosedQuote = false;
        fieldWasQuoted = false;
        i += 1;
        continue;
      }
      if (ch === '\r') {
        flushRecord();
        lineNumber += 1;
        i += i + 1 < len && text[i + 1] === '\n' ? 2 : 1;
        recordStartLine = lineNumber;
        continue;
      }
      if (ch === '\n') {
        flushRecord();
        lineNumber += 1;
        i += 1;
        recordStartLine = lineNumber;
        continue;
      }
      throw new CsvParseError(
        `Malformed CSV in "${fileName}" at line ${lineNumber}: unexpected character ${JSON.stringify(ch)} after closing quote.`,
        { fileName, line: lineNumber },
      );
    }

    if (ch === '"' && currentField.length === 0 && !fieldWasQuoted) {
      if (currentRow.length === 0) {
        recordStartLine = lineNumber;
      }
      inQuotes = true;
      fieldWasQuoted = true;
      rowHasQuotedCell = true;
      quoteStartLine = lineNumber;
      i += 1;
      continue;
    }

    if (ch === delimiter) {
      if (currentRow.length === 0 && currentField.length === 0 && !fieldWasQuoted) {
        recordStartLine = lineNumber;
      }
      currentRow.push(currentField);
      currentField = '';
      fieldWasQuoted = false;
      i += 1;
      continue;
    }

    if (ch === '\r') {
      flushRecord();
      lineNumber += 1;
      i += i + 1 < len && text[i + 1] === '\n' ? 2 : 1;
      recordStartLine = lineNumber;
      continue;
    }

    if (ch === '\n') {
      flushRecord();
      lineNumber += 1;
      i += 1;
      recordStartLine = lineNumber;
      continue;
    }

    if (currentRow.length === 0 && currentField.length === 0) {
      recordStartLine = lineNumber;
    }
    currentField += ch;
    i += 1;
  }

  if (inQuotes) {
    throw new CsvParseError(
      `Malformed CSV in "${fileName}": unclosed quoted field starting at line ${quoteStartLine}.`,
      { fileName, line: quoteStartLine },
    );
  }

  if (currentField.length > 0 || currentRow.length > 0 || fieldWasQuoted) {
    flushRecord();
  }

  if (records.length === 0) {
    throw new CsvParseError(`"${fileName}" is empty or contains no header row.`, { fileName });
  }

  const headerRecord = records[0];
  const headers = headerRecord.cells;
  const rows = [];

  for (let r = 1; r < records.length; r += 1) {
    rows.push({
      rowNumber: r,
      csvLine: records[r].csvLine,
      cells: records[r].cells,
      originalColumnCount: records[r].cells.length,
    });
  }

  return {
    fileName,
    sha256,
    delimiter,
    bomDetected,
    headerLine: headerRecord.csvLine,
    headers,
    rows,
  };
}

export function escapeRfc4180Cell(value) {
  const str = value === undefined || value === null ? '' : String(value);
  if (/[",\r\n\t]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export function serializeRfc4180Csv(headers, rows) {
  const lines = [headers.map((h) => escapeRfc4180Cell(h)).join(',')];
  for (const row of rows) {
    lines.push(row.map((cell) => escapeRfc4180Cell(cell)).join(','));
  }
  return `${lines.join('\r\n')}\r\n`;
}
