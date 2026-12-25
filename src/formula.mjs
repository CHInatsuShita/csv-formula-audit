/**
 * OWASP CSV / Excel / LibreOffice / Google Sheets Formula Injection Classifier & Neutralizer
 *
 * OWASP trigger characters: '=', '+', '-', '@', 0x09 (Tab '\t'), 0x0D (Carriage Return '\r').
 * Carefully distinguishes benign signed numbers (e.g. -42.50, +$1,250.00, -0.5%),
 * benign international phone numbers (e.g. +1-555-234-5678), dash placeholders ("-"),
 * and already-neutralized apostrophe-prefixed cells ("'=...") from malicious payloads.
 */

const BENIGN_SIGNED_NUMBER_RE =
  /^[+-]\s*(?:(?:USD|EUR|GBP|CAD|AUD|CHF|JPY|CNY|INR)\s*)?[$€£¥₹]?\s*(?:\d+(?:[.,'\s]\d{3})*(?:[.,]\d+)?|\.\d+)(?:[eE][+-]?\d+)?\s*%?$/i;

const BENIGN_INTL_PHONE_RE = /^\+\d{1,3}(?:[\s.-]?\(?\d{1,4}\)?){2,4}$/;
const BENIGN_DASH_PLACEHOLDER_RE = /^-{1,3}$/;

const DDE_PIPE_BANG_RE = /\|[^|]*!/;
const DDE_EXEC_KEYWORD_RE =
  /\b(?:cmd|powershell|pwsh|wscript|cscript|mshta|msexcel|rundll32|regsvr32|bash|sh)\b/i;

const EXFIL_FUNC_RE =
  /^[=+\-@]\s*(?:HYPERLINK|IMPORTXML|IMPORTHTML|IMPORTDATA|IMPORTRANGE|IMPORTFEED|WEBSERVICE|FILTERXML|IMAGE|RTD|CALL|REGISTER\.ID|EXEC|SYSTEM)\s*\(/i;

function isBenignIntlPhone(trimmed) {
  if (!BENIGN_INTL_PHONE_RE.test(trimmed)) return false;
  const digits = trimmed.replace(/\D/g, '');
  return digits.length >= 7 && digits.length <= 15;
}

function classifyFormulaBody(body, trigger, hasControlPrefix) {
  const isDde =
    DDE_PIPE_BANG_RE.test(body) ||
    (body.includes('|') && DDE_EXEC_KEYWORD_RE.test(body)) ||
    /^[-+=@]\s*(?:cmd|powershell|msexcel)\s*\|/i.test(body);

  if (isDde) {
    return {
      trigger,
      category: 'dde_command',
      severity: 'critical',
      reason: hasControlPrefix
        ? `Control-prefixed (${trigger}) DDE command execution payload`
        : `Potential DDE command execution payload (${trigger} prefix)`,
    };
  }

  if (EXFIL_FUNC_RE.test(body)) {
    const fnMatch = body.match(/^[=+\-@]\s*([A-Z0-9_.]+)/i);
    const fnName = fnMatch ? fnMatch[1].toUpperCase() : 'EXTERNAL';
    return {
      trigger,
      category: 'external_exfil',
      severity: 'high',
      reason: hasControlPrefix
        ? `Control-prefixed (${trigger}) external fetch/hyperlink formula (${fnName})`
        : `External fetch or hyperlink formula injection (${fnName})`,
    };
  }

  return {
    trigger,
    category: hasControlPrefix ? 'control_prefix' : 'formula_eval',
    severity: 'high',
    reason: hasControlPrefix
      ? `Control-prefixed (${trigger}) spreadsheet formula payload`
      : `Spreadsheet formula evaluation trigger (${trigger} prefix)`,
  };
}

/**
 * Neutralizes a formula-injection cell using the OWASP-recommended leading single quote (').
 * Safe cells are returned unchanged (with any leading BOM stripped).
 */
export function neutralizeFormulaCell(rawValue) {
  if (rawValue === undefined || rawValue === null) return '';
  const str = String(rawValue);
  const noBom = str.replace(/^\uFEFF/, '');
  if (!classifyFormulaCell(noBom)) return noBom;
  return `'${noBom}`;
}

/**
 * Inspects a single cell for OWASP CSV/Excel formula injection.
 * Returns null if benign/safe, or a structured finding object if dangerous.
 */
export function classifyFormulaCell(rawValue) {
  if (typeof rawValue !== 'string' || rawValue.length === 0) return null;

  const value = rawValue.replace(/^\uFEFF/, '');
  if (value.length === 0) return null;

  // Already neutralized with leading apostrophe
  if (value.startsWith("'")) return null;

  // 1. OWASP control character triggers: 0x09 (\t) or 0x0D (\r)
  if (value[0] === '\t' || value[0] === '\r') {
    const trigger = value[0] === '\t' ? '\\t' : '\\r';
    const rest = value.replace(/^[\t\r\n ]+/, '');
    if (rest.length > 0 && (rest[0] === '=' || rest[0] === '+' || rest[0] === '-' || rest[0] === '@')) {
      const classified = classifyFormulaBody(rest, trigger, true);
      return {
        ...classified,
        raw: value,
        sanitized: `'${value}`,
      };
    }
    return {
      trigger,
      category: 'control_prefix',
      severity: 'medium',
      reason: `Cell starts with OWASP formula-injection control character (${trigger})`,
      raw: value,
      sanitized: `'${value}`,
    };
  }

  // 2. Leading spaces/newlines before formula triggers (Excel/Calc may still interpret)
  const trimmedStart = value.replace(/^[ \n]+/, '');
  if (trimmedStart.length === 0) return null;

  const first = trimmedStart[0];
  if (first === '=' || first === '@') {
    const classified = classifyFormulaBody(trimmedStart, first, false);
    return {
      ...classified,
      raw: value,
      sanitized: `'${value}`,
    };
  }

  if (first === '+' || first === '-') {
    const trimmedBoth = trimmedStart.trim();
    if (BENIGN_DASH_PLACEHOLDER_RE.test(trimmedBoth)) return null;
    if (BENIGN_SIGNED_NUMBER_RE.test(trimmedBoth)) return null;
    if (first === '+' && isBenignIntlPhone(trimmedBoth)) return null;

    const classified = classifyFormulaBody(trimmedStart, first, false);
    return {
      ...classified,
      raw: value,
      sanitized: `'${value}`,
    };
  }

  return null;
}

export function isFormulaInjection(rawValue) {
  return classifyFormulaCell(rawValue) !== null;
}
