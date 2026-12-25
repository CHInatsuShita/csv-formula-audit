export class KeyColumnNotFoundError extends Error {
  constructor(message, details = {}) {
    super(message);
    this.name = 'KeyColumnNotFoundError';
    this.code = 'KEY_COLUMN_NOT_FOUND';
    this.details = details;
  }
}

export function normalizeHeaderSlug(raw) {
  return String(raw ?? '')
    .replace(/^\uFEFF/, '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '');
}

/**
 * Optimal String Alignment (restricted Damerau-Levenshtein) distance.
 * Treats adjacent character transpositions (e.g. "alcie" <-> "alice") as distance 1.
 */
export function damerauLevenshtein(a, b) {
  const m = a.length;
  const n = b.length;
  if (m === 0) return n;
  if (n === 0) return m;
  if (a === b) return 0;

  const d = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
  for (let i = 0; i <= m; i += 1) d[i][0] = i;
  for (let j = 0; j <= n; j += 1) d[0][j] = j;

  for (let i = 1; i <= m; i += 1) {
    for (let j = 1; j <= n; j += 1) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      let val = Math.min(
        d[i - 1][j] + 1,
        d[i][j - 1] + 1,
        d[i - 1][j - 1] + cost,
      );
      if (
        i > 1 &&
        j > 1 &&
        a[i - 1] === b[j - 2] &&
        a[i - 2] === b[j - 1]
      ) {
        val = Math.min(val, d[i - 2][j - 2] + 1);
      }
      d[i][j] = val;
    }
  }
  return d[m][n];
}

const SYNONYM_GROUPS = [
  ['email', 'email_address', 'customer_email', 'work_email', 'contact_email', 'user_email', 'e_mail', 'mail'],
  ['name', 'full_name', 'contact_name', 'customer_name', 'lead_name', 'client_name'],
  ['company', 'company_name', 'organization', 'org', 'account', 'account_name'],
  ['amount', 'amount_usd', 'total', 'price', 'revenue', 'mrr', 'arr', 'deal_value', 'value'],
  ['date', 'signup_date', 'created_at', 'created_date', 'registered_at', 'timestamp', 'order_date'],
  ['phone', 'phone_number', 'mobile', 'telephone', 'tel'],
  ['status', 'stage', 'plan', 'segment', 'tier', 'plan_tier'],
];

function findSynonymGroup(slug) {
  for (let i = 0; i < SYNONYM_GROUPS.length; i += 1) {
    if (SYNONYM_GROUPS[i].includes(slug)) return i;
  }
  return -1;
}

/**
 * Checks per-file header hygiene, ragged rows, and multi-file schema header drift.
 */
export function analyzeSchemaAndStructure(parsedFiles) {
  const headerIssues = [];
  const raggedRows = [];
  const schemaDrift = [];

  for (const file of parsedFiles) {
    const seenSlugs = new Map();
    file.headers.forEach((rawHeader, colIndex) => {
      const trimmed = rawHeader.replace(/^\uFEFF/, '').trim();
      if (trimmed.length === 0) {
        headerIssues.push({
          kind: 'empty_header',
          file: file.fileName,
          columnIndex: colIndex,
          csvLine: file.headerLine,
          message: `Empty header name at column #${colIndex + 1}`,
        });
        return;
      }
      const slug = normalizeHeaderSlug(trimmed);
      if (seenSlugs.has(slug)) {
        headerIssues.push({
          kind: 'duplicate_header',
          file: file.fileName,
          columnIndex: colIndex,
          firstColumnIndex: seenSlugs.get(slug),
          header: trimmed,
          csvLine: file.headerLine,
          message: `Duplicate header "${trimmed}" (conflicts with column #${seenSlugs.get(slug) + 1})`,
        });
      } else {
        seenSlugs.set(slug, colIndex);
      }
    });

    const expectedCols = file.headers.length;
    for (const row of file.rows) {
      if (row.originalColumnCount !== expectedCols) {
        raggedRows.push({
          file: file.fileName,
          rowNumber: row.rowNumber,
          csvLine: row.csvLine,
          expectedColumns: expectedCols,
          actualColumns: row.originalColumnCount,
          message: `Row #${row.rowNumber} (line ${row.csvLine}) has ${row.originalColumnCount} column(s); expected ${expectedCols}`,
        });
      }
    }
  }

  if (parsedFiles.length >= 2) {
    const baseline = parsedFiles[0];
    const baseExact = baseline.headers;
    const baseSet = new Set(baseExact);
    const baseBySlug = new Map();
    for (const h of baseExact) {
      const slug = normalizeHeaderSlug(h);
      if (slug && !baseBySlug.has(slug)) baseBySlug.set(slug, h);
    }

    for (let i = 1; i < parsedFiles.length; i += 1) {
      const target = parsedFiles[i];
      const targetExact = target.headers;

      const isIdentical =
        baseExact.length === targetExact.length &&
        baseExact.every((h, idx) => h === targetExact[idx]);

      if (isIdentical) continue;

      const targetSet = new Set(targetExact);
      const rawMissing = baseExact.filter((h) => !targetSet.has(h));
      const rawExtra = targetExact.filter((h) => !baseSet.has(h));

      const casingOrFormatDrift = [];
      const matchedMissing = new Set();
      const matchedExtra = new Set();

      for (const extra of rawExtra) {
        const extraSlug = normalizeHeaderSlug(extra);
        if (extraSlug && baseBySlug.has(extraSlug)) {
          const baseHeader = baseBySlug.get(extraSlug);
          if (rawMissing.includes(baseHeader) && !matchedMissing.has(baseHeader)) {
            casingOrFormatDrift.push({ baseline: baseHeader, actual: extra });
            matchedMissing.add(baseHeader);
            matchedExtra.add(extra);
          }
        }
      }

      const missingColumns = rawMissing.filter((h) => !matchedMissing.has(h));
      const extraColumns = rawExtra.filter((h) => !matchedExtra.has(h));

      const likelyRenames = [];
      const usedExtraForRename = new Set();
      for (const m of missingColumns) {
        const mSlug = normalizeHeaderSlug(m);
        const mGroup = findSynonymGroup(mSlug);
        let bestCandidate = null;
        let bestScore = 0;

        for (const e of extraColumns) {
          if (usedExtraForRename.has(e)) continue;
          const eSlug = normalizeHeaderSlug(e);
          const eGroup = findSynonymGroup(eSlug);
          if (mGroup !== -1 && mGroup === eGroup) {
            bestCandidate = e;
            bestScore = 1.0;
            break;
          }
          const maxLen = Math.max(mSlug.length, eSlug.length);
          if (maxLen >= 4) {
            const sim = 1 - damerauLevenshtein(mSlug, eSlug) / maxLen;
            if (sim >= 0.72 && sim > bestScore) {
              bestScore = sim;
              bestCandidate = e;
            }
          }
        }
        if (bestCandidate) {
          usedExtraForRename.add(bestCandidate);
          likelyRenames.push({
            baseline: m,
            actual: bestCandidate,
            confidence: Number(bestScore.toFixed(2)),
          });
        }
      }

      const reorderedOnly =
        missingColumns.length === 0 &&
        extraColumns.length === 0 &&
        casingOrFormatDrift.length === 0;

      schemaDrift.push({
        baselineFile: baseline.fileName,
        file: target.fileName,
        baselineHeaders: baseExact,
        actualHeaders: targetExact,
        missingColumns,
        extraColumns,
        casingOrFormatDrift,
        likelyRenames,
        reorderedOnly,
      });
    }
  }

  return { headerIssues, raggedRows, schemaDrift };
}

const MONTH_MAP = {
  jan: 1, january: 1,
  feb: 2, february: 2,
  mar: 3, march: 3,
  apr: 4, april: 4,
  may: 5,
  jun: 6, june: 6,
  jul: 7, july: 7,
  aug: 8, august: 8,
  sep: 9, sept: 9, september: 9,
  oct: 10, october: 10,
  nov: 11, november: 11,
  dec: 12, december: 12,
};

function isValidMonthDay(year, month, day) {
  if (month < 1 || month > 12 || day < 1 || day > 31) return false;
  const maxByMonth = [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  if (day > maxByMonth[month - 1]) return false;
  if (month === 2 && day === 29 && year !== null) {
    const isLeap = (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
    if (!isLeap) return false;
  }
  return true;
}

const ISO_DATE_RE = /^(\d{4})-(\d{2})-(\d{2})$/;
const ISO_DATETIME_RE =
  /^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})(?::(\d{2})(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?$/;
const SLASH_ISO_RE = /^(\d{4})\/(\d{1,2})\/(\d{1,2})$/;
const SLASH_4Y_RE = /^(\d{1,2})\/(\d{1,2})\/(\d{4})$/;
const SLASH_2Y_RE = /^(\d{1,2})\/(\d{1,2})\/(\d{2})$/;
const DASH_4Y_RE = /^(\d{1,2})-(\d{1,2})-(\d{4})$/;
const DD_MON_2Y_RE = /^(\d{1,2})-([A-Za-z]{3,9})-(\d{2})$/;
const DD_MON_4Y_RE = /^(\d{1,2})-([A-Za-z]{3,9})-(\d{4})$/;
const MON_DD_YYYY_RE = /^([A-Za-z]{3,9})\s+(\d{1,2}),\s*(\d{4})$/;
const DD_MON_SPACE_YYYY_RE = /^(\d{1,2})\s+([A-Za-z]{3,9})\s+(\d{4})$/;

/**
 * Classifies a single cell value into a recognized date format token, or null if not a date.
 */
export function classifyDateFormat(rawValue) {
  if (typeof rawValue !== 'string') return null;
  const trimmed = rawValue.trim();
  if (trimmed.length < 6 || trimmed.length > 40) return null;
  if (/^[=+\-@']/.test(trimmed)) return null;

  let m = trimmed.match(ISO_DATE_RE);
  if (m) {
    return isValidMonthDay(Number(m[1]), Number(m[2]), Number(m[3])) ? 'YYYY-MM-DD' : null;
  }

  m = trimmed.match(ISO_DATETIME_RE);
  if (m) {
    const hour = Number(m[4]);
    const min = Number(m[5]);
    if (hour <= 23 && min <= 59 && isValidMonthDay(Number(m[1]), Number(m[2]), Number(m[3]))) {
      return 'ISO-8601-datetime';
    }
    return null;
  }

  m = trimmed.match(SLASH_ISO_RE);
  if (m) {
    return isValidMonthDay(Number(m[1]), Number(m[2]), Number(m[3])) ? 'YYYY/MM/DD' : null;
  }

  m = trimmed.match(SLASH_4Y_RE);
  if (m) {
    const a = Number(m[1]);
    const b = Number(m[2]);
    const year = Number(m[3]);
    if (year < 1900 || year > 2199) return null;
    const validMdy = isValidMonthDay(year, a, b);
    const validDmy = isValidMonthDay(year, b, a);
    if (validMdy && validDmy) return 'SLASH_AMBIG_YYYY';
    if (validMdy) return 'MM/DD/YYYY';
    if (validDmy) return 'DD/MM/YYYY';
    return null;
  }

  m = trimmed.match(SLASH_2Y_RE);
  if (m) {
    const a = Number(m[1]);
    const b = Number(m[2]);
    const year = 2000 + Number(m[3]);
    const validMdy = isValidMonthDay(year, a, b);
    const validDmy = isValidMonthDay(year, b, a);
    if (validMdy && validDmy) return 'SLASH_AMBIG_YY';
    if (validMdy) return 'MM/DD/YY';
    if (validDmy) return 'DD/MM/YY';
    return null;
  }

  m = trimmed.match(DASH_4Y_RE);
  if (m) {
    const a = Number(m[1]);
    const b = Number(m[2]);
    const year = Number(m[3]);
    if (year < 1900 || year > 2199) return null;
    const validMdy = isValidMonthDay(year, a, b);
    const validDmy = isValidMonthDay(year, b, a);
    if (validMdy && validDmy) return 'DASH_AMBIG_YYYY';
    if (validMdy) return 'MM-DD-YYYY';
    if (validDmy) return 'DD-MM-YYYY';
    return null;
  }

  m = trimmed.match(DD_MON_2Y_RE);
  if (m) {
    const month = MONTH_MAP[m[2].toLowerCase()];
    if (month && isValidMonthDay(2000 + Number(m[3]), month, Number(m[1]))) {
      return 'DD-Mon-YY';
    }
    return null;
  }

  m = trimmed.match(DD_MON_4Y_RE);
  if (m) {
    const month = MONTH_MAP[m[2].toLowerCase()];
    if (month && isValidMonthDay(Number(m[3]), month, Number(m[1]))) {
      return 'DD-Mon-YYYY';
    }
    return null;
  }

  m = trimmed.match(MON_DD_YYYY_RE);
  if (m) {
    const month = MONTH_MAP[m[1].toLowerCase()];
    if (month && isValidMonthDay(Number(m[3]), month, Number(m[2]))) {
      return 'Mon DD, YYYY';
    }
    return null;
  }

  m = trimmed.match(DD_MON_SPACE_YYYY_RE);
  if (m) {
    const month = MONTH_MAP[m[2].toLowerCase()];
    if (month && isValidMonthDay(Number(m[3]), month, Number(m[1]))) {
      return 'DD Mon YYYY';
    }
    return null;
  }

  return null;
}

function resolveAmbiguousFormat(rawFmt, observedSet) {
  if (rawFmt === 'SLASH_AMBIG_YYYY') {
    if (observedSet.has('DD/MM/YYYY') && !observedSet.has('MM/DD/YYYY')) return 'DD/MM/YYYY';
    return 'MM/DD/YYYY';
  }
  if (rawFmt === 'SLASH_AMBIG_YY') {
    if (observedSet.has('DD/MM/YY') && !observedSet.has('MM/DD/YY')) return 'DD/MM/YY';
    return 'MM/DD/YY';
  }
  if (rawFmt === 'DASH_AMBIG_YYYY') {
    if (observedSet.has('DD-MM-YYYY') && !observedSet.has('MM-DD-YYYY')) return 'DD-MM-YYYY';
    return 'MM-DD-YYYY';
  }
  return rawFmt;
}

/**
 * Detects columns containing mixed date formats (within a file or across multiple files).
 */
export function analyzeMixedDateFormats(parsedFiles) {
  const columnBuckets = new Map();

  for (const file of parsedFiles) {
    for (let colIdx = 0; colIdx < file.headers.length; colIdx += 1) {
      const header = file.headers[colIdx].replace(/^\uFEFF/, '').trim() || `Column_${colIdx + 1}`;
      const slug = normalizeHeaderSlug(header) || `column_${colIdx + 1}`;

      for (const row of file.rows) {
        const cell = row.cells[colIdx];
        if (!cell) continue;
        const rawFmt = classifyDateFormat(cell);
        if (!rawFmt) continue;

        let bucket = columnBuckets.get(slug);
        if (!bucket) {
          bucket = {
            column: header,
            headerVariants: new Set([header]),
            rawObservations: [],
            unambiguousFormats: new Set(),
          };
          columnBuckets.set(slug, bucket);
        } else {
          bucket.headerVariants.add(header);
        }

        if (!rawFmt.includes('_AMBIG_')) {
          bucket.unambiguousFormats.add(rawFmt);
        }
        bucket.rawObservations.push({
          rawFmt,
          file: file.fileName,
          rowNumber: row.rowNumber,
          csvLine: row.csvLine,
          value: cell.trim(),
        });
      }
    }
  }

  const mixedDateFormats = [];

  for (const bucket of columnBuckets.values()) {
    const formatCounts = {};
    const formatExamples = {};

    for (const obs of bucket.rawObservations) {
      const resolved = resolveAmbiguousFormat(obs.rawFmt, bucket.unambiguousFormats);
      formatCounts[resolved] = (formatCounts[resolved] ?? 0) + 1;
      if (!formatExamples[resolved]) {
        formatExamples[resolved] = {
          format: resolved,
          value: obs.value,
          file: obs.file,
          rowNumber: obs.rowNumber,
          csvLine: obs.csvLine,
        };
      }
    }

    const distinctFormats = Object.keys(formatCounts).sort();
    if (distinctFormats.length >= 2) {
      mixedDateFormats.push({
        column: bucket.column,
        headerVariants: [...bucket.headerVariants],
        formats: formatCounts,
        totalDateCells: bucket.rawObservations.length,
        examples: distinctFormats.map((f) => formatExamples[f]),
      });
    }
  }

  return mixedDateFormats;
}

function stripDigits(str) {
  return str.replace(/\d+/g, '');
}

function normalizeGeneralKey(str) {
  return str
    .toLowerCase()
    .replace(/\b(?:inc|llc|ltd|corp|corporation|co|company|plc|gmbh)\b\.?/g, ' ')
    .replace(/[^a-z0-9]/g, '');
}

function splitEmail(value) {
  const idx = value.indexOf('@');
  if (idx <= 0 || idx !== value.lastIndexOf('@') || idx === value.length - 1) return null;
  const local = value.slice(0, idx);
  const domain = value.slice(idx + 1);
  if (!domain.includes('.')) return null;
  return { local, domain };
}

function canonicalEmailLocal(local) {
  const withoutPlus = local.includes('+') ? local.slice(0, local.indexOf('+')) : local;
  return withoutPlus.replace(/\./g, '');
}

function evaluateFuzzyPair(a, b, threshold) {
  if (a === b) return null;

  // Guard against sequential numeric IDs like user1@acme.com vs user2@acme.com or ORD-1001 vs ORD-1002
  if (stripDigits(a) === stripDigits(b)) {
    return null;
  }

  const emailA = splitEmail(a);
  const emailB = splitEmail(b);

  if (emailA && emailB) {
    if (emailA.domain === emailB.domain) {
      const canonA = canonicalEmailLocal(emailA.local);
      const canonB = canonicalEmailLocal(emailB.local);
      if (canonA.length > 0 && canonA === canonB) {
        return { reason: 'email_alias', similarity: 0.96 };
      }

      const maxLocal = Math.max(emailA.local.length, emailB.local.length);
      const minLocal = Math.min(emailA.local.length, emailB.local.length);
      if (minLocal >= 4 && Math.abs(emailA.local.length - emailB.local.length) <= 2) {
        const dist = damerauLevenshtein(emailA.local, emailB.local);
        const maxAllowed = minLocal >= 8 ? 2 : 1;
        if (dist > 0 && dist <= maxAllowed) {
          const overallSim = 1 - dist / Math.max(a.length, b.length);
          const localSim = 1 - dist / maxLocal;
          if (overallSim >= threshold || (dist === 1 && localSim >= 0.75)) {
            return {
              reason: 'email_local_typo',
              similarity: Number(overallSim.toFixed(3)),
            };
          }
        }
      }
      return null;
    }

    // Identical local part with 1-character domain typo (e.g. gmial.com vs gmail.com)
    if (
      emailA.local === emailB.local &&
      Math.min(emailA.domain.length, emailB.domain.length) >= 5 &&
      Math.abs(emailA.domain.length - emailB.domain.length) <= 1
    ) {
      const dist = damerauLevenshtein(emailA.domain, emailB.domain);
      if (dist === 1) {
        const overallSim = 1 - dist / Math.max(a.length, b.length);
        return {
          reason: 'email_domain_typo',
          similarity: Number(overallSim.toFixed(3)),
        };
      }
    }
    return null;
  }

  // Non-email keys: punctuation/whitespace/business-suffix equivalence
  const normA = normalizeGeneralKey(a);
  const normB = normalizeGeneralKey(b);
  if (normA.length >= 3 && normA === normB) {
    return { reason: 'normalized_variant', similarity: 0.95 };
  }

  const minLen = Math.min(a.length, b.length);
  const maxLen = Math.max(a.length, b.length);
  if (minLen >= 5 && Math.abs(a.length - b.length) <= 2) {
    const dist = damerauLevenshtein(a, b);
    if (dist > 0 && dist <= 2) {
      const sim = 1 - dist / maxLen;
      if (sim >= threshold) {
        return {
          reason: 'typo_similarity',
          similarity: Number(sim.toFixed(3)),
        };
      }
    }
  }

  return null;
}

function findKeyColumnIndex(headers, keyName) {
  const targetExact = keyName.trim();
  const targetLower = targetExact.toLowerCase();
  const targetSlug = normalizeHeaderSlug(targetExact);

  for (let i = 0; i < headers.length; i += 1) {
    if (headers[i].replace(/^\uFEFF/, '').trim() === targetExact) return i;
  }
  for (let i = 0; i < headers.length; i += 1) {
    if (headers[i].replace(/^\uFEFF/, '').trim().toLowerCase() === targetLower) return i;
  }
  for (let i = 0; i < headers.length; i += 1) {
    if (normalizeHeaderSlug(headers[i]) === targetSlug) return i;
  }
  return -1;
}

/**
 * Finds exact and fuzzy duplicate keys across one or more CSV/TSV files.
 */
export function analyzeDuplicateKeys(parsedFiles, keyName, options = {}) {
  if (!keyName) {
    return {
      keyColumn: null,
      missingKeyFiles: [],
      exactDuplicates: [],
      fuzzyDuplicates: [],
    };
  }

  const fuzzyThreshold = options.fuzzyThreshold ?? 0.85;
  const missingKeyFiles = [];
  const occurrencesByKey = new Map();
  let matchedFiles = 0;

  for (const file of parsedFiles) {
    const colIdx = findKeyColumnIndex(file.headers, keyName);
    if (colIdx === -1) {
      missingKeyFiles.push(file.fileName);
      continue;
    }
    matchedFiles += 1;

    for (const row of file.rows) {
      const raw = row.cells[colIdx];
      if (typeof raw !== 'string') continue;
      const trimmed = raw.trim();
      if (trimmed.length === 0) continue;

      const normalized = trimmed.toLowerCase();
      let list = occurrencesByKey.get(normalized);
      if (!list) {
        list = [];
        occurrencesByKey.set(normalized, list);
      }
      list.push({
        file: file.fileName,
        rowNumber: row.rowNumber,
        csvLine: row.csvLine,
        value: trimmed,
      });
    }
  }

  if (matchedFiles === 0) {
    const available = parsedFiles.map((f) => `${f.fileName}: [${f.headers.join(', ')}]`).join('; ');
    throw new KeyColumnNotFoundError(
      `Key column "${keyName}" was not found in any input file. Available headers: ${available}`,
      { keyName },
    );
  }

  const exactDuplicates = [];
  for (const [normalizedKey, occurrences] of occurrencesByKey.entries()) {
    if (occurrences.length > 1) {
      exactDuplicates.push({
        key: normalizedKey,
        count: occurrences.length,
        occurrences,
      });
    }
  }

  // Fuzzy comparison across unique normalized keys (capped gracefully for giant files)
  const uniqueKeys = [...occurrencesByKey.keys()];
  const MAX_FUZZY_UNIQUE_KEYS = 3000;
  const keysToCompare =
    uniqueKeys.length <= MAX_FUZZY_UNIQUE_KEYS
      ? uniqueKeys
      : uniqueKeys.slice(0, MAX_FUZZY_UNIQUE_KEYS);

  const parent = keysToCompare.map((_, idx) => idx);
  const find = (x) => {
    let cur = x;
    while (parent[cur] !== cur) {
      parent[cur] = parent[parent[cur]];
      cur = parent[cur];
    }
    return cur;
  };
  const union = (a, b) => {
    const ra = find(a);
    const rb = find(b);
    if (ra !== rb) parent[rb] = ra;
  };

  const clusterMeta = new Map();

  for (let i = 0; i < keysToCompare.length; i += 1) {
    const keyA = keysToCompare[i];
    for (let j = i + 1; j < keysToCompare.length; j += 1) {
      const keyB = keysToCompare[j];
      const match = evaluateFuzzyPair(keyA, keyB, fuzzyThreshold);
      if (!match) continue;
      union(i, j);
      const pairInfo = {
        keyA,
        keyB,
        reason: match.reason,
        similarity: match.similarity,
      };
      const existing = clusterMeta.get(i) ?? [];
      existing.push(pairInfo);
      clusterMeta.set(i, existing);
    }
  }

  const clusterMembers = new Map();
  for (let i = 0; i < keysToCompare.length; i += 1) {
    const root = find(i);
    let members = clusterMembers.get(root);
    if (!members) {
      members = [];
      clusterMembers.set(root, members);
    }
    members.push(i);
  }

  const fuzzyDuplicates = [];
  for (const memberIndices of clusterMembers.values()) {
    if (memberIndices.length < 2) continue;
    const keys = memberIndices.map((idx) => keysToCompare[idx]);
    const pairs = [];
    for (const idx of memberIndices) {
      const pList = clusterMeta.get(idx);
      if (pList) pairs.push(...pList);
    }
    const bestPair = pairs.reduce(
      (best, cur) => (!best || cur.similarity > best.similarity ? cur : best),
      null,
    );
    const occurrences = [];
    for (const k of keys) {
      occurrences.push(...occurrencesByKey.get(k));
    }
    fuzzyDuplicates.push({
      reason: bestPair?.reason ?? 'typo_similarity',
      similarity: bestPair?.similarity ?? fuzzyThreshold,
      keys,
      matchedPairs: pairs.map((p) => ({
        a: p.keyA,
        b: p.keyB,
        reason: p.reason,
        similarity: p.similarity,
      })),
      occurrences,
    });
  }

  return {
    keyColumn: keyName,
    missingKeyFiles,
    exactDuplicates,
    fuzzyDuplicates,
  };
}
