import { REDACTED, truncate } from './utils.js';

const IBAN_LENGTHS = Object.freeze({
  AD: 24, AE: 23, AL: 28, AT: 20, AZ: 28, BA: 20, BE: 16, BG: 22, BH: 22, BR: 29,
  BY: 28, CH: 21, CR: 22, CY: 28, CZ: 24, DE: 22, DK: 18, DO: 28, EE: 20, ES: 24,
  FI: 18, FO: 18, FR: 27, GB: 22, GE: 22, GI: 23, GL: 18, GR: 27, GT: 28, HR: 21,
  HU: 28, IE: 22, IL: 23, IQ: 23, IS: 26, IT: 27, JO: 30, KW: 30, KZ: 20, LB: 28,
  LC: 32, LI: 21, LT: 20, LU: 20, LV: 21, MC: 27, MD: 24, ME: 22, MK: 19, MR: 27,
  MT: 31, MU: 30, NL: 18, NO: 15, PK: 24, PL: 28, PS: 29, PT: 25, QA: 29, RO: 24,
  RS: 22, SA: 24, SC: 31, SE: 24, SI: 19, SK: 24, SM: 27, ST: 25, SV: 28, TL: 23,
  TN: 24, TR: 26, UA: 29, VA: 22, VG: 24, XK: 20,
});

const EXAMPLE_EMAIL_DOMAIN_RE =
  /(?:^|\.)(?:example\.(?:com|org|net)|test\.(?:com|org|net)|localhost|invalid|local|test|example|domain\.com|company\.com|acme\.com|foo\.com|bar\.com|placeholder\.com|users\.noreply\.github\.com|datadock-labs\.github\.io)$/i;

const EXAMPLE_EMAIL_LOCAL_RE =
  /^(?:noreply|no-reply|donotreply|example|placeholder|your[_-]?email|user|admin|test|sample|demo|john\.doe|jane\.doe)$/i;

const CARD_CANDIDATE_RE = /(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)/g;
const IBAN_CANDIDATE_RE = /\b([A-Z]{2}\d{2}(?:[ -]?[A-Z0-9]){11,30})\b/g;
const SSN_CANDIDATE_RE = /(?<!\d)((?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4})(?!\d)/g;
const EMAIL_CANDIDATE_RE = /\b([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b/g;
const PHONE_CANDIDATE_RE = /(?<!\w)(\+[1-9]\d{0,2}[\s.-]?(?:\(?\d{2,4}\)?[\s.-]?)?\d{3,4}[\s.-]?\d{3,4})(?!\d)/g;
const QUERY_PII_RE =
  /([?&](?:email|e_?mail|ssn|social_?security|iban|passport|phone|mobile|telephone|dob|birth_?date|birthdate|patient_?id|patientId|diagnosis|medical_?record|mrn|credit_?card|card_?number|card|password|token|tax_?id|national_?id)=)([^&#\s"'`)]+)/gi;

const TOKEN_REDACT_RE =
  /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,}|glpat-[A-Za-z0-9_-]{16,}|(?:AKIA|ASIA)[0-9A-Z]{16}|sk-(?:ant-|proj-)?[A-Za-z0-9_-]{16,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{20,})\b/g;

export function isValidLuhn(raw) {
  const digits = String(raw || '').replace(/[\s-]/g, '');
  if (!/^\d{13,19}$/.test(digits)) return false;
  if (/^(\d)\1+$/.test(digits)) return false;

  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let d = digits.charCodeAt(i) - 48;
    if (shouldDouble) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

export function looksLikeCardNetwork(raw) {
  const digits = String(raw || '').replace(/[\s-]/g, '');
  if (/^4\d{12}(?:\d{3})?(?:\d{3})?$/.test(digits)) return true;
  if (/^(?:5[1-5]\d{14}|2(?:22[1-9]|2[3-9]\d|[3-6]\d{2}|7(?:[01]\d|20))\d{12})$/.test(digits)) return true;
  if (/^3[47]\d{13}$/.test(digits)) return true;
  if (/^(?:6011\d{12}|65\d{14}|64[4-9]\d{13})$/.test(digits)) return true;
  if (/^35(?:2[89]|[3-8]\d)\d{12}$/.test(digits)) return true;
  return false;
}

export function isValidIban(raw) {
  const clean = String(raw || '').replace(/[\s-]/g, '').toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(clean)) return false;
  const country = clean.slice(0, 2);
  const expectedLen = IBAN_LENGTHS[country];
  if (!expectedLen || clean.length !== expectedLen) return false;

  const rearranged = `${clean.slice(4)}${clean.slice(0, 4)}`;
  let remainder = 0;
  for (let i = 0; i < rearranged.length; i += 1) {
    const code = rearranged.charCodeAt(i);
    if (code >= 48 && code <= 57) {
      remainder = (remainder * 10 + (code - 48)) % 97;
    } else if (code >= 65 && code <= 90) {
      const val = code - 55;
      remainder = (remainder * 100 + val) % 97;
    } else {
      return false;
    }
  }
  return remainder === 1;
}

export function isValidUsSsn(raw) {
  const s = String(raw || '').trim();
  return /^(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}$/.test(s);
}

export function isExampleEmail(email) {
  const clean = String(email || '').trim().toLowerCase();
  const at = clean.indexOf('@');
  if (at <= 0) return true;
  const local = clean.slice(0, at);
  const domain = clean.slice(at + 1);
  if (EXAMPLE_EMAIL_DOMAIN_RE.test(domain)) return true;
  if (EXAMPLE_EMAIL_LOCAL_RE.test(local)) return true;
  if (domain.includes('example') || domain.includes('placeholder') || domain.includes('yourcompany')) return true;
  return false;
}

export function isExamplePhone(phone) {
  const digits = String(phone || '').replace(/\D/g, '');
  if (digits.length < 9 || digits.length > 15) return true;
  if (/^1?\d{3}55501\d{2}$/.test(digits)) return true;
  if (/^(\d)\1+$/.test(digits)) return true;
  if (/12345678/.test(digits) || /0000000/.test(digits)) return true;
  return false;
}

export function detectPiiFixturesInLine(line, { allowExampleFixtures = true } = {}) {
  const text = String(line || '');
  const hits = [];
  if (!text.trim()) return hits;

  CARD_CANDIDATE_RE.lastIndex = 0;
  let m;
  while ((m = CARD_CANDIDATE_RE.exec(text)) !== null) {
    const raw = m[0].trim();
    if (looksLikeCardNetwork(raw) && isValidLuhn(raw)) {
      hits.push({ kind: 'payment card (Luhn-valid PAN)', column: m.index + 1 });
      break;
    }
  }

  IBAN_CANDIDATE_RE.lastIndex = 0;
  while ((m = IBAN_CANDIDATE_RE.exec(text)) !== null) {
    const raw = m[1];
    if (isValidIban(raw)) {
      hits.push({ kind: 'IBAN (mod-97 valid)', column: m.index + 1 });
      break;
    }
  }

  SSN_CANDIDATE_RE.lastIndex = 0;
  while ((m = SSN_CANDIDATE_RE.exec(text)) !== null) {
    const raw = m[1];
    if (isValidUsSsn(raw)) {
      hits.push({ kind: 'US SSN', column: m.index + 1 });
      break;
    }
  }

  EMAIL_CANDIDATE_RE.lastIndex = 0;
  while ((m = EMAIL_CANDIDATE_RE.exec(text)) !== null) {
    const raw = m[1];
    const prev = text.slice(Math.max(0, m.index - 4), m.index);
    const next = text.slice(m.index + raw.length, m.index + raw.length + 1);
    if (prev.includes('ssh') || next === ':') continue;
    if (allowExampleFixtures && isExampleEmail(raw)) continue;
    hits.push({ kind: 'email address', column: m.index + 1 });
    break;
  }

  PHONE_CANDIDATE_RE.lastIndex = 0;
  while ((m = PHONE_CANDIDATE_RE.exec(text)) !== null) {
    const raw = m[1];
    if (allowExampleFixtures && isExamplePhone(raw)) continue;
    hits.push({ kind: 'phone number', column: m.index + 1 });
    break;
  }

  return hits;
}

export function redactPii(raw) {
  let out = String(raw ?? '');
  if (!out) return '';

  out = out.replace(QUERY_PII_RE, `$1${REDACTED}`);
  out = out.replace(TOKEN_REDACT_RE, REDACTED);

  out = out.replace(CARD_CANDIDATE_RE, (match) => {
    const trimmed = match.trim();
    if (looksLikeCardNetwork(trimmed) && isValidLuhn(trimmed)) {
      return REDACTED;
    }
    return match;
  });

  out = out.replace(IBAN_CANDIDATE_RE, (match) => (isValidIban(match) ? REDACTED : match));
  out = out.replace(SSN_CANDIDATE_RE, (match) => (isValidUsSsn(match) ? REDACTED : match));
  out = out.replace(EMAIL_CANDIDATE_RE, (match) => (isExampleEmail(match) ? match : REDACTED));
  out = out.replace(PHONE_CANDIDATE_RE, (match) => (isExamplePhone(match) ? match : REDACTED));
  out = out.replace(/\bBearer\s+[A-Za-z0-9._\-+/=]{16,}/gi, `Bearer ${REDACTED}`);

  return truncate(out.trim(), 160);
}

export function redactFinding(finding) {
  return {
    ...finding,
    message: redactPii(finding.message),
    evidence: redactPii(finding.evidence),
  };
}
