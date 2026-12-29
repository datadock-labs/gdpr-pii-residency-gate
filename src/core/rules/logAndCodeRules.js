import { detectPiiFixturesInLine, redactPii } from '../redactor.js';
import {
  createFinding,
  getExtension,
  isCommentLine,
  isRegexDefinitionLine,
  parseInlineSuppression,
} from '../utils.js';
import { RULE_MAP } from './catalog.js';

const CODE_EXTS = new Set([
  '.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx',
  '.py', '.java', '.kt', '.go', '.cs', '.rb', '.php',
]);
const CONFIG_EXTS = new Set(['.tf', '.hcl', '.yml', '.yaml', '.json', '.env', '.env.example', '.properties', '.toml']);
const GRAPHQL_EXTS = new Set(['.graphql', '.gql']);

const LOG_SINK_RE =
  /\b(?:(?:[A-Za-z_][A-Za-z0-9_]*\.)?(?:logger|log|logging|console|Rails\.logger)\.(?:info|debug|warn|warning|error|trace|log|fatal|critical|Printf|Println|Print)|_?logger\.Log(?:Information|Debug|Warning|Error|Trace|Critical)|Log::(?:info|debug|warning|error|critical)|System\.out\.print(?:ln)?|error_log|puts)\s*(?:\(|\s)/;

const REDACTION_HELPER_RE =
  /\b(?:redact|redacted|mask|masked|hash|hashed|sha256|hmac|anonymiz|sanitiz|scrub|obfuscat|pseudonymiz|deidentif|last4|truncateEmail)\w*/i;

const PII_FIELD_NAMES =
  'email|e_?mail|ssn|social_?security(?:_?number)?|iban|passport(?:_?number)?|phone(?:_?number)?|mobile|telephone|birth_?date|birthdate|dob|date_?of_?birth|patient(?:_?id|_?name)?|patientid|diagnosis|medical_?record(?:_?id)?|mrn|credit_?card|card_?number|pan|cvv|password|passwd|auth_?token|access_?token|refresh_?token|tax_?id|taxid|tin|national_?id|nin';

const PII_LOG_VAR_RE = new RegExp(`\\b(${PII_FIELD_NAMES})\\b`, 'i');

const WHOLE_ENTITY_LOG_RE =
  /\b(?:req\.body|request\.body|request\.json|req\.json|ctx\.request\.body|r\.Body)\b|JSON\.stringify\(\s*(?:user|patient|customer|account|profile|member|req\.body|request\.body|currentUser)\s*\)|json\.dumps\(\s*(?:user|patient|customer|account|profile|request\.json|req\.body)\b|fmt\.Sprintf\(\s*["']%\+v["']\s*,\s*(?:user|patient|customer|profile|account)\b|(?:[,\(]\s*)(?:user|patient|customer|currentUser|current_user|patientRecord|customerData)\s*(?:[,\)])/i;

const QUERY_PII_RE =
  /[?&](email|e_?mail|ssn|social_?security|iban|passport|phone|mobile|telephone|dob|birth_?date|birthdate|patient_?id|patientId|diagnosis|medical_?record|mrn|credit_?card|card_?number|card|password|token|tax_?id|national_?id)=/i;

const SEARCH_PARAMS_PII_RE =
  /(?:searchParams|params|query)\.(?:set|append)\(\s*["'](email|ssn|iban|passport|phone|dob|birthDate|patient_id|patientId|diagnosis|medicalRecord|creditCard|password|token|taxId)["']/i;

const SQL_SELECT_STAR_PII_RE =
  /\bSELECT\s+\*\s+FROM\s+["`[]?(?:\w+\.)?(\w*(?:users?|patients?|customers?|accounts?|profiles?|members?|payments?|medical_?records?|employees?)\w*)["`\]]?\b/i;

const DTO_CLASS_RE =
  /\b(?:class|data\s+class|interface|record)\s+([A-Za-z_][A-Za-z0-9_]*)\b|\btype\s+([A-Z][A-Za-z0-9_]*)\s+(?:struct\b|\{)/;

const DTO_SENSITIVE_FIELD_RE =
  /\b(ssn|social_?security|iban|passport(?:_?number)?|dob|birth_?date|birthdate|credit_?card|card_?number|diagnosis|medical_?record|mrn|password|tax_?id|national_?id)\b/i;

const DTO_EXCLUSION_RE =
  /@JsonIgnore|Access\.WRITE_ONLY|writeOnly|exclude\s*[:=]|SensitiveData|@Transient|\[JsonIgnore\]|json:\s*"-"|serde\(\s*skip|repr\s*=\s*False|select\s*:\s*false|\bhidden\b|@Exclude|\$hidden|@redact|@masked|@auth|redact|mask/i;

const TO_STRING_START_RE =
  /\b(?:(?:public|override|virtual)?\s*(?:String\s+|string\s+|fun\s+|def\s+)?(?:toString|__str__|__repr__)\s*\([^)]*\)|func\s+\([^)]+\)\s+String\s*\(\s*\))/;

const LOGGER_SETUP_RE =
  /\b(?:pino\s*\(|winston\.createLogger\s*\(|bunyan\.createLogger\s*\(|structlog\.configure\s*\(|logging\.basicConfig\s*\(|zap\.NewProduction\s*\(|new\s+LoggerConfiguration\s*\()/;

const LOGGER_SANITIZER_RE =
  /\b(?:redact|censor|\[REDACTED\]|sanitize|scrub|mask|filter|processors|format\.combine|PiiRedactor|Destructure)\b/i;

const ANALYTICS_SDK_RE =
  /\b(?:hotjar|fullstory|mixpanel|analytics\.load|segment\.com\/analytics|googletagmanager\.com|connect\.facebook\.net|clarity\.ms|microsoft\.clarity|amplitude\.init|heap\.load|logrocket\.init)\b|@segment\/analytics|\b(?:gtag|fbq)\s*\(/i;

const CONSENT_GATE_RE =
  /\b(?:\w*consent\w*|usercentrics|onetrust|cookiebot|cmp|tcf|opt_?in|analytics_?allowed|accept_?analytics|tracking_?enabled)\b/i;

const RAW_ERROR_RESPONSE_RE =
  /res(?:\.status\([^)]*\))?\.(?:send|json)\(\s*(?:err|error|err\.stack|err\.message|e\.stack|exception|ex)\b|jsonify\(\s*[^)]*(?:str\(e\)|str\(err\)|traceback\.format_exc)|traceback\.format_exc\([^)]*\)|\.printStackTrace\(\)|StatusCode\(\s*500\s*,\s*(?:ex\.ToString\(\)|ex\.StackTrace|ex\.Message)|ex\.StackTrace|w\.Write\(\s*\[\]byte\(\s*err\.Error\(\)|render\s+json:\s*\{[^}]*(?:backtrace|exception\.message|e\.message)/i;

const DEBUG_ERROR_CONFIG_RE =
  /(?:["']?(?:includeStackTrace|showErrorDetails|exposeStackTrace|show_error_details|stackTrace|debug_errors)["']?\s*[:=]\s*(?:true|"true"|'true')|\bDEBUG\s*=\s*(?:true|True|1)\b)/;

const LLM_CALL_RE =
  /\b(?:chat\.completions\.create|messages\.create|invoke_model|generate_content|responses\.create|generateText|streamText)\s*\(/;

const COOKIE_CALL_RE =
  /\b(?:res\.cookie|reply\.setCookie|cookies\(\)\.set|response\.set_cookie|resp\.set_cookie|set_cookie|new\s+Cookie|ResponseCookie\.from|http\.SetCookie|&http\.Cookie|Response\.Cookies\.Append|setcookie|setrawcookie)\s*[\(\{]|document\.cookie\s*=/;

const MODEL_NAME_RE =
  /\b(?:class|data\s+class|interface|record|struct|CREATE\s+TABLE)\s+(?:IF\s+NOT\s+EXISTS\s+)?["`[]?(?:\w+\.)?(\w*(?:user|patient|customer|member|profile|person|account)\w*)["`\]]?\b/i;

const GOVERNANCE_MARKER_RE =
  /\b(?:@DataClassification|@GDPR|@PersonalData|lawful_?basis|data_?classification|classification|dpia|data_?residency|gdpr_?basis|privacy_?impact)\b/i;

const ERASURE_HOOK_RE =
  /\b(?:deleteUser|deletePatient|deleteCustomer|deleteAccount|anonymize|anonymise|eraseUser|eraseData|forgetUser|purgeUser|rightToErasure|gdprDelete|deleted_at|anonymized_at|erased_at|is_deleted)\b/i;

export function scanLogAndCodeRules(relPath, content, opts = {}) {
  const ext = getExtension(relPath);
  const allowExampleFixtures = opts.allowExampleFixtures !== false;
  const lines = content.split('\n');
  const findings = [];

  const isCodeFile = CODE_EXTS.has(ext);
  const isConfigFile = CONFIG_EXTS.has(ext);
  const isSqlFile = ext === '.sql';
  const isGraphqlFile = GRAPHQL_EXTS.has(ext);

  const fileHasConsentGate = CONSENT_GATE_RE.test(content);
  const fileHasGovernance = GOVERNANCE_MARKER_RE.test(content);
  const fileHasErasure = ERASURE_HOOK_RE.test(content);

  let inModelClass = false;
  let modelName = '';
  let modelStartLine = 0;
  let dtoBraceDepth = 0;
  let inToString = false;
  let toStringEndLine = 0;
  let reportedModelGovernance = false;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const lineNo = i + 1;
    const trimmed = line.trim();
    if (!trimmed) continue;

    const comment = isCommentLine(line, ext);
    if (comment || isRegexDefinitionLine(line)) continue;

    // PII-001 & PII-002: Unredacted PII/PHI variable or whole entity logged
    if (isCodeFile && LOG_SINK_RE.test(line)) {
      const hasRedaction = REDACTION_HELPER_RE.test(line);
      if (!hasRedaction) {
        const entityMatch = line.match(WHOLE_ENTITY_LOG_RE);
        if (entityMatch) {
          const matchedToken = entityMatch[0];
          const isSafeScalar =
            /\.\s*(?:id|uuid|count|length|size|status|role|type)\b/i.test(line) &&
            !/\b(?:req\.body|request\.body|request\.json|req\.json|JSON\.stringify|json\.dumps)\b/i.test(line);
          if (!isSafeScalar && !parseInlineSuppression(lines, i, 'PII-002')) {
            findings.push(
              createFinding(RULE_MAP.get('PII-002'), {
                file: relPath,
                line: lineNo,
                column: Math.max(1, (entityMatch.index ?? 0) + 1),
                message: `Entire entity or request body (${redactPii(matchedToken.trim())}) logged directly without redaction or allowlisting.`,
                evidence: redactPii(trimmed),
              }),
            );
          }
        } else {
          const piiMatch = line.match(PII_LOG_VAR_RE);
          if (piiMatch && !parseInlineSuppression(lines, i, 'PII-001')) {
            findings.push(
              createFinding(RULE_MAP.get('PII-001'), {
                file: relPath,
                line: lineNo,
                column: Math.max(1, (piiMatch.index ?? 0) + 1),
                message: `Unredacted PII/PHI field '${piiMatch[1]}' written to logs.`,
                evidence: redactPii(trimmed),
              }),
            );
          }
        }
      }
    }

    // PII-003 (SQL SELECT * on personal-data tables)
    if ((isSqlFile || isCodeFile) && SQL_SELECT_STAR_PII_RE.test(line)) {
      const m = line.match(SQL_SELECT_STAR_PII_RE);
      if (m && !parseInlineSuppression(lines, i, 'PII-003')) {
        findings.push(
          createFinding(RULE_MAP.get('PII-003'), {
            file: relPath,
            line: lineNo,
            column: Math.max(1, (m.index ?? 0) + 1),
            message: `Unbounded 'SELECT *' on personal-data table '${m[1]}' risks exposing unmasked PII/PHI columns.`,
            evidence: redactPii(trimmed),
          }),
        );
      }
    }

    // PII-003 (DTO/ORM/GraphQL sensitive field serialization)
    if (isCodeFile || isGraphqlFile) {
      if (DTO_CLASS_RE.test(line)) {
        const m = line.match(DTO_CLASS_RE);
        const clsName = m ? (m[1] || m[2] || '') : '';
        const isDtoLike = /(?:Dto|DTO|Entity|Model|Response|User|Patient|Customer|Profile|Person|Account|Member)/i.test(clsName);
        if (isDtoLike) {
          inModelClass = true;
          modelName = clsName;
          modelStartLine = lineNo;
          dtoBraceDepth = (line.match(/\{/g) || []).length - (line.match(/\}/g) || []).length;
          if (dtoBraceDepth < 0) dtoBraceDepth = 0;
        }
      } else if (inModelClass) {
        dtoBraceDepth += (line.match(/\{/g) || []).length - (line.match(/\}/g) || []).length;
        if (
          dtoBraceDepth <= 0 &&
          (isGraphqlFile || ['.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.java', '.kt', '.go', '.cs', '.php'].includes(ext))
        ) {
          if (trimmed.includes('}')) inModelClass = false;
        }
      }

      if (isCodeFile && TO_STRING_START_RE.test(line)) {
        inToString = true;
        toStringEndLine = lineNo + 8;
      } else if (inToString && lineNo > toStringEndLine) {
        inToString = false;
      }

      if (inToString) {
        const fieldMatch = line.match(DTO_SENSITIVE_FIELD_RE) || line.match(/\b(email|phone)\b/i);
        if (fieldMatch && !REDACTION_HELPER_RE.test(line) && !TO_STRING_START_RE.test(line)) {
          if (!parseInlineSuppression(lines, i, 'PII-003')) {
            findings.push(
              createFinding(RULE_MAP.get('PII-003'), {
                file: relPath,
                line: lineNo,
                column: Math.max(1, (fieldMatch.index ?? 0) + 1),
                message: `Sensitive PII/PHI field '${fieldMatch[1]}' exposed inside toString()/string formatter without redaction.`,
                evidence: redactPii(trimmed),
              }),
            );
          }
          inToString = false;
        }
      } else if (inModelClass && lineNo > modelStartLine) {
        const fieldMatch = line.match(DTO_SENSITIVE_FIELD_RE);
        if (fieldMatch) {
          const isFieldDecl =
            isGraphqlFile ||
            /[:=;]\s*/.test(line) ||
            /\b(?:private|public|protected|val|var|string|String|str|Optional)\b/.test(line) ||
            /json:"/.test(line);
          const isMethodCall = /\b(?:return|logger|console|print|if|assert)\b/.test(trimmed);
          if (isFieldDecl && !isMethodCall) {
            const window = lines.slice(Math.max(0, i - 2), i + 1).join('\n');
            if (!DTO_EXCLUSION_RE.test(window) && !parseInlineSuppression(lines, i, 'PII-003')) {
              findings.push(
                createFinding(RULE_MAP.get('PII-003'), {
                  file: relPath,
                  line: lineNo,
                  column: Math.max(1, (fieldMatch.index ?? 0) + 1),
                  message: `Sensitive field '${fieldMatch[1]}' in ${modelName || 'DTO/type'} lacks redaction/exclusion annotation.`,
                  evidence: redactPii(trimmed),
                }),
              );
            }
          }
        }
      }
    }

    // PII-004: Hardcoded real-format PII/PHI fixtures (ALWAYS [REDACTED])
    const fixtureHits = detectPiiFixturesInLine(line, { allowExampleFixtures });
    for (const hit of fixtureHits) {
      if (!parseInlineSuppression(lines, i, 'PII-004')) {
        findings.push(
          createFinding(RULE_MAP.get('PII-004'), {
            file: relPath,
            line: lineNo,
            column: hit.column,
            message: `Hardcoded real-format ${hit.kind} detected in source/fixture file: [REDACTED].`,
            evidence: redactPii(trimmed),
          }),
        );
      }
    }

    // PII-006 (code slice): localStorage / sessionStorage storing PII/PHI/tokens
    if (isCodeFile) {
      const webStorageMatch = line.match(
        /\b(?:localStorage|sessionStorage)\.setItem\(\s*["'`]([^"'`]*(?:email|ssn|iban|passport|phone|dob|birth|patient|diagnosis|medical|credit|card|tax|token|jwt|auth|session|user|customer|profile|password)[^"'`]*)["'`]/i,
      );
      if (webStorageMatch && !parseInlineSuppression(lines, i, 'PII-006')) {
        findings.push(
          createFinding(RULE_MAP.get('PII-006'), {
            file: relPath,
            line: lineNo,
            column: Math.max(1, (webStorageMatch.index ?? 0) + 1),
            message: `Sensitive PII/PHI or token key '${webStorageMatch[1]}' stored in browser Web Storage.`,
            evidence: redactPii(trimmed),
          }),
        );
      }
    }

    // PII-008: Raw PII/PHI passed in URL query strings
    const qMatch = line.match(QUERY_PII_RE);
    if (qMatch && !parseInlineSuppression(lines, i, 'PII-008')) {
      findings.push(
        createFinding(RULE_MAP.get('PII-008'), {
          file: relPath,
          line: lineNo,
          column: Math.max(1, (qMatch.index ?? 0) + 1),
          message: `PII/PHI parameter '${qMatch[1]}' passed in URL query string (value masked as [REDACTED]).`,
          evidence: redactPii(trimmed),
        }),
      );
    } else if (isCodeFile) {
      const spMatch = line.match(SEARCH_PARAMS_PII_RE);
      if (spMatch && !parseInlineSuppression(lines, i, 'PII-008')) {
        findings.push(
          createFinding(RULE_MAP.get('PII-008'), {
            file: relPath,
            line: lineNo,
            column: Math.max(1, (spMatch.index ?? 0) + 1),
            message: `PII/PHI parameter '${spMatch[1]}' appended to URL query parameters.`,
            evidence: redactPii(trimmed),
          }),
        );
      }
    }

    // PII-009: Missing [REDACTED] log sanitizer on structured logger initialization
    if (isCodeFile && LOGGER_SETUP_RE.test(line)) {
      const setupWindow = lines.slice(i, Math.min(lines.length, i + 12)).join('\n');
      if (!LOGGER_SANITIZER_RE.test(setupWindow) && !parseInlineSuppression(lines, i, 'PII-009')) {
        findings.push(
          createFinding(RULE_MAP.get('PII-009'), {
            file: relPath,
            line: lineNo,
            column: 1,
            message: 'Structured logger initialized without redact/censor paths or [REDACTED] log sanitizer middleware.',
            evidence: redactPii(trimmed),
          }),
        );
      }
    }

    // PII-010: Unmasked PII/PHI sent to external LLM/AI SDK prompts
    if (isCodeFile && LLM_CALL_RE.test(line) && !/^\s*(?:import|from|require\()/.test(line)) {
      const callWindow = lines.slice(i, Math.min(lines.length, i + 12)).join('\n');
      const piiInPrompt =
        callWindow.match(PII_LOG_VAR_RE) || callWindow.match(/\b(?:patient|customer|req\.body|request\.json)\b/i);
      if (piiInPrompt && !REDACTION_HELPER_RE.test(callWindow) && !parseInlineSuppression(lines, i, 'PII-010')) {
        findings.push(
          createFinding(RULE_MAP.get('PII-010'), {
            file: relPath,
            line: lineNo,
            column: 1,
            message: `Unmasked PII/PHI ('${piiInPrompt[0]}') passed to external LLM/AI SDK call without redaction helper.`,
            evidence: redactPii(trimmed),
          }),
        );
      }
    }

    // PII-012: Third-party analytics / session-replay SDK without consent gate
    if ((isCodeFile || isConfigFile) && ANALYTICS_SDK_RE.test(line)) {
      const nearby = lines.slice(Math.max(0, i - 8), Math.min(lines.length, i + 4)).join('\n');
      if (!CONSENT_GATE_RE.test(nearby) && !fileHasConsentGate && !parseInlineSuppression(lines, i, 'PII-012')) {
        const m = line.match(ANALYTICS_SDK_RE);
        findings.push(
          createFinding(RULE_MAP.get('PII-012'), {
            file: relPath,
            line: lineNo,
            column: Math.max(1, (m?.index ?? 0) + 1),
            message: `Third-party analytics/session-replay SDK ('${m ? m[0] : 'analytics'}') embedded without a GDPR consent-gate check.`,
            evidence: redactPii(trimmed),
          }),
        );
      }
    }

    // PII-013: Insecure cookie flags OR raw exception/stack trace returned to client
    if (isCodeFile && COOKIE_CALL_RE.test(line)) {
      const window = lines.slice(i, Math.min(lines.length, i + 10)).join('\n');
      const missing = [];
      const disabledSecure = /\bsecure\s*[:=]\s*false\b/i.test(window) || /\.setSecure\(\s*false\s*\)/i.test(window);
      const disabledHttpOnly = /\bhttp_?only\s*[:=]\s*false\b/i.test(window) || /\.setHttpOnly\(\s*false\s*\)/i.test(window);
      const hasSecure = !disabledSecure && /\bsecure\b/i.test(window);
      const hasHttpOnly = !disabledHttpOnly && /\bhttp_?only\b/i.test(window);
      const hasSameSite = /\bsame_?site\b/i.test(window) || /SameSite/i.test(window);

      if (!hasSecure) missing.push(disabledSecure ? 'Secure (explicitly false)' : 'Secure');
      if (!hasHttpOnly) missing.push(disabledHttpOnly ? 'HttpOnly (explicitly false)' : 'HttpOnly');
      if (!hasSameSite) missing.push('SameSite');

      if (missing.length > 0 && !parseInlineSuppression(lines, i, 'PII-013')) {
        findings.push(
          createFinding(RULE_MAP.get('PII-013'), {
            file: relPath,
            line: lineNo,
            column: 1,
            message: `Cookie missing security attribute(s): ${missing.join(', ')}.`,
            evidence: redactPii(trimmed),
          }),
        );
      }
    } else if (isCodeFile && RAW_ERROR_RESPONSE_RE.test(line) && !parseInlineSuppression(lines, i, 'PII-013')) {
      const m = line.match(RAW_ERROR_RESPONSE_RE);
      findings.push(
        createFinding(RULE_MAP.get('PII-013'), {
          file: relPath,
          line: lineNo,
          column: Math.max(1, (m?.index ?? 0) + 1),
          message: 'Raw exception, stack trace, or internal error returned directly to HTTP client.',
          evidence: redactPii(trimmed),
        }),
      );
    } else if (isConfigFile && DEBUG_ERROR_CONFIG_RE.test(line) && !parseInlineSuppression(lines, i, 'PII-013')) {
      findings.push(
        createFinding(RULE_MAP.get('PII-013'), {
          file: relPath,
          line: lineNo,
          column: 1,
          message: 'Verbose debug/stack-trace error exposure enabled in configuration.',
          evidence: redactPii(trimmed),
        }),
      );
    }

    // PII-014 (Code model or SQL table governance)
    if (!reportedModelGovernance && isCodeFile && MODEL_NAME_RE.test(line)) {
      const m = line.match(MODEL_NAME_RE);
      const entityName = m ? m[1] : '';
      const lookahead = lines.slice(i, Math.min(lines.length, i + 30)).join('\n');
      const hasPiiInModel = new RegExp(`\\b(${PII_FIELD_NAMES})\\b`, 'i').test(lookahead);
      if (entityName && hasPiiInModel && !fileHasGovernance && !fileHasErasure && !parseInlineSuppression(lines, i, 'PII-014')) {
        findings.push(
          createFinding(RULE_MAP.get('PII-014'), {
            file: relPath,
            line: lineNo,
            column: 1,
            message: `Personal-data model '${entityName}' lacks GDPR lawful-basis/data-classification marker and erasure hook (deleteUser/anonymize).`,
            evidence: redactPii(trimmed),
          }),
        );
        reportedModelGovernance = true;
      }
    }

    if (!reportedModelGovernance && isSqlFile && /CREATE\s+TABLE/i.test(line) && MODEL_NAME_RE.test(line)) {
      const m = line.match(MODEL_NAME_RE);
      const tableName = m ? m[1] : '';
      const tableSlice = lines.slice(i, Math.min(lines.length, i + 40)).join('\n');
      const hasPiiCol = new RegExp(`\\b(${PII_FIELD_NAMES})\\b`, 'i').test(tableSlice);
      if (tableName && hasPiiCol && !fileHasGovernance && !fileHasErasure && !parseInlineSuppression(lines, i, 'PII-014')) {
        findings.push(
          createFinding(RULE_MAP.get('PII-014'), {
            file: relPath,
            line: lineNo,
            column: 1,
            message: `SQL personal-data table '${tableName}' lacks data-classification/lawful-basis metadata or soft-delete/erasure column (deleted_at/anonymized_at).`,
            evidence: redactPii(trimmed),
          }),
        );
        reportedModelGovernance = true;
      }
    }
  }

  return findings;
}
