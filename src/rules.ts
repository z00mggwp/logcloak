import { IBAN_LENGTHS, digitsOf, isCardNumber, isIBAN, isIPv4, isIPv6, isSSN, isTCKN } from './validators.js';

export interface Match {
  /** Start of the text to mask (inclusive). */
  start: number;
  /** End of the text to mask (exclusive). */
  end: number;
}

export interface Rule {
  /** Unique name, used in `disable`, `styles` and as the default label. */
  name: string;
  /** Text used by the `label` style: `[LABEL]`. Default: `name` upper-cased. */
  label?: string;
  /**
   * Regular expression to search for. The `g` flag is added automatically.
   * If it has a named group `v`, only that group is masked (e.g. the value in `password=...`).
   */
  pattern?: RegExp;
  /** Extra check on the masked text; return false to keep it (reduces false positives). */
  validate?: (value: string) => boolean;
  /** Custom finder, used instead of `pattern` for matches a regex alone cannot express. */
  find?: (text: string) => Iterable<Match>;
  /** Cheap pre-check: if it returns false the rule is skipped for this text. */
  quick?: (text: string) => boolean;
  /** On overlapping matches the higher priority wins, then the longer match. Default 0. */
  priority?: number;
  /** How the `partial` style renders a value. Default: keep the last 4 characters. */
  partial?: (value: string) => string;
}

export type Locale = 'TR' | 'EU' | 'US';

// ------------------------------------------------------------------ helpers

const has = (...needles: string[]) => (t: string) => needles.some((n) => t.includes(n));
const hasDigitRun = (n: number) => {
  const re = new RegExp(`\\d{${n}}|\\d[ -]\\d`);
  return (t: string) => re.test(t);
};

/** Replace every character matching `what` except the last `keep` of them. */
function keepLast(value: string, keep: number, what = /[0-9A-Za-z]/): string {
  let seen = 0;
  const total = Array.from(value).filter((c) => what.test(c)).length;
  return Array.from(value)
    .map((c) => {
      if (!what.test(c)) return c;
      seen++;
      return seen > total - keep ? c : '*';
    })
    .join('');
}

const FILE_EXTENSIONS = new Set([
  'png', 'jpg', 'jpeg', 'gif', 'svg', 'webp', 'avif', 'ico', 'bmp', 'css', 'scss', 'js', 'mjs', 'cjs',
  'ts', 'tsx', 'jsx', 'json', 'map', 'html', 'txt', 'md', 'pdf', 'woff', 'woff2', 'ttf', 'mp4', 'mp3',
]);

// ------------------------------------------------------------------ core rules

export const email: Rule = {
  name: 'email',
  quick: has('@'),
  pattern: /(?<![\w.+%-])[A-Za-z0-9][A-Za-z0-9._%+-]{0,63}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}[A-Za-z0-9])?)*\.[A-Za-z]{2,24}(?![\w-])/,
  // `icon@2x.png`, `chunk@1.2.3.js` are file names, not addresses.
  validate: (v) => !FILE_EXTENSIONS.has(v.slice(v.lastIndexOf('.') + 1).toLowerCase()),
  partial: (v) => {
    const at = v.indexOf('@');
    return `${v[0]}***${v.slice(at)}`;
  },
};

export const creditCard: Rule = {
  name: 'credit_card',
  label: 'CARD',
  priority: 2,
  quick: hasDigitRun(4),
  pattern: /(?<![\w-])(?:\d[ -]?){12,18}\d(?![\w-])/,
  validate: isCardNumber,
  partial: (v) => keepLast(v, 4, /\d/),
};

export const ipv4: Rule = {
  name: 'ipv4',
  label: 'IP',
  quick: has('.'),
  pattern: /(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\w|\.\d)/,
  validate: isIPv4,
  partial: (v) => v.split('.').slice(0, 2).join('.') + '.*.*',
};

export const ipv6: Rule = {
  name: 'ipv6',
  label: 'IP',
  quick: has(':'),
  pattern: /(?<![\w:.])(?:[0-9A-Fa-f]{0,4}:){2,7}(?:[0-9A-Fa-f]{1,4}|(?:\d{1,3}\.){3}\d{1,3})?(?![\w:])/,
  validate: isIPv6,
  partial: (v) => v.split(':').slice(0, 2).join(':') + ':****',
};

const secretPartial = (v: string) => (v.length > 12 ? `${v.slice(0, 4)}****` : '****');

/** Well-known API key / token formats. High priority, very low false-positive rate. */
export const apiKeys: Rule = {
  name: 'api_key',
  label: 'SECRET',
  priority: 5,
  pattern: new RegExp(
    [
      String.raw`\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}`, // Anthropic, OpenAI
      String.raw`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b`, // GitHub
      String.raw`\bgithub_pat_[A-Za-z0-9_]{22,}\b`,
      String.raw`\bglpat-[A-Za-z0-9_-]{20,}\b`, // GitLab
      String.raw`\bxox[abposr]-[A-Za-z0-9-]{10,}\b`, // Slack
      String.raw`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`, // AWS access key id
      String.raw`\bAIza[0-9A-Za-z_-]{35}\b`, // Google
      String.raw`\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}\b`, // Stripe
      String.raw`\bnpm_[A-Za-z0-9]{36}\b`, // npm
      String.raw`\bhf_[A-Za-z0-9]{30,}\b`, // Hugging Face
      String.raw`\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b`, // SendGrid
    ].join('|'),
  ),
  partial: secretPartial,
};

export const jwt: Rule = {
  name: 'jwt',
  label: 'JWT',
  priority: 5,
  quick: has('eyJ'),
  pattern: /\beyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}/,
  partial: secretPartial,
};

export const privateKey: Rule = {
  name: 'private_key',
  label: 'PRIVATE_KEY',
  priority: 10,
  quick: has('PRIVATE KEY'),
  pattern: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/,
};

export const bearer: Rule = {
  name: 'bearer',
  label: 'SECRET',
  priority: 4,
  quick: (t) => /bearer|basic/i.test(t),
  pattern: /\b(?:[Bb]earer|[Bb]asic)\s+(?<v>[A-Za-z0-9._~+/=-]{12,})/,
  partial: secretPartial,
};

export const urlCredentials: Rule = {
  name: 'url_credentials',
  label: 'SECRET',
  priority: 4,
  quick: has('://'),
  pattern: /\b[a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^\s/:@]+:(?<v>[^\s/@]+)@/,
};

/** `password=...`, `"api_key": "..."`, `?token=...` */
export const secretAssignment: Rule = {
  name: 'secret_assignment',
  label: 'SECRET',
  priority: 3,
  quick: (t) => /pass|pwd|secret|token|key|auth/i.test(t),
  pattern:
    /(?<![A-Za-z0-9])(?:password|passwd|pwd|pass|secret|client[_-]?secret|token|access[_-]?token|refresh[_-]?token|auth[_-]?token|api[_-]?key|apikey|access[_-]?key|secret[_-]?key|private[_-]?key)["']?\s*[:=]\s*["']?(?<v>[^\s"',;&[\]{}][^\s"',;&}]{3,})/i,
  partial: secretPartial,
};

// ------------------------------------------------------------------ TR

export const tckn: Rule = {
  name: 'tckn',
  label: 'TCKN',
  priority: 1,
  quick: hasDigitRun(11),
  pattern: /(?<![\w.,-])[1-9]\d{10}(?![\w-]|[.,]\d)/,
  validate: isTCKN,
  partial: (v) => keepLast(v, 2, /\d/),
};

export const phoneTR: Rule = {
  name: 'phone_tr',
  label: 'PHONE',
  priority: 1,
  quick: hasDigitRun(3),
  pattern: /(?<![\w+(])\(?(?:(?:\+|00)90[ .-]?|0[ .-]?)?\(?[2-5]\d{2}\)?[ .-]?\d{3}[ .-]?\d{2}[ .-]?\d{2}(?![\w])/,
  validate: (v) => {
    const t = v.trim();
    const prefixed = /^\(?(?:(?:\+|00)90|0)/.test(t);
    const national = digitsOf(t).replace(/^(?:0090|90|0)/, '');
    if (national.length !== 10) return false;
    if (prefixed) return true;
    // Without +90/0 only accept mobile numbers written with separators: "532 123 45 67"
    return national[0] === '5' && /[ .()-]/.test(t);
  },
  partial: (v) => keepLast(v, 2, /\d/),
};

// ------------------------------------------------------------------ EU / international

export const iban: Rule = {
  name: 'iban',
  label: 'IBAN',
  priority: 3,
  quick: (t) => /[A-Z]{2}\d{2}/.test(t),
  find: function* (text) {
    const re = /(?<![A-Za-z0-9])[A-Z]{2}\d{2}(?=[ -]?[A-Z0-9])/g;
    let m: RegExpExecArray | null;
    while ((m = re.exec(text))) {
      const len = IBAN_LENGTHS[m[0].slice(0, 2)];
      if (len === undefined) continue;
      // Walk forward collecting `len` alphanumerics, allowing single spaces/dashes between them.
      let i = m.index;
      let count = 0;
      while (i < text.length && count < len) {
        const c = text[i]!;
        if (/[A-Z0-9]/.test(c)) {
          count++;
          i++;
        } else if ((c === ' ' || c === '-') && /[A-Z0-9]/.test(text[i + 1] ?? '') && count >= 4) {
          i++;
        } else break;
      }
      if (count !== len || /[A-Za-z0-9]/.test(text[i] ?? '')) continue;
      if (isIBAN(text.slice(m.index, i))) {
        yield { start: m.index, end: i };
        re.lastIndex = i;
      }
    }
  },
  partial: (v) => v.slice(0, 2) + keepLast(v.slice(2), 4),
};

export const phoneIntl: Rule = {
  name: 'phone_intl',
  label: 'PHONE',
  quick: has('+'),
  pattern: /(?<![\w+])\+[1-9](?:[ .-]?\(?\d{1,4}\)?){2,6}(?![\w])/,
  validate: (v) => {
    const n = digitsOf(v).length;
    return n >= 8 && n <= 15 && !/[ .-]{2}/.test(v);
  },
  partial: (v) => keepLast(v, 2, /\d/),
};

// ------------------------------------------------------------------ US

export const ssn: Rule = {
  name: 'ssn',
  label: 'SSN',
  priority: 1,
  quick: has('-'),
  pattern: /(?<![\w-])\d{3}-\d{2}-\d{4}(?![\w-])/,
  validate: isSSN,
  partial: (v) => '***-**-' + v.slice(-4),
};

export const phoneUS: Rule = {
  name: 'phone_us',
  label: 'PHONE',
  quick: hasDigitRun(3),
  pattern: /(?<![\w+])(?:\+?1[ .-]?)?(?:\([2-9]\d{2}\)[ ]?|[2-9]\d{2}[ .-])[2-9]\d{2}[ .-]\d{4}(?![\w-])/,
  partial: (v) => keepLast(v, 2, /\d/),
};

// ------------------------------------------------------------------ presets

export const coreRules: readonly Rule[] = [
  privateKey,
  apiKeys,
  jwt,
  bearer,
  urlCredentials,
  secretAssignment,
  email,
  creditCard,
  ipv4,
  ipv6,
];

export const localeRules: Readonly<Record<Locale, readonly Rule[]>> = {
  TR: [tckn, phoneTR, iban],
  EU: [iban, phoneIntl],
  US: [ssn, phoneUS],
};

export const builtinRules = {
  email,
  creditCard,
  ipv4,
  ipv6,
  apiKeys,
  jwt,
  privateKey,
  bearer,
  urlCredentials,
  secretAssignment,
  tckn,
  phoneTR,
  iban,
  phoneIntl,
  ssn,
  phoneUS,
} as const;
