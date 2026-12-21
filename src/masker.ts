import { coreRules, localeRules, type Locale, type Match, type Rule } from './rules.js';

/**
 * How a detected value is replaced:
 * - `label`   (default) `[EMAIL]`, `[CARD]`, `[TCKN]` ...
 * - `partial` keeps a small, non-identifying part: `j***@example.com`, `************1111`
 * - `full`    same-length asterisks
 * - a function `(value, rule) => replacement` (e.g. to hash values)
 */
export type MaskStyle = 'label' | 'partial' | 'full' | ((value: string, rule: Rule) => string);

export interface MaskOptions {
  /** Country rule sets to enable in addition to the core rules. Default: all (`TR`, `EU`, `US`). */
  locales?: readonly Locale[];
  /** Your own rules, added to the built-in ones. */
  rules?: readonly Rule[];
  /** Names of built-in or custom rules to turn off, e.g. `['ipv4']`. */
  disable?: readonly string[];
  /** Default replacement style. */
  style?: MaskStyle;
  /** Per-rule style overrides, e.g. `{ email: 'partial' }`. */
  styles?: Readonly<Record<string, MaskStyle>>;
  /** Values that must never be masked (exact strings or regexes), e.g. your support address. */
  allow?: readonly (string | RegExp)[];
  /**
   * Object keys whose values are always fully redacted by `maskObject()`, regardless of content.
   * Matching ignores case, `-` and `_`. Set to `[]` to disable. Default: see `DEFAULT_SENSITIVE_KEYS`.
   */
  sensitiveKeys?: readonly (string | RegExp)[];
  /** Replacement for values of sensitive keys. Default `[REDACTED]`. */
  redactedText?: string;
  /** Maximum depth for `maskObject()`. Default 10. */
  maxDepth?: number;
}

export const DEFAULT_SENSITIVE_KEYS: readonly string[] = [
  'password', 'passwd', 'pwd', 'pass', 'secret', 'token', 'accesstoken', 'refreshtoken', 'idtoken',
  'apikey', 'xapikey', 'apisecret', 'xauthtoken', 'authorization', 'proxyauthorization', 'cookie', 'setcookie', 'clientsecret',
  'privatekey', 'secretkey', 'sessionid', 'creditcard', 'cardnumber', 'cvv', 'cvc', 'pin', 'iban',
  'tckn', 'ssn', 'otp',
];

export interface Masker {
  /** Masks personal data and secrets in a string. */
  mask(text: string): string;
  /** Deep-copies a value, masking every string and redacting sensitive keys. */
  maskObject<T>(value: T): T;
  /** `mask()` for strings, `maskObject()` for everything else. */
  maskValue<T>(value: T): T;
  /** Returns what would be masked, without changing the text. Useful for audits and tests. */
  detect(text: string): Detection[];
  /**
   * Creates a reversible vault for LLM prompts: `cloak()` replaces each value with a stable
   * placeholder such as `[EMAIL_1]`, `uncloak()` puts the original values back into the model's answer.
   */
  createVault(): Vault;
}

/** Reversible masking for LLM round-trips. Keep one vault per conversation. */
export interface Vault {
  /** Replaces personal data with placeholders. The same value always gets the same placeholder. */
  cloak(text: string): string;
  /** Deep version of `cloak()` for message arrays / objects. Sensitive keys are still redacted irreversibly. */
  cloakObject<T>(value: T): T;
  /** Replaces placeholders created by this vault with the original values. Unknown placeholders are left as-is. */
  uncloak(text: string): string;
  /** Deep version of `uncloak()`. */
  uncloakObject<T>(value: T): T;
  /** Placeholder -> original value. Do not log this. */
  readonly entries: ReadonlyMap<string, string>;
}

export interface Detection {
  rule: string;
  value: string;
  start: number;
  end: number;
}

interface CompiledRule {
  rule: Rule;
  re?: RegExp;
  grouped: boolean;
  priority: number;
}

interface Hit extends Match {
  /** Full match span, used for overlap resolution. */
  outerStart: number;
  outerEnd: number;
  c: CompiledRule;
}

function compile(rule: Rule): CompiledRule {
  if (!rule.pattern && !rule.find) throw new TypeError(`Rule "${rule.name}" needs a pattern or a find function`);
  let re: RegExp | undefined;
  let grouped = false;
  if (rule.pattern) {
    grouped = rule.pattern.source.includes('(?<v>');
    let flags = rule.pattern.flags.replace(/[gyd]/g, '') + 'g';
    if (grouped) flags += 'd';
    re = new RegExp(rule.pattern.source, flags);
  }
  return { rule, re, grouped, priority: rule.priority ?? 0 };
}

const normKey = (k: string) => k.toLowerCase().replace(/[-_\s]/g, '');

/** Creates a reusable masker. Compile once, use for every log line. */
export function createMasker(options: MaskOptions = {}): Masker {
  const locales = options.locales ?? (['TR', 'EU', 'US'] as const);
  const disabled = new Set(options.disable ?? []);
  const seen = new Set<string>();
  const rules: Rule[] = [];
  for (const r of [...coreRules, ...locales.flatMap((l) => localeRules[l] ?? []), ...(options.rules ?? [])]) {
    if (disabled.has(r.name) || seen.has(r.name)) continue;
    seen.add(r.name);
    rules.push(r);
  }
  const compiled = rules.map(compile);
  const style = options.style ?? 'label';
  const styles = options.styles ?? {};
  const allow = options.allow ?? [];
  const redacted = options.redactedText ?? '[REDACTED]';
  const maxDepth = options.maxDepth ?? 10;

  const keyStrings = new Set<string>();
  const keyRegexes: RegExp[] = [];
  for (const k of options.sensitiveKeys ?? DEFAULT_SENSITIVE_KEYS) {
    if (typeof k === 'string') keyStrings.add(normKey(k));
    else keyRegexes.push(k);
  }
  const isSensitiveKey = (k: string) => keyStrings.has(normKey(k)) || keyRegexes.some((r) => r.test(k));

  const isAllowed = (v: string) => allow.some((a) => (typeof a === 'string' ? a === v : a.test(v)));

  function render(value: string, rule: Rule): string {
    const st = styles[rule.name] ?? style;
    if (typeof st === 'function') return st(value, rule);
    if (st === 'full') return '*'.repeat(value.length);
    if (st === 'partial') {
      if (rule.partial) return rule.partial(value);
      return value.length >= 8 ? '*'.repeat(value.length - 4) + value.slice(-4) : '*'.repeat(value.length);
    }
    return `[${rule.label ?? rule.name.toUpperCase()}]`;
  }

  function findHits(text: string): Hit[] {
    const hits: Hit[] = [];
    for (const c of compiled) {
      const { rule } = c;
      if (rule.quick && !rule.quick(text)) continue;
      if (c.re) {
        const re = c.re;
        re.lastIndex = 0;
        let m: RegExpExecArray | null;
        while ((m = re.exec(text))) {
          if (m[0] === '') {
            re.lastIndex++;
            continue;
          }
          let start = m.index;
          let end = start + m[0].length;
          const outerStart = start;
          const outerEnd = end;
          if (c.grouped) {
            const g = m.indices?.groups?.v;
            if (!g) continue;
            [start, end] = g;
          }
          const value = text.slice(start, end);
          if (rule.validate && !rule.validate(value)) {
            // Retry one character later: a longer failed candidate may hide a valid shorter one.
            re.lastIndex = m.index + 1;
            continue;
          }
          if (isAllowed(value)) continue;
          hits.push({ start, end, outerStart, outerEnd, c });
        }
      } else if (rule.find) {
        for (const h of rule.find(text)) {
          const value = text.slice(h.start, h.end);
          if (rule.validate && !rule.validate(value)) continue;
          if (isAllowed(value)) continue;
          hits.push({ ...h, outerStart: h.start, outerEnd: h.end, c });
        }
      }
    }
    if (hits.length < 2) return hits;
    // Resolve overlaps: higher priority first, then longer, then earlier.
    hits.sort(
      (a, b) =>
        b.c.priority - a.c.priority ||
        b.outerEnd - b.outerStart - (a.outerEnd - a.outerStart) ||
        a.outerStart - b.outerStart,
    );
    const chosen: Hit[] = [];
    for (const h of hits) {
      if (chosen.every((o) => h.outerEnd <= o.outerStart || h.outerStart >= o.outerEnd)) chosen.push(h);
    }
    return chosen.sort((a, b) => a.start - b.start);
  }

  function mask(text: string): string {
    if (typeof text !== 'string' || text.length === 0) return text;
    const hits = findHits(text);
    if (hits.length === 0) return text;
    let out = '';
    let pos = 0;
    for (const h of hits) {
      out += text.slice(pos, h.start) + render(text.slice(h.start, h.end), h.c.rule);
      pos = h.end;
    }
    return out + text.slice(pos);
  }

  function detect(text: string): Detection[] {
    return findHits(text).map((h) => ({ rule: h.c.rule.name, value: text.slice(h.start, h.end), start: h.start, end: h.end }));
  }

  function walk(value: unknown, depth: number, stack: WeakSet<object>, str: (s: string) => string = mask): unknown {
    if (typeof value === 'string') return str(value);
    if (typeof value !== 'object' || value === null) return value;
    if (stack.has(value)) return '[Circular]';
    if (depth >= maxDepth) return '[Truncated]';
    if (value instanceof Date || value instanceof RegExp || ArrayBuffer.isView(value) || value instanceof ArrayBuffer) {
      return value;
    }
    stack.add(value);
    try {
      if (Array.isArray(value)) return value.map((v) => walk(v, depth + 1, stack, str));
      if (value instanceof Map) {
        const m = new Map();
        for (const [k, v] of value) m.set(k, typeof k === 'string' && isSensitiveKey(k) ? redacted : walk(v, depth + 1, stack, str));
        return m;
      }
      if (value instanceof Set) return new Set(Array.from(value, (v) => walk(v, depth + 1, stack, str)));
      if (value instanceof Error) {
        const err = new Error(str(value.message));
        Object.setPrototypeOf(err, Object.getPrototypeOf(value));
        err.name = value.name;
        if (value.stack) err.stack = str(value.stack);
        if ('cause' in value && value.cause !== undefined) {
          Object.defineProperty(err, 'cause', { value: walk(value.cause, depth + 1, stack, str), enumerable: false, writable: true, configurable: true });
        }
        for (const k of Object.keys(value)) {
          (err as unknown as Record<string, unknown>)[k] = isSensitiveKey(k)
            ? redacted
            : walk((value as unknown as Record<string, unknown>)[k], depth + 1, stack, str);
        }
        return err;
      }
      const out: Record<string, unknown> = {};
      for (const k of Object.keys(value)) {
        const v = (value as Record<string, unknown>)[k];
        const masked = isSensitiveKey(k) && v !== null && v !== undefined ? redacted : walk(v, depth + 1, stack, str);
        Object.defineProperty(out, k, { value: masked, enumerable: true, writable: true, configurable: true });
      }
      return out;
    } finally {
      stack.delete(value);
    }
  }

  const maskObject = <T>(value: T): T => walk(value, 0, new WeakSet()) as T;
  const maskValue = <T>(value: T): T => (typeof value === 'string' ? (mask(value) as T) : maskObject(value));

  function createVault(): Vault {
    const byPlaceholder = new Map<string, string>();
    const byValue = new Map<string, string>();
    const counters = new Map<string, number>();

    const cloak = (text: string): string => {
      if (typeof text !== 'string' || text.length === 0) return text;
      const hits = findHits(text);
      if (hits.length === 0) return text;
      let out = '';
      let pos = 0;
      for (const h of hits) {
        const value = text.slice(h.start, h.end);
        const label = (h.c.rule.label ?? h.c.rule.name).toUpperCase().replace(/[^A-Z0-9]+/g, '_');
        const key = `${label}\u0000${value}`;
        let ph = byValue.get(key);
        if (!ph) {
          const n = (counters.get(label) ?? 0) + 1;
          counters.set(label, n);
          ph = `[${label}_${n}]`;
          byValue.set(key, ph);
          byPlaceholder.set(ph, value);
        }
        out += text.slice(pos, h.start) + ph;
        pos = h.end;
      }
      return out + text.slice(pos);
    };

    const uncloak = (text: string): string =>
      typeof text === 'string' ? text.replace(/\[[A-Z0-9_]+_\d+\]/g, (ph) => byPlaceholder.get(ph) ?? ph) : text;

    const deep = <T>(value: T, fn: (s: string) => string, redactKeys: boolean): T => {
      if (redactKeys) return walk(value, 0, new WeakSet(), fn) as T;
      const visit = (v: unknown): unknown => {
        if (typeof v === 'string') return fn(v);
        if (Array.isArray(v)) return v.map(visit);
        if (v && typeof v === 'object' && Object.getPrototypeOf(v) === Object.prototype) {
          const o: Record<string, unknown> = {};
          for (const k of Object.keys(v)) {
            Object.defineProperty(o, k, { value: visit((v as Record<string, unknown>)[k]), enumerable: true, writable: true, configurable: true });
          }
          return o;
        }
        return v;
      };
      return visit(value) as T;
    };

    return {
      cloak,
      uncloak,
      cloakObject: (value) => deep(value, cloak, true),
      uncloakObject: (value) => deep(value, uncloak, false),
      entries: byPlaceholder,
    };
  }

  return { mask, maskObject, maskValue, detect, createVault };
}

let defaultMasker: Masker | undefined;
const getDefault = () => (defaultMasker ??= createMasker());

/**
 * Masks personal data and secrets in `text`.
 * For hot paths (loggers) prefer `createMasker(options)` once and reuse it.
 */
export function mask(text: string, options?: MaskOptions): string {
  return (options ? createMasker(options) : getDefault()).mask(text);
}

/** Deep-copies `value`, masking every string and redacting sensitive keys. */
export function maskObject<T>(value: T, options?: MaskOptions): T {
  return (options ? createMasker(options) : getDefault()).maskObject(value);
}

/**
 * Reversible masking for LLM prompts.
 *
 * @example
 * const vault = createVault();
 * const prompt = vault.cloak('Reply to ali@example.com about IBAN TR33 0006 1005 1978 6457 8413 26');
 * // 'Reply to [EMAIL_1] about IBAN [IBAN_1]'  -> send this to the model
 * vault.uncloak(modelAnswer); // placeholders in the answer become the real values again
 */
export function createVault(options?: MaskOptions): Vault {
  return (options ? createMasker(options) : getDefault()).createVault();
}

/** Lists what `mask()` would replace. */
export function detect(text: string, options?: MaskOptions): Detection[] {
  return (options ? createMasker(options) : getDefault()).detect(text);
}
