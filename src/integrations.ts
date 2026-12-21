import { createMasker, type Masker, type MaskOptions } from './masker.js';

const toMasker = (m?: Masker | MaskOptions): Masker =>
  m && typeof (m as Masker).mask === 'function' ? (m as Masker) : createMasker(m as MaskOptions | undefined);

// ------------------------------------------------------------------ console

const CONSOLE_METHODS = ['log', 'info', 'warn', 'error', 'debug', 'trace'] as const;

/**
 * Patches `console.log/info/warn/error/debug/trace` so every argument is masked.
 * Returns a function that restores the original methods.
 *
 * @example
 * const restore = patchConsole({ locales: ['TR'] });
 * console.log('user ali@example.com logged in'); // user [EMAIL] logged in
 */
export function patchConsole(
  masker?: Masker | MaskOptions,
  target: Pick<Console, (typeof CONSOLE_METHODS)[number]> = console,
): () => void {
  const m = toMasker(masker);
  const originals = new Map<string, (...args: unknown[]) => void>();
  for (const name of CONSOLE_METHODS) {
    const original = target[name] as (...args: unknown[]) => void;
    if (typeof original !== 'function') continue;
    originals.set(name, original);
    (target as Record<string, unknown>)[name] = function (this: unknown, ...args: unknown[]) {
      return original.apply(this, args.map((a) => m.maskValue(a)));
    };
  }
  return () => {
    for (const [name, fn] of originals) (target as Record<string, unknown>)[name] = fn;
  };
}

// ------------------------------------------------------------------ pino

/**
 * Options to spread into `pino({...})`. Masks the message, merged objects, errors and child bindings.
 * No dependency on pino: it uses pino's public `hooks` and `formatters` options.
 *
 * - `hooks.logMethod` + `formatters.log` mask arguments before serialization (enables key-based redaction).
 * - `hooks.streamWrite` (pino >= 8.11) masks the final JSON line as a safety net, which also covers
 *   `logger.child({...})` bindings that pino does not pass through formatters.
 *   Custom `style` functions must not return `"` or `\` so the line stays valid JSON.
 *
 * @example
 * import pino from 'pino';
 * const logger = pino({ ...pinoMask({ locales: ['EU'] }), level: 'info' });
 */
export function pinoMask(masker?: Masker | MaskOptions): {
  hooks: {
    logMethod(this: unknown, args: unknown[], method: (...a: unknown[]) => void): void;
    streamWrite(line: string): string;
  };
  formatters: { log(obj: Record<string, unknown>): Record<string, unknown>; bindings(b: Record<string, unknown>): Record<string, unknown> };
} {
  const m = toMasker(masker);
  return {
    hooks: {
      logMethod(args, method) {
        return method.apply(this, args.map((a) => m.maskValue(a)));
      },
      streamWrite: (line) => m.mask(line),
    },
    formatters: {
      log: (obj) => m.maskObject(obj),
      bindings: (b) => m.maskObject(b),
    },
  };
}

// ------------------------------------------------------------------ winston

const SPLAT = Symbol.for('splat');
const MESSAGE = Symbol.for('message');

/**
 * A winston/logform format. Put it first in `format.combine(...)`.
 * No dependency on winston: a format is any object with a `transform(info)` method.
 *
 * @example
 * import winston from 'winston';
 * const logger = winston.createLogger({
 *   format: winston.format.combine(winstonMask(), winston.format.json()),
 *   transports: [new winston.transports.Console()],
 * });
 */
export function winstonMask(masker?: Masker | MaskOptions): { transform<T extends object>(info: T): T } {
  const m = toMasker(masker);
  return {
    transform<T extends object>(target: T): T {
      const info = target as Record<string | symbol, unknown>;
      const masked = m.maskObject(Object.fromEntries(Object.entries(info).filter(([k]) => k !== 'level')));
      for (const [k, v] of Object.entries(masked)) info[k] = v;
      if (Array.isArray(info[SPLAT])) info[SPLAT] = (info[SPLAT] as unknown[]).map((a) => m.maskValue(a));
      if (typeof info[MESSAGE] === 'string') info[MESSAGE] = m.mask(info[MESSAGE] as string);
      return target;
    },
  };
}
