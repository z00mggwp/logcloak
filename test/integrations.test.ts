import { Writable } from 'node:stream';
import pino from 'pino';
import winston from 'winston';
import { describe, expect, it } from 'vitest';
import { createMasker, patchConsole, pinoMask, winstonMask } from '../src/index.js';

function sink() {
  const lines: string[] = [];
  const stream = new Writable({
    write(chunk, _enc, cb) {
      lines.push(...String(chunk).split('\n').filter(Boolean));
      cb();
    },
  });
  return { lines, stream };
}

describe('patchConsole', () => {
  it('masks all arguments and can be restored', () => {
    const calls: unknown[][] = [];
    const fake = {
      log: (...a: unknown[]) => calls.push(a),
      info: (...a: unknown[]) => calls.push(a),
      warn: (...a: unknown[]) => calls.push(a),
      error: (...a: unknown[]) => calls.push(a),
      debug: (...a: unknown[]) => calls.push(a),
      trace: (...a: unknown[]) => calls.push(a),
    };
    const original = fake.log;
    const restore = patchConsole(createMasker(), fake);
    fake.log('user %s', 'ali@example.com', { password: 'x', ip: '10.0.0.1' });
    fake.error(new Error('card 4111111111111111 declined'));
    expect(calls[0]).toEqual(['user %s', '[EMAIL]', { password: '[REDACTED]', ip: '[IP]' }]);
    expect((calls[1]![0] as Error).message).toBe('card [CARD] declined');
    restore();
    expect(fake.log).toBe(original);
  });
});

describe('pino', () => {
  it('masks message, merged object, errors and bindings', () => {
    const { lines, stream } = sink();
    const logger = pino(pinoMask({ locales: ['TR'] }), stream);
    logger.info({ user: { email: 'ali@example.com' }, token: 'abc' }, 'login from 10.0.0.1 tc 10000000146');
    logger.child({ clientIp: '192.168.0.5' }).warn('child');
    logger.error(new Error('failed for ali@example.com'));
    const [a, b, c] = lines.map((l) => JSON.parse(l));
    expect(a.msg).toBe('login from [IP] tc [TCKN]');
    expect(a.user.email).toBe('[EMAIL]');
    expect(a.token).toBe('[REDACTED]');
    expect(b.clientIp).toBe('[IP]');
    expect(c.err.message).toBe('failed for [EMAIL]');
    expect(lines.join('\n')).not.toMatch(/ali@example\.com|10000000146|10\.0\.0\.1/);
  });
});

describe('winston', () => {
  it('masks message, metadata and splat', () => {
    const { lines, stream } = sink();
    const logger = winston.createLogger({
      level: 'info',
      format: winston.format.combine(winstonMask(), winston.format.splat(), winston.format.json()),
      transports: [new winston.transports.Stream({ stream })],
    });
    logger.info('payment by %s with %s', 'ali@example.com', '4111111111111111', { iban: 'TR330006100519786457841326', note: 'ip 10.0.0.1' });
    const out = JSON.parse(lines[0]!);
    expect(out.level).toBe('info');
    expect(out.message).toBe('payment by [EMAIL] with [CARD]');
    expect(out.iban).toBe('[REDACTED]');
    expect(out.note).toBe('ip [IP]');
  });
});
