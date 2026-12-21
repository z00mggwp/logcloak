import { describe, expect, it } from 'vitest';
import { createMasker, detect, mask, maskObject, type Rule } from '../src/index.js';

describe('detects and masks', () => {
  const cases: Array<[string, string, string]> = [
    // [name, input, expected]
    ['email', 'login by ali.veli+test@example.com.tr ok', 'login by [EMAIL] ok'],
    ['email in brackets', '<john_doe@mail.co.uk>', '<[EMAIL]>'],
    ['visa', 'card=4111 1111 1111 1111 charged', 'card=[CARD] charged'],
    ['mastercard dashes', 'pan 5555-5555-5555-4444', 'pan [CARD]'],
    ['amex', 'amex 378282246310005.', 'amex [CARD].'],
    ['iban TR spaced', 'IBAN: TR33 0006 1005 1978 6457 8413 26 gönderildi', 'IBAN: [IBAN] gönderildi'],
    ['iban DE compact', 'to DE89370400440532013000', 'to [IBAN]'],
    ['tckn', 'TC kimlik 10000000146 doğrulandı', 'TC kimlik [TCKN] doğrulandı'],
    ['tckn json', '{"tc":"10000000146"}', '{"tc":"[TCKN]"}'],
    ['phone TR +90', 'Tel: +90 532 123 45 67', 'Tel: [PHONE]'],
    ['phone TR 0', 'aranacak 0532 123 45 67.', 'aranacak [PHONE].'],
    ['phone TR compact', 'gsm=05321234567', 'gsm=[PHONE]'],
    ['phone TR landline', 'santral (0212) 555 12 34', 'santral [PHONE]'],
    ['phone TR no prefix', 'cep 532 123 45 67', 'cep [PHONE]'],
    ['phone US', 'call (415) 555-2671 now', 'call [PHONE] now'],
    ['phone US dashes', 'tel 415-555-2671', 'tel [PHONE]'],
    ['phone intl', 'Berlin +49 30 1234567', 'Berlin [PHONE]'],
    ['ssn', 'ssn 123-45-6789', 'ssn [SSN]'],
    ['ipv4', 'from 192.168.1.10:443', 'from [IP]:443'],
    ['ipv6', 'client 2001:db8::1 connected', 'client [IP] connected'],
    ['openai key', 'key sk-proj-abcdefghijklmnopqrstuvwx used', 'key [SECRET] used'],
    ['anthropic key', 'ANTHROPIC_API_KEY=sk-ant-api03-abcdefghijklmnopqrstuvwxyz', 'ANTHROPIC_API_KEY=[SECRET]'],
    // Fake keys are assembled at runtime so secret scanners do not flag this file.
    ['github token', 'ghp' + '_' + 'aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789', '[SECRET]'],
    ['aws key', 'AKIA' + 'IOSFODNN7EXAMPLE', '[SECRET]'],
    ['stripe', 'sk' + '_live_' + 'FAKEfake0000FAKEfake0000', '[SECRET]'],
    ['jwt', 'token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U', 'token [JWT]'],
    ['bearer', 'Authorization: Bearer abc123def456ghi789', 'Authorization: Bearer [SECRET]'],
    ['password kv', 'password=hunter22 user=bob', 'password=[SECRET] user=bob'],
    ['password json', '{"password":"hunter22","user":"bob"}', '{"password":"[SECRET]","user":"bob"}'],
    ['query token', 'GET /cb?token=abcd1234&page=2', 'GET /cb?token=[SECRET]&page=2'],
    ['url credentials', 'postgres://admin:s3cr3t@db:5432/app', 'postgres://admin:[SECRET]@db:5432/app'],
    [
      'private key',
      'key: -----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY----- end',
      'key: [PRIVATE_KEY] end',
    ],
    ['multiple', 'a@b.io paid with 4111111111111111 from 10.0.0.1', '[EMAIL] paid with [CARD] from [IP]'],
  ];
  it.each(cases)('%s', (_name, input, expected) => {
    expect(mask(input)).toBe(expected);
  });
});

describe('avoids false positives', () => {
  const clean = [
    'request took 1702563123456 ms', // epoch millis
    'id 550e8400-e29b-41d4-a716-446655440000', // uuid
    'commit 3f786850e387550fdab836ed7e6dc881de23001b', // git sha
    'order #12345678901 shipped', // 11 digits, invalid TCKN
    'invoice 1234567812345670', // luhn-valid but no card issuer
    'tracking 4111111111111112', // card-like, bad luhn
    'version 2.14.1 and 1.2.3.4.5',
    'node v18.17.1.2 started',
    'at 12:30:45 on 2024-01-15',
    'listening on localhost:8080',
    'loaded icon@2x.png and logo@3x.webp',
    'price 1,234.56 TRY, pi=3.14159265358979',
    'user_id=12345 status=200 bytes=5321234567',
    'mac aa:bb:cc:dd:ee:ff',
    'std::vector<int>::iterator',
    'ratio 999.999.999.999',
    'GUID {6F9619FF-8B86-D011-B42D-00C04FC964FF}',
    'sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    'phone field empty, call later',
    'password reset requested',
    'token expired',
  ];
  it.each(clean)('%s', (line) => {
    expect(mask(line)).toBe(line);
  });

  it('keeps the TCKN false-positive rate low on random 11-digit numbers', () => {
    let seed = 42;
    const rnd = () => ((seed = (seed * 1103515245 + 12345) & 0x7fffffff) % 10);
    let masked = 0;
    const N = 5000;
    for (let i = 0; i < N; i++) {
      let n = String(1 + (rnd() % 9));
      for (let j = 0; j < 10; j++) n += rnd();
      if (mask(`id ${n}`, { locales: ['TR'] }) !== `id ${n}`) masked++;
    }
    expect(masked / N).toBeLessThan(0.02); // ~1% by construction of the checksum
  });
});

describe('options', () => {
  it('partial style', () => {
    const m = createMasker({ style: 'partial' });
    expect(m.mask('ali@example.com')).toBe('a***@example.com');
    expect(m.mask('4111 1111 1111 1111')).toBe('**** **** **** 1111');
    expect(m.mask('10000000146')).toBe('*********46');
    expect(m.mask('TR330006100519786457841326')).toBe('TR' + '*'.repeat(20) + '1326');
    expect(m.mask('192.168.1.10')).toBe('192.168.*.*');
  });

  it('full style keeps length', () => {
    expect(mask('ali@example.com', { style: 'full' })).toBe('*'.repeat(15));
  });

  it('per-rule styles and custom function', () => {
    const m = createMasker({ styles: { email: 'partial', credit_card: (v) => `<card:${v.slice(-4)}>` } });
    expect(m.mask('ali@example.com 4111111111111111')).toBe('a***@example.com <card:1111>');
  });

  it('locales limit country rules', () => {
    const line = 'tc 10000000146 ssn 123-45-6789';
    expect(mask(line, { locales: ['TR'] })).toBe('tc [TCKN] ssn 123-45-6789');
    expect(mask(line, { locales: ['US'] })).toBe('tc 10000000146 ssn [SSN]');
    expect(mask(line, { locales: [] })).toBe(line);
  });

  it('disable rules', () => {
    expect(mask('from 10.0.0.1', { disable: ['ipv4'] })).toBe('from 10.0.0.1');
  });

  it('allow list', () => {
    expect(mask('mail support@acme.com or ali@acme.com', { allow: ['support@acme.com'] })).toBe(
      'mail support@acme.com or [EMAIL]',
    );
    expect(mask('ip 10.0.0.1 and 8.8.8.8', { allow: [/^10\./] })).toBe('ip 10.0.0.1 and [IP]');
  });

  it('custom rules', () => {
    const orderId: Rule = { name: 'order_id', label: 'ORDER', pattern: /\bORD-\d{6}\b/ };
    const vkn: Rule = { name: 'vkn', pattern: /(?<!\d)\d{10}(?!\d)/, validate: (v) => v.startsWith('9') };
    const m = createMasker({ rules: [orderId, vkn] });
    expect(m.mask('ORD-123456 vkn 9876543210 other 1234567890')).toBe('[ORDER] vkn [VKN] other 1234567890');
  });

  it('custom rule with group masks only the group', () => {
    const r: Rule = { name: 'session', pattern: /sid=(?<v>[a-f0-9]{8})/ };
    expect(mask('sid=deadbeef ok', { rules: [r] })).toBe('sid=[SESSION] ok');
  });

  it('rejects rules without pattern or find', () => {
    expect(() => createMasker({ rules: [{ name: 'broken' }] })).toThrow(TypeError);
  });

  it('detect() reports findings without masking', () => {
    expect(detect('ali@example.com 10.0.0.1')).toEqual([
      { rule: 'email', value: 'ali@example.com', start: 0, end: 15 },
      { rule: 'ipv4', value: '10.0.0.1', start: 16, end: 24 },
    ]);
  });

  it('overlap: higher priority wins', () => {
    // The card number is also an 16-digit run; IBAN contains digit runs that could look like TCKN.
    expect(mask('TR330006100519786457841326')).toBe('[IBAN]');
    expect(mask('password=4111111111111111')).toBe('password=[SECRET]');
  });

  it('handles empty and non-string input', () => {
    expect(mask('')).toBe('');
    // @ts-expect-error runtime guard
    expect(mask(null)).toBe(null);
  });
});

describe('maskObject()', () => {
  it('masks nested strings and redacts sensitive keys', () => {
    const input = {
      user: { email: 'ali@example.com', name: 'Ali' },
      headers: { Authorization: 'Basic xyz', 'X-Api-Key': 'abc', 'content-type': 'json' },
      payment: { card_number: 4111111111111111, note: 'card 4111111111111111' },
      list: ['10.0.0.1', 42, null],
      password: 'hunter2',
      emptySecret: null,
    };
    expect(maskObject(input)).toEqual({
      user: { email: '[EMAIL]', name: 'Ali' },
      headers: { Authorization: '[REDACTED]', 'X-Api-Key': '[REDACTED]', 'content-type': 'json' },
      payment: { card_number: '[REDACTED]', note: 'card [CARD]' },
      list: ['[IP]', 42, null],
      password: '[REDACTED]',
      emptySecret: null,
    });
    expect(input.user.email).toBe('ali@example.com'); // original untouched
  });

  it('handles circular references and depth', () => {
    const a: Record<string, unknown> = { email: 'a@b.io' };
    a.self = a;
    expect(maskObject(a)).toEqual({ email: '[EMAIL]', self: '[Circular]' });
    const deep = { l1: { l2: { l3: 'x' } } };
    expect(maskObject(deep, { maxDepth: 2 })).toEqual({ l1: { l2: '[Truncated]' } });
  });

  it('masks errors but keeps them errors', () => {
    const err = new TypeError('bad user ali@example.com');
    const out = maskObject(err);
    expect(out).toBeInstanceOf(TypeError);
    expect(out.message).toBe('bad user [EMAIL]');
    expect(out.stack).not.toContain('ali@example.com');
  });

  it('handles Map, Set, Date', () => {
    const d = new Date(0);
    const out = maskObject({ m: new Map([['token', 'x'], ['ip', '1.1.1.1']]), s: new Set(['a@b.io']), d });
    expect(out.m.get('token')).toBe('[REDACTED]');
    expect(out.m.get('ip')).toBe('[IP]');
    expect([...out.s]).toEqual(['[EMAIL]']);
    expect(out.d).toBe(d);
  });

  it('custom sensitive keys', () => {
    expect(maskObject({ tc: '1', secret: 's' }, { sensitiveKeys: ['tc'] })).toEqual({ tc: '[REDACTED]', secret: 's' });
  });

  it('does not allow prototype pollution', () => {
    const evil = JSON.parse('{"__proto__": {"polluted": true}}');
    const out = maskObject(evil) as Record<string, unknown>;
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
    expect(Object.getPrototypeOf(out)).toBe(Object.prototype);
  });
});

describe('performance', () => {
  it('masks 10k typical log lines quickly', () => {
    const m = createMasker();
    const line =
      '2026-12-21T10:00:00.000Z INFO request id=550e8400-e29b-41d4-a716-446655440000 path=/api/v1/users status=200 took=12ms';
    const t = Date.now();
    for (let i = 0; i < 10_000; i++) m.mask(line);
    expect(Date.now() - t).toBeLessThan(3000);
  });
});
