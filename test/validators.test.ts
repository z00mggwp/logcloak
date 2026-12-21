import { describe, expect, it } from 'vitest';
import { isCardNumber, isIBAN, isIPv4, isIPv6, isSSN, isTCKN, luhn } from '../src/index.js';

describe('luhn / cards', () => {
  it.each(['4111111111111111', '5555555555554444', '378282246310005', '6011111111111117', '4111 1111 1111 1111', '5555-5555-5555-4444', '2223003122003222'])(
    'valid card %s',
    (c) => expect(isCardNumber(c)).toBe(true),
  );
  it.each([
    ['4111111111111112', 'bad checksum'],
    ['1234567812345670', 'unknown issuer prefix (luhn ok)'],
    ['0000000000000000', 'all zeros'],
    ['4111 1111-1111 1111', 'mixed separators'],
    ['411111111111', 'too short'],
  ])('invalid card %s (%s)', (c) => expect(isCardNumber(c)).toBe(false));
  it('luhn rejects non-digits', () => expect(luhn('12a4')).toBe(false));
});

describe('TCKN', () => {
  it.each(['10000000146', '11111111110', '12345678950'])('valid %s', (n) => expect(isTCKN(n)).toBe(true));
  it.each(['12345678901', '01234567890', '1000000014', '100000001460', '10000000147'])('invalid %s', (n) =>
    expect(isTCKN(n)).toBe(false),
  );
});

describe('IBAN', () => {
  it.each([
    'TR330006100519786457841326',
    'TR33 0006 1005 1978 6457 8413 26',
    'DE89370400440532013000',
    'GB82WEST12345698765432',
    'FR1420041010050500013M02606',
    'NL91ABNA0417164300',
  ])('valid %s', (i) => expect(isIBAN(i)).toBe(true));
  it.each(['TR330006100519786457841327', 'TR3300061005197864578413', 'XX89370400440532013000', 'DE8937040044053201300'])(
    'invalid %s',
    (i) => expect(isIBAN(i)).toBe(false),
  );
});

describe('IP', () => {
  it.each(['192.168.1.10', '8.8.8.8', '255.255.255.255', '0.0.0.0'])('ipv4 %s', (ip) => expect(isIPv4(ip)).toBe(true));
  it.each(['256.1.1.1', '1.2.3', '01.2.3.4', '1.2.3.4.5'])('not ipv4 %s', (ip) => expect(isIPv4(ip)).toBe(false));
  it.each(['2001:db8::1', '::1', 'fe80::1ff:fe23:4567:890a', '2001:0db8:85a3:0000:0000:8a2e:0370:7334', '::ffff:192.168.1.1'])(
    'ipv6 %s',
    (ip) => expect(isIPv6(ip)).toBe(true),
  );
  it.each(['12:30:45', 'aa:bb:cc:dd:ee:ff', '::', '1::2::3', 'gggg::1'])('not ipv6 %s', (ip) => expect(isIPv6(ip)).toBe(false));
});

describe('SSN', () => {
  it('valid', () => expect(isSSN('123-45-6789')).toBe(true));
  it.each(['000-12-3456', '666-12-3456', '900-12-3456', '123-00-4567', '123-45-0000', '123456789'])('invalid %s', (s) =>
    expect(isSSN(s)).toBe(false),
  );
});
