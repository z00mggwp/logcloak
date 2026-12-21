import { describe, expect, it } from 'vitest';
import { createMasker, createVault } from '../src/index.js';

describe('createVault() — reversible masking for LLM prompts', () => {
  it('cloaks with stable placeholders and restores the answer', () => {
    const vault = createVault();
    const prompt = vault.cloak('Write to ali@example.com and cc ali@example.com, IBAN TR330006100519786457841326, also ayse@example.com');
    expect(prompt).toBe('Write to [EMAIL_1] and cc [EMAIL_1], IBAN [IBAN_1], also [EMAIL_2]');

    const modelAnswer = 'Dear [EMAIL_2], I contacted [EMAIL_1] about [IBAN_1].';
    expect(vault.uncloak(modelAnswer)).toBe(
      'Dear ayse@example.com, I contacted ali@example.com about TR330006100519786457841326.',
    );
  });

  it('keeps placeholders consistent across turns of a conversation', () => {
    const vault = createVault();
    expect(vault.cloak('my mail is a@b.io')).toBe('my mail is [EMAIL_1]');
    expect(vault.cloak('again: a@b.io, and c@d.io')).toBe('again: [EMAIL_1], and [EMAIL_2]');
    expect(vault.entries.get('[EMAIL_2]')).toBe('c@d.io');
  });

  it('leaves unknown or invented placeholders untouched', () => {
    const vault = createVault();
    vault.cloak('a@b.io');
    expect(vault.uncloak('[EMAIL_1] [EMAIL_9] [PHONE_1]')).toBe('a@b.io [EMAIL_9] [PHONE_1]');
  });

  it('vaults are isolated from each other', () => {
    const a = createVault();
    const b = createVault();
    a.cloak('x@y.io');
    expect(b.uncloak('[EMAIL_1]')).toBe('[EMAIL_1]');
  });

  it('cloaks chat message arrays (OpenAI / Anthropic shape)', () => {
    const vault = createVault({ locales: ['TR'] });
    const messages = [
      { role: 'system', content: 'You are a support agent.' },
      { role: 'user', content: 'TC kimlik 10000000146, tel 0532 123 45 67' },
    ];
    const safe = vault.cloakObject(messages);
    expect(safe[1]!.content).toBe('TC kimlik [TCKN_1], tel [PHONE_1]');
    expect(messages[1]!.content).toContain('10000000146'); // input not mutated
    const answer = { content: [{ type: 'text', text: 'Kayıt [TCKN_1] için [PHONE_1] aranacak.' }] };
    expect(vault.uncloakObject(answer).content[0]!.text).toBe('Kayıt 10000000146 için 0532 123 45 67 aranacak.');
  });

  it('secrets are cloaked too, and sensitive keys stay redacted', () => {
    const vault = createMasker().createVault();
    expect(vault.cloak('use key sk-proj-abcdefghijklmnopqrstuvwx')).toBe('use key [SECRET_1]');
    expect(vault.cloakObject({ password: 'hunter2', note: 'hi' })).toEqual({ password: '[REDACTED]', note: 'hi' });
  });

  it('returns text without PII unchanged', () => {
    expect(createVault().cloak('nothing to hide here')).toBe('nothing to hide here');
  });
});
