import { describe, expect, it } from 'vitest';
import { formatInitials } from '@/src/lib/initials';

const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;
const BIDI_CONTROL = /[\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/;

describe('formatInitials', () => {
  it('handles standard names, emails, delimiters, and fallbacks', () => {
    expect(formatInitials(' Ada Lovelace ')).toBe('AL');
    expect(formatInitials('l.bianchi@example.com')).toBe('LB');
    expect(formatInitials('ops@example.com', { stripEmailDomain: true })).toBe('OP');
    expect(formatInitials('@alice')).toBe('AL');
    expect(formatInitials('admin')).toBe('AD');
    expect(formatInitials('-1234567')).toBe('12');
    expect(formatInitials('---')).toBe('?');
    expect(formatInitials('')).toBe('?');
    expect(formatInitials(null)).toBe('?');
    expect(formatInitials(undefined)).toBe('?');
    expect(formatInitials('', { fallback: 'U' })).toBe('U');
    expect(formatInitials('', { fallback: '' })).toBe('');
  });

  it('keeps surrogate pairs and astral-plane characters intact', () => {
    expect(formatInitials('😀 Smith')).toBe('😀S');
    expect(formatInitials('Alice 😀')).toBe('A😀');
    expect(formatInitials('a😀b')).toBe('A😀');
    expect(formatInitials('ab😀')).toBe('AB');
    expect(formatInitials('😀😀😀')).toBe('😀😀');
    expect(formatInitials('😀')).toBe('😀');
    expect(formatInitials('𐐨 smith')).toBe('𐐀S');
  });

  it('keeps multi-code-point grapheme clusters intact', () => {
    expect(formatInitials('👩‍💻 Smith')).toBe('👩‍💻S');
    expect(formatInitials('👩‍💻')).toBe('👩‍💻');
    expect(formatInitials('🇮🇹 Smith')).toBe('🇮🇹S');
    expect(formatInitials('🏴󠁧󠁢󠁳󠁣󠁴󠁿 Smith')).toBe('🏴󠁧󠁢󠁳󠁣󠁴󠁿S');
    expect(formatInitials('🏴󠁧󠁢󠁳󠁣󠁴󠁿🏴󠁧󠁢󠁥󠁮󠁧󠁿')).toBe('🏴󠁧󠁢󠁳󠁣󠁴󠁿🏴󠁧󠁢󠁥󠁮󠁧󠁿');
    expect(formatInitials('👍🏽 Smith')).toBe('👍🏽S');
    expect(formatInitials('👨🏻‍❤️‍💋‍👨🏿 Smith')).toBe('👨🏻‍❤️‍💋‍👨🏿S');
    expect(formatInitials('❤️ Smith')).toBe('❤️S');
    expect(formatInitials('❤️Alice')).toBe('❤️A');
    expect(formatInitials('1️⃣ Smith')).toBe('1️⃣S');
    expect(formatInitials('e\u0301lise')).toBe('E\u0301L');
    expect(formatInitials('e\u0301lise Smith')).toBe('E\u0301S');
  });

  it('sanitizes BiDi overrides, control chars, invisible tokens, lone surrogates, and DoS bombs', () => {
    const adversarialCases: Array<[string, string]> = [
      ['\u202Eadmin', 'AD'],
      ['\u202E Smith', 'SM'],
      ['\u0000\u0007admin', 'AD'],
      ['Alice\tBob', 'AB'],
      ['\u200B\u200B', '?'],
      ['\u200D Smith', 'SM'],
      ['👩\u200D 💻', '👩💻'],
      ['\uD800 Smith', 'SM'],
      ['Alice \uDC00Bob', 'AB'],
      ['a' + '\u0301'.repeat(50_000), 'A'],
      ['👩' + '\u200D👩'.repeat(50_000), '👩'],
      ['name'.repeat(1000) + '😀', 'NA'],
      ['a '.repeat(50_000), 'AA'],
      ['\u200D '.repeat(10_000) + 'Alice', '?'],
    ];

    for (const [input, expected] of adversarialCases) {
      const output = formatInitials(input);
      expect(output).toBe(expected);
      expect(output).not.toMatch(LONE_SURROGATE);
      expect(output).not.toMatch(BIDI_CONTROL);
    }
  });
});
