import winston from 'winston';
import { removeScriptBlocks } from '../../src/utils/scriptTags';
import { InputSanitizer } from '../../src/validation/sanitization/InputSanitizer';
import { SecurityValidator } from '../../src/validation/security/SecurityValidator';
import { CacheKeyGenerator } from '../../src/caching/CacheKeyGenerator';

const logger = winston.createLogger({
  transports: [new winston.transports.Console({ silent: true })],
});

const sanitizer = new InputSanitizer(
  {
    enableXSSProtection: true,
    enableSQLInjectionProtection: true,
    enableScriptInjectionProtection: true,
    enableHTMLSanitization: true,
    enablePIIDetection: false,
    customSanitizers: [],
  } as any,
  logger
) as any;
const validator = new SecurityValidator(logger) as any;

describe('removeScriptBlocks', () => {
  it.each([
    ['<script>alert(1)</script>', ''],
    ['a<script>1</script>b<script>2</script foo>c', 'abc'],
    ['<SCRIPT src=x>a\nb</SCRIPT\t>', ''],
    ['<script>unclosed', '&lt;script>unclosed'],
    ['<scr<script></script>ipt>alert(1)', '&lt;script>alert(1)'],
    ['<script>const x="</script-x>";</script>', ''],
    [`<script>1</script x='><img src=x onerror=alert(1)>'>end`, 'end'],
    [`<script>1</script x="never closed><b>`, ''],
    [`<script>1</script it's>end`, 'end'],
    // A no-break space doesn't end a tag name, so this isn't an end tag
    ['<script>const x="</script\u00a0>";</script>', ''],
    ['plain <b>text</b>', 'plain <b>text</b>'],
  ])('%j -> %j', (input, expected) => {
    expect(removeScriptBlocks(input)).toBe(expected);
  });
});

describe('threat scanning', () => {
  it.each(['<script>x</script >', '<script>unclosed', '<script>a\nb</script>'])(
    'finds %j',
    async text => {
      const threats = await validator.detectXSSThreats({ a: text });
      expect(threats.length).toBeGreaterThan(0);
    }
  );

  it('finds padded event handlers and conditions', async () => {
    const pad = ' '.repeat(5000);
    const handler = `<img src=x onerror${pad}=alert(1)>`;
    expect((await validator.detectXSSThreats({ a: handler })).length).toBe(1);
    const sql = await validator.detectInjectionThreats({ a: `or${pad}1=1` });
    expect(sql.length).toBe(1);
  });

  it('finds a match in every field, not just the first', async () => {
    const entity = { a: 'some text <script>1</script>', b: '<script>2</script>' };
    const fields = (threats: any[]) => threats.map(t => t.field).sort();

    expect(fields(await validator.detectXSSThreats(entity))).toEqual(['a', 'b']);
    const found: any[] = [];
    await sanitizer.scanForThreats(
      { a: 'some text javascript:x', b: 'javascript:y' },
      found
    );
    expect(fields(found)).toEqual(['a', 'b']);
  });
});

describe('SQL escaping', () => {
  it('escapes backslashes before quotes', () => {
    expect(sanitizer.sanitizeSQLInjection("\\'")).toBe("\\\\\\'");
  });
});

describe('long crafted input', () => {
  const n = 20000;
  it.each([
    ['slashes', '/'.repeat(n) + 'x'],
    ['encoded slashes', '<' + '%2f'.repeat(n)],
    ['open tags', '<script'.repeat(n)],
    ['angle brackets', '<'.repeat(n)],
    ['encoded tags', '%3C'.repeat(n)],
    ['repeated on', 'on'.repeat(n)],
    ['or words', 'or '.repeat(n)],
    ['and then spaces', 'and' + ' '.repeat(n) + '!'],
  ])('handles %s quickly', async (_name, text) => {
    const started = Date.now();
    sanitizer.sanitizeSQLInjection(text);
    sanitizer.containsHTML(text);
    removeScriptBlocks(text);
    (CacheKeyGenerator.prototype as any).normalizeEndpoint.call({}, text);
    await validator.detectInjectionThreats({ text });
    await validator.detectXSSThreats({ text });
    expect(Date.now() - started).toBeLessThan(2000);
  });
});
