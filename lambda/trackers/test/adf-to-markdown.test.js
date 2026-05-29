import { describe, it, expect } from 'vitest';
import { adfToMarkdown } from '../providers/adf-to-markdown.js';

const doc = (...content) => ({ type: 'doc', version: 1, content });
const para = (...content) => ({ type: 'paragraph', content });
const text = (s, marks) => ({ type: 'text', text: s, ...(marks ? { marks } : {}) });

describe('adfToMarkdown', () => {
  it('returns empty string for null / non-doc input', () => {
    expect(adfToMarkdown(null)).toBe('');
    expect(adfToMarkdown(undefined)).toBe('');
    expect(adfToMarkdown({})).toBe('');
    expect(adfToMarkdown({ type: 'paragraph', content: [text('hi')] })).toBe('');
    expect(adfToMarkdown({ type: 'doc' })).toBe('');
  });

  it('renders a plain paragraph', () => {
    expect(adfToMarkdown(doc(para(text('Hello world'))))).toBe('Hello world');
  });

  it('renders headings 1-6', () => {
    for (let level = 1; level <= 6; level++) {
      const adf = doc({ type: 'heading', attrs: { level }, content: [text(`H${level}`)] });
      expect(adfToMarkdown(adf)).toBe(`${'#'.repeat(level)} H${level}`);
    }
  });

  it('clamps heading level to 1..6', () => {
    expect(
      adfToMarkdown(doc({ type: 'heading', attrs: { level: 99 }, content: [text('big')] })),
    ).toBe('###### big');
    expect(
      adfToMarkdown(doc({ type: 'heading', attrs: { level: 0 }, content: [text('zero')] })),
    ).toBe('# zero');
  });

  it('applies strong / em / code text marks', () => {
    const adf = doc(
      para(
        text('plain '),
        text('bold', [{ type: 'strong' }]),
        text(' '),
        text('italic', [{ type: 'em' }]),
        text(' '),
        text('mono', [{ type: 'code' }]),
      ),
    );
    expect(adfToMarkdown(adf)).toBe('plain **bold** _italic_ `mono`');
  });

  it('renders link marks as [text](href)', () => {
    const adf = doc(
      para(text('See '), text('docs', [{ type: 'link', attrs: { href: 'https://example.com' } }])),
    );
    expect(adfToMarkdown(adf)).toBe('See [docs](https://example.com)');
  });

  it('renders mentions as @handle', () => {
    const adf = doc(
      para(
        text('cc '),
        { type: 'mention', attrs: { id: 'abc', text: '@alice', displayName: 'Alice' } },
      ),
    );
    expect(adfToMarkdown(adf)).toBe('cc @@alice');
  });

  it('renders hardBreak as a markdown line break', () => {
    const adf = doc(para(text('line one'), { type: 'hardBreak' }, text('line two')));
    expect(adfToMarkdown(adf)).toBe('line one  \nline two');
  });

  it('renders inlineCode nodes', () => {
    const adf = doc(para(text('use '), { type: 'inlineCode', text: 'foo()' }));
    expect(adfToMarkdown(adf)).toBe('use `foo()`');
  });

  it('renders bullet lists', () => {
    const adf = doc({
      type: 'bulletList',
      content: [
        { type: 'listItem', content: [para(text('first'))] },
        { type: 'listItem', content: [para(text('second'))] },
      ],
    });
    expect(adfToMarkdown(adf)).toBe('- first\n- second');
  });

  it('renders ordered lists', () => {
    const adf = doc({
      type: 'orderedList',
      content: [
        { type: 'listItem', content: [para(text('alpha'))] },
        { type: 'listItem', content: [para(text('beta'))] },
      ],
    });
    expect(adfToMarkdown(adf)).toBe('1. alpha\n2. beta');
  });

  it('renders codeBlock with language', () => {
    const adf = doc({
      type: 'codeBlock',
      attrs: { language: 'js' },
      content: [text('const x = 1;')],
    });
    expect(adfToMarkdown(adf)).toBe('```js\nconst x = 1;\n```');
  });

  it('renders codeBlock without language', () => {
    const adf = doc({
      type: 'codeBlock',
      content: [text('plain code')],
    });
    expect(adfToMarkdown(adf)).toBe('```\nplain code\n```');
  });

  it('emits an Unsupported placeholder for unknown block types', () => {
    const adf = doc({ type: 'tableRow', content: [] });
    expect(adfToMarkdown(adf)).toBe('> _Unsupported Jira block: tableRow_');
  });

  it('emits an Unsupported placeholder for unknown inline types', () => {
    const adf = doc(para(text('check '), { type: 'emoji', attrs: { shortName: ':smile:' } }));
    expect(adfToMarkdown(adf)).toBe('check > _Unsupported Jira block: emoji_');
  });

  it('joins multiple blocks with a blank line', () => {
    const adf = doc(
      { type: 'heading', attrs: { level: 2 }, content: [text('Title')] },
      para(text('First paragraph.')),
      para(text('Second paragraph.')),
    );
    expect(adfToMarkdown(adf)).toBe('## Title\n\nFirst paragraph.\n\nSecond paragraph.');
  });
});
