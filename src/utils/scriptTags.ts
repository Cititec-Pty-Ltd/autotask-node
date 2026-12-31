/**
 * Remove `<script>...</script>` blocks from text.
 *
 * Works through the text once, so its running time grows in line with the
 * input. End tags are matched the way browsers read them (`</script >`,
 * `</script foo>`). Any script tag still left, or formed when the text around
 * a removed block joins up, has its `<` escaped so it can't be read as a tag.
 */
export function removeScriptBlocks(text: string): string {
  const open = /<script(?=[\t\n\f\r />]|$)/gi;
  const close = /<\/script(?=[\t\n\f\r />]|$)/gi;
  let result = '';
  let position = 0;

  for (;;) {
    open.lastIndex = position;
    const start = open.exec(text);
    if (!start) break;

    close.lastIndex = start.index;
    const end = close.exec(text);
    if (!end) break;

    result += text.slice(position, start.index);
    position = findTagEnd(text, end.index);
  }

  result += text.slice(position);
  return result.replace(/<(?=\/?script\b)/gi, '&lt;');
}

/**
 * Position just after the tag starting at `start`. A `>` inside a quoted
 * attribute value doesn't end the tag. An unfinished tag runs to the end.
 */
function findTagEnd(text: string, start: number): number {
  let afterEquals = false;

  for (let i = start; i < text.length; i++) {
    const char = text[i];
    if (char === '>') return i + 1;
    if (afterEquals && (char === '"' || char === "'")) {
      const quoteEnd = text.indexOf(char, i + 1);
      if (quoteEnd === -1) return text.length;
      i = quoteEnd;
      afterEquals = false;
    } else if (char === '=') {
      afterEquals = true;
    } else if (!/[\t\n\f\r ]/.test(char)) {
      afterEquals = false;
    }
  }

  return text.length;
}
