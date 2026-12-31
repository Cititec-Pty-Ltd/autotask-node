/**
 * Remove `<script>...</script>` blocks from text.
 *
 * Works through the text once, so its running time grows in line with the
 * input. End tags are matched the way browsers read them (`</script >`,
 * `</script foo>`). Any script tag still left, or formed when the text around
 * a removed block joins up, has its `<` escaped so it can't be read as a tag.
 */
export function removeScriptBlocks(text: string): string {
  const open = /<script(?=[\s/>]|$)/gi;
  const close = /<\/script(?=[\s/>]|$)/gi;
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
    const tagEnd = text.indexOf('>', end.index);
    position = tagEnd === -1 ? text.length : tagEnd + 1;
  }

  result += text.slice(position);
  return result.replace(/<(?=\/?script\b)/gi, '&lt;');
}
