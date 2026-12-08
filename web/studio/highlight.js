// Token classes for the decompiled C, for colour only. Pure: no DOM, so
// `highlight.test.mjs` runs it under node. The page puts each token in a
// span with `textContent`, never as markup, so a name or string from the
// binary cannot become HTML.
//
// tokenize(line) -> [{ kind, text }], kind one of
// "kw" | "type" | "num" | "str" | "com" | "fn" | "" (plain). Joining the
// texts gives the line back exactly. A block comment that does not close on
// its line runs to the end of it; Fission's C output puts none across lines.

const KEYWORDS = new Set([
  "if", "else", "while", "do", "for", "return", "switch", "case", "default", "break", "continue",
  "goto", "sizeof", "typedef", "static", "extern", "volatile", "register", "inline",
]);

const TYPES = new Set([
  "void", "char", "short", "int", "long", "float", "double", "signed", "unsigned", "bool", "_Bool",
  "struct", "union", "enum", "const", "uchar", "ushort", "uint", "ulong", "longlong", "ulonglong",
  "byte", "word", "dword", "qword", "size_t", "ssize_t", "wchar_t", "code", "undefined",
]);

const TYPE_PATTERN = /^(u?int\d+_t|undefined\d+|float\d+)$/;

export function tokenize(line) {
  const out = [];
  const push = (kind, text) => {
    const last = out[out.length - 1];
    if (last && last.kind === kind && kind === "") last.text += text;
    else out.push({ kind, text });
  };
  let i = 0;
  while (i < line.length) {
    const rest = line.slice(i);
    let m;
    if (rest.startsWith("//")) {
      push("com", rest);
      break;
    }
    if (rest.startsWith("/*")) {
      const end = rest.indexOf("*/", 2);
      const text = end < 0 ? rest : rest.slice(0, end + 2);
      push("com", text);
      i += text.length;
      continue;
    }
    if (rest[0] === '"' || rest[0] === "'") {
      const quote = rest[0];
      let j = 1;
      while (j < rest.length && rest[j] !== quote) j += rest[j] === "\\" ? 2 : 1;
      const text = rest.slice(0, Math.min(j + 1, rest.length));
      push("str", text);
      i += text.length;
      continue;
    }
    if ((m = /^(0[xX][0-9a-fA-F]+|\d+(\.\d+)?([eE][+-]?\d+)?)[uUlLfF]*/.exec(rest))) {
      push("num", m[0]);
      i += m[0].length;
      continue;
    }
    if ((m = /^[A-Za-z_$][\w$]*/.exec(rest))) {
      const word = m[0];
      const after = rest.slice(word.length);
      let kind = "";
      if (KEYWORDS.has(word)) kind = "kw";
      else if (TYPES.has(word) || TYPE_PATTERN.test(word)) kind = "type";
      else if (/^\s*\(/.test(after)) kind = "fn";
      push(kind, word);
      i += word.length;
      continue;
    }
    push("", rest[0]);
    i += 1;
  }
  return out;
}
