// Tiny tokenizers that only colour text; they never change a character.
// Every rendered line is the captured line, split into coloured spans.
import {syntax, ui} from './theme';

export type Span = {text: string; color?: string; bold?: boolean};
export type Line = Span[];

const C_KEYWORDS = new Set([
  'if', 'else', 'switch', 'case', 'default', 'return', 'do', 'while', 'for',
  'break', 'continue', 'goto', 'typedef', 'struct', 'union', 'enum', 'extern',
  'static', 'const', 'sizeof', 'volatile',
]);
const C_TYPES = new Set([
  'int', 'long', 'short', 'char', 'void', 'unsigned', 'signed', 'float',
  'double', 'bool', 'uint', 'uchar', 'ushort', 'ulong', 'longlong',
  'ulonglong', 'undefined', 'undefined1', 'undefined2', 'undefined4',
  'undefined8', 'size_t', 'uint8_t', 'uint16_t', 'uint32_t', 'uint64_t',
  'int8_t', 'int16_t', 'int32_t', 'int64_t',
]);

const C_TOKEN =
  /(\/\/.*$|\/\*.*?\*\/)|("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')|(\b0x[0-9a-fA-F]+\b|\b\d+\b)|([A-Za-z_][A-Za-z0-9_]*)|(\s+)|(.)/g;

export const highlightC = (src: string, typeNames: string[] = []): Line[] => {
  const extraTypes = new Set(typeNames);
  return src.split('\n').map((line) => {
    const spans: Span[] = [];
    for (const m of line.matchAll(C_TOKEN)) {
      const [tok, comment, str, num, ident] = m;
      if (comment) spans.push({text: tok, color: syntax.comment});
      else if (str) spans.push({text: tok, color: syntax.string});
      else if (num) spans.push({text: tok, color: syntax.number});
      else if (ident) {
        const rest = line.slice((m.index ?? 0) + tok.length);
        if (C_KEYWORDS.has(tok)) spans.push({text: tok, color: syntax.keyword});
        else if (C_TYPES.has(tok) || extraTypes.has(tok))
          spans.push({text: tok, color: syntax.type});
        else if (/^\s*\(/.test(rest)) spans.push({text: tok, color: syntax.func});
        else spans.push({text: tok, color: ui.text});
      } else if (/^\s+$/.test(tok)) spans.push({text: tok});
      else spans.push({text: tok, color: syntax.punct});
    }
    return spans;
  });
};

const JSON_TOKEN =
  /("(?:[^"\\]|\\.)*")(\s*:)?|(-?\b\d+(?:\.\d+)?\b)|\b(true|false|null)\b|(\s+)|(.)/g;

export const highlightJson = (src: string): Line[] =>
  src.split('\n').map((line) => {
    const spans: Span[] = [];
    for (const m of line.matchAll(JSON_TOKEN)) {
      const [tok, str, colon, num, lit] = m;
      if (str && colon) {
        spans.push({text: str, color: syntax.key});
        spans.push({text: colon, color: syntax.punct});
      } else if (str) spans.push({text: tok, color: syntax.string});
      else if (num) spans.push({text: tok, color: syntax.number});
      else if (lit) spans.push({text: tok, color: syntax.literal});
      else if (/^\s+$/.test(tok)) spans.push({text: tok});
      else spans.push({text: tok, color: syntax.punct});
    }
    return spans;
  });

// The CLI colours some output with SGR escapes; keep those colours.
const ANSI_COLORS: Record<number, string> = {
  30: '#5C6A8A', 31: '#FF6B81', 32: '#4FD1A5', 33: '#FFCB6B',
  34: '#82AAFF', 35: '#C792EA', 36: '#5FC8F5', 37: '#D7DEF0',
  90: '#7C87A6', 91: '#FF8FA3', 92: '#7EE2B8', 93: '#FFE08A',
  94: '#A5C2FF', 95: '#DDB3F5', 96: '#8EDCF8', 97: '#FFFFFF',
};

export const parseAnsi = (src: string): Line[] =>
  src.split('\n').map((line) => {
    const spans: Span[] = [];
    let color: string | undefined;
    let bold = false;
    let faint = false;
    const parts = line.split(/\x1b\[([0-9;]*)m/);
    parts.forEach((part, i) => {
      if (i % 2 === 0) {
        if (part) spans.push({text: part, color: color ?? (faint ? ui.dim : ui.text), bold});
        return;
      }
      const codes = part === '' ? [0] : part.split(';').map(Number);
      for (const code of codes) {
        if (code === 0) {
          color = undefined;
          bold = false;
          faint = false;
        } else if (code === 1) bold = true;
        else if (code === 2) faint = true;
        else if (code === 22) bold = faint = false;
        else if (code === 39) color = undefined;
        else if (ANSI_COLORS[code]) color = ANSI_COLORS[code];
      }
    });
    return spans;
  });

export const plain = (src: string): Line[] =>
  src.split('\n').map((l) => [{text: l, color: ui.text}]);
