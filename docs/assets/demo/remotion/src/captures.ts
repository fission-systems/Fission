// Loads the files capture.sh wrote under public/captures/. Each step has
// <name>.cmd (the exact command line that ran) and <name>.out (its stdout,
// byte for byte). The video types the .cmd and prints the .out; nothing
// here edits either.
import {useEffect, useState} from 'react';
import {cancelRender, continueRender, delayRender, staticFile} from 'remotion';

export type Capture = {cmd: string; out: string};

const cache = new Map<string, string>();

const useText = (file: string): string | null => {
  const [text, setText] = useState<string | null>(cache.get(file) ?? null);
  const [handle] = useState(() =>
    cache.has(file) ? null : delayRender(`load ${file}`),
  );
  useEffect(() => {
    if (handle === null) return;
    fetch(staticFile(file))
      .then((r) => {
        if (!r.ok) throw new Error(`${file}: HTTP ${r.status}; run capture.sh first`);
        return r.text();
      })
      .then((t) => {
        cache.set(file, t);
        setText(t);
        continueRender(handle);
      })
      .catch((e) => cancelRender(e));
  }, [file, handle]);
  return text;
};

const trimFinalNewline = (s: string) => s.replace(/\n+$/, '');

export const useCapture = (name: string): Capture | null => {
  const cmd = useText(`captures/${name}.cmd`);
  const out = useText(`captures/${name}.out`);
  if (cmd === null || out === null) return null;
  return {cmd: trimFinalNewline(cmd), out: trimFinalNewline(out)};
};

export const useSource = (file: string): string | null => {
  const t = useText(file);
  return t === null ? null : trimFinalNewline(t);
};
