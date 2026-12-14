// Reads what capture-agent.sh saved under public/agent/: the prompt and the
// session's stream-json events. Nothing here changes a text, a tool input or a
// tool result; it only pairs each tool call with its result and decides how
// long the video lingers on each step.
import {staticFile} from 'remotion';

export type Call = {
  id: string;
  name: string;
  input: Record<string, unknown>;
  result: string;
  isError: boolean;
};

export type Step = {kind: 'call'; call: Call} | {kind: 'text'; text: string};

export type Session = {
  prompt: string;
  model: string;
  tools: string[];
  mcp: {name: string; status: string}[];
  steps: Step[];
  answer: string;
  turns: number;
  durationMs: number;
  costUsd: number;
};

type ToolResultContent = string | {type: string; text?: string}[];

const resultText = (c: ToolResultContent): string =>
  typeof c === 'string' ? c : c.map((p) => p.text ?? '').join('');

export const parseSession = (prompt: string, jsonl: string): Session => {
  const events = jsonl.split('\n').filter((l) => l.trim() !== '').map((l) => JSON.parse(l));
  const s: Session = {
    prompt: prompt.replace(/\n+$/, ''), model: '', tools: [], mcp: [], steps: [], answer: '',
    turns: 0, durationMs: 0, costUsd: 0,
  };
  const calls = new Map<string, Call>();
  for (const e of events) {
    if (e.type === 'init') {
      s.model = e.model;
      s.tools = e.tools;
      s.mcp = e.mcp_servers;
    } else if (e.type === 'assistant') {
      for (const c of e.content) {
        if (c.type === 'text') s.steps.push({kind: 'text', text: c.text});
        else if (c.type === 'tool_use') {
          const call: Call = {id: c.id, name: c.name, input: c.input, result: '', isError: false};
          calls.set(c.id, call);
          s.steps.push({kind: 'call', call});
        }
      }
    } else if (e.type === 'user') {
      for (const c of e.content) {
        const call = calls.get(c.tool_use_id);
        if (call) {
          call.result = resultText(c.content);
          call.isError = c.is_error === true;
        }
      }
    } else if (e.type === 'result') {
      s.turns = e.num_turns;
      s.durationMs = e.duration_ms;
      s.costUsd = e.total_cost_usd;
    }
  }
  // The last text the agent wrote is its answer; it gets its own scene.
  const last = s.steps.length - 1;
  if (last >= 0 && s.steps[last].kind === 'text') {
    s.answer = (s.steps[last] as {kind: 'text'; text: string}).text;
    s.steps = s.steps.slice(0, last);
  }
  return s;
};

export const loadSession = async (): Promise<Session> => {
  const get = async (f: string) => {
    const r = await fetch(staticFile(f));
    if (!r.ok) throw new Error(`${f}: HTTP ${r.status}; run capture-agent.sh first`);
    return r.text();
  };
  return parseSession(await get('agent/prompt.txt'), await get('agent/session.jsonl'));
};

// "mcp__fission__decompile" -> {server: "fission", tool: "decompile"}.
export const mcpName = (name: string): {server: string; tool: string} | null => {
  const m = /^mcp__(.+?)__(.+)$/.exec(name);
  return m ? {server: m[1], tool: m[2]} : null;
};

// The JSON envelope an MCP tool returned, if it is one.
export const envelope = (call: Call): {ok?: boolean; data?: unknown} | null => {
  if (!mcpName(call.name)) return null;
  try {
    return JSON.parse(call.result);
  } catch {
    return null;
  }
};

// Whole-number literals in the agent's later Bash commands, e.g. the constant
// it copied out of the decompiled code. Used only to tint the code lines those
// numbers came from.
export const numbersUsedLater = (steps: Step[], from: number): Set<string> => {
  const out = new Set<string>();
  for (const st of steps.slice(from + 1)) {
    if (st.kind !== 'call' || st.call.name !== 'Bash') continue;
    const cmd = String(st.call.input.command ?? '');
    for (const m of cmd.matchAll(/\b\d{2,}\b/g)) out.add(m[0]);
  }
  return out;
};

// Frames per step at 30 fps. The replay is slower than the real session,
// which the footer says, so a viewer can read each result.
export const FPS = 30;
export const T = {intro: 90, promptHold: 60, outro: 150, answer: 480};

export const promptFrames = (s: Session) => 12 + Math.ceil((s.prompt.length / 70) * FPS) + T.promptHold;

export const stepFrames = (st: Step): number => {
  if (st.kind === 'text') return 120 + Math.ceil(st.text.length / 4);
  const c = st.call;
  const m = mcpName(c.name);
  if (m?.tool === 'decompile') {
    const env = envelope(c) as {data?: {code?: string}[]} | null;
    const lines = env?.data?.[0]?.code?.split('\n').length ?? 10;
    return 150 + lines * 9;
  }
  if (m) return 165;
  return 180;
};

export const replayFrames = (s: Session) =>
  promptFrames(s) + s.steps.reduce((a, st) => a + stepFrames(st), 0);

export const totalFrames = (s: Session) => T.intro + replayFrames(s) + T.answer + T.outro;
