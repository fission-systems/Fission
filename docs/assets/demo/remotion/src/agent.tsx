// The agent demo: a replay of one real Claude Code session (capture-agent.sh)
// in which the agent cracks ../crackme through `fission_cli mcp`. Every prompt,
// tool call, tool result and answer shown is the captured text; this file
// only lays it out and paces it.
import React from 'react';
import {AbsoluteFill, interpolate, Sequence, Series, spring, useCurrentFrame, useVideoConfig} from 'remotion';
import {Background, clamp, GradientText, Lines, Mark, SceneFade, Terminal, Window} from './components';
import {highlightC, plain, type Line} from './highlight';
import {
  envelope, mcpName, numbersUsedLater, promptFrames, replayFrames, stepFrames, T,
  type Call, type Session, type Step,
} from './session';
import {brand, mono, sans, syntax, ui} from './theme';

const PAD = 48;

const fmtSeconds = (ms: number) => `${(ms / 1000).toFixed(1)} s`;

// Small print under the replay: what this is and how fast it really ran.
const Footer: React.FC<{s: Session}> = ({s}) => (
  <div
    style={{
      position: 'absolute', left: 0, right: 0, bottom: 18, textAlign: 'center',
      fontFamily: sans, fontSize: 15, color: ui.dim,
    }}
  >
    Replay of one real <span style={{fontFamily: mono, color: ui.text}}>claude -p</span> session ({s.model}): {s.turns} turns,{' '}
    {fmtSeconds(s.durationMs)}, USD {s.costUsd.toFixed(3)}. Slowed down here so each result can be read.
  </div>
);

const callLabel = (c: Call): string => {
  const m = mcpName(c.name);
  if (m) return `${m.server} · ${m.tool}`;
  return c.name;
};

const callArgs = (c: Call): string => {
  if (c.name === 'Bash') return String(c.input.command ?? '');
  return Object.entries(c.input).map(([k, v]) => `${k}: ${JSON.stringify(v)}`).join(', ');
};

// Caption above the replay for each step, built from the call itself.
const stepCaption = (st: Step): {title: string; note: string} => {
  if (st.kind === 'text') return {title: 'Claude', note: ''};
  const c = st.call;
  const m = mcpName(c.name);
  if (m) {
    const target = c.input.name ?? c.input.addr ?? '';
    return {title: m.tool + (target ? ` ${target}` : ''), note: `MCP tool of fission_cli mcp`};
  }
  const first = String(c.input.command ?? '').trim().split(/\s+/)[0];
  return {title: `${c.name} · ${first}`, note: first === 'run-linux' ? 'the real binary, in a linux/amd64 container' : 'a tool Claude Code already has'};
};

export const AgentIntro: React.FC<{duration: number}> = ({duration}) => {
  const frame = useCurrentFrame();
  const {fps} = useVideoConfig();
  const word = spring({frame: frame - 14, fps, config: {damping: 18}});
  const tag = interpolate(frame, [30, 46], [0, 1], clamp);
  const exit = interpolate(frame, [duration - 12, duration], [1, 0], clamp);
  return (
    <AbsoluteFill style={{alignItems: 'center', justifyContent: 'center', opacity: exit}}>
      <div style={{display: 'flex', alignItems: 'center', gap: 28}}>
        <Mark size={120} />
        <div style={{opacity: word, transform: `translateX(${(1 - word) * -20}px)`}}>
          <div style={{fontFamily: sans, fontWeight: 800, fontSize: 64, letterSpacing: -2, color: '#F4F6FC', lineHeight: 1.05}}>
            An agent cracks a binary
          </div>
          <div style={{fontFamily: mono, fontSize: 24, color: ui.dim, marginTop: 12}}>
            Claude Code + <GradientText style={{fontWeight: 700}}>fission_cli mcp</GradientText>
          </div>
        </div>
      </div>
      <div style={{marginTop: 40, fontFamily: sans, fontSize: 24, color: ui.text, opacity: tag}}>
        A real session, replayed: every prompt, tool call and result is the captured text.
      </div>
    </AbsoluteFill>
  );
};

// One step in the agent's transcript: the call, its arguments, and the first
// line of what came back.
const CallRow: React.FC<{call: Call; at: number}> = ({call, at}) => {
  const frame = useCurrentFrame() - at;
  const running = frame < 18;
  const enter = interpolate(frame, [0, 6], [0, 1], clamp);
  const dot = running ? (Math.floor(frame / 6) % 2 === 0 ? brand.amber : 'transparent') : call.isError ? '#FF6B81' : ui.prompt;
  const env = envelope(call);
  const summary = env ? call.result.split('\n')[0] : call.result;
  return (
    <div style={{opacity: enter, display: 'flex', flexDirection: 'column', gap: 3, fontFamily: mono, fontSize: 14, lineHeight: 1.45}}>
      <div style={{display: 'flex', alignItems: 'center', gap: 9}}>
        <div style={{width: 9, height: 9, borderRadius: 5, background: dot, flexShrink: 0}} />
        <span style={{color: '#F4F6FC', fontWeight: 700}}>{callLabel(call)}</span>
      </div>
      <div
        style={{
          marginLeft: 18, color: ui.text, whiteSpace: 'pre-wrap', overflowWrap: 'anywhere',
          display: '-webkit-box', WebkitLineClamp: 4, WebkitBoxOrient: 'vertical', overflow: 'hidden',
        }}
      >
        {callArgs(call)}
      </div>
      <div
        style={{
          marginLeft: 18, color: ui.dim, visibility: running ? 'hidden' : 'visible', whiteSpace: 'pre-wrap',
          overflowWrap: 'anywhere', display: '-webkit-box', WebkitLineClamp: env ? 1 : 2,
          WebkitBoxOrient: 'vertical', overflow: 'hidden',
        }}
      >
        ⎿ {summary}
      </div>
    </div>
  );
};

const TextRow: React.FC<{text: string; at: number}> = ({text, at}) => {
  const frame = useCurrentFrame() - at;
  return (
    <div style={{opacity: interpolate(frame, [0, 6], [0, 1], clamp), fontFamily: sans, fontSize: 15, color: ui.text, lineHeight: 1.45, whiteSpace: 'pre-wrap'}}>
      {text}
    </div>
  );
};

const PromptBox: React.FC<{prompt: string}> = ({prompt}) => {
  const frame = useCurrentFrame();
  const {fps} = useVideoConfig();
  const typed = Math.max(0, Math.floor(((frame - 12) / fps) * 70));
  return (
    <div
      style={{
        borderLeft: `3px solid ${brand.violet}`, padding: '8px 12px', background: 'rgba(112,89,246,0.08)',
        borderRadius: 6, fontFamily: mono, fontSize: 14, lineHeight: 1.45, color: '#F4F6FC',
        whiteSpace: 'pre-wrap', overflowWrap: 'anywhere',
      }}
    >
      <span style={{color: brand.violet, fontWeight: 700}}>&gt; </span>
      {prompt.slice(0, typed)}
      <span style={{color: 'transparent'}}>{prompt.slice(typed)}</span>
    </div>
  );
};

// Right-hand panels, one per kind of step.
const ToolsPanel: React.FC<{s: Session}> = ({s}) => (
  <Window title="tools in this session" accent={brand.blue} style={{flex: 1}}>
    <div style={{padding: '18px 22px', fontFamily: mono, fontSize: 16, lineHeight: 1.6, color: ui.text}}>
      {s.mcp.map((m) => (
        <div key={m.name}>
          <span style={{color: ui.dim}}>MCP server </span>
          <span style={{color: '#F4F6FC', fontWeight: 700}}>{m.name}</span>
          <span style={{color: ui.dim}}>: </span>
          <span style={{color: m.status === 'connected' ? ui.prompt : '#FF6B81'}}>{m.status}</span>
        </div>
      ))}
      <div style={{height: 14}} />
      {s.tools.map((t) => (
        <div key={t} style={{color: t.startsWith('mcp__') ? syntax.func : ui.text}}>{t}</div>
      ))}
    </div>
  </Window>
);

type FnRow = {address: string; size: number; name: string};

const ListPanel: React.FC<{call: Call; focus: Set<string>}> = ({call, focus}) => {
  const env = envelope(call) as {ok?: boolean; data?: FnRow[]} | null;
  const rows = env?.data ?? [];
  const frame = useCurrentFrame();
  const tint = interpolate(frame, [40, 52], [0, 1], clamp);
  return (
    <Window title={`${callLabel(call)} → data[]`} accent={brand.blue} style={{flex: 1}}>
      <div style={{padding: '18px 22px', fontFamily: mono, fontSize: 17, lineHeight: 1.7}}>
        <div style={{color: ui.dim, marginBottom: 8}}>
          ok: <span style={{color: syntax.literal}}>{String(env?.ok)}</span> · {rows.length} items
        </div>
        <div style={{display: 'grid', gridTemplateColumns: 'auto auto 1fr', columnGap: 28}}>
          {['address', 'size', 'name'].map((h) => (
            <div key={h} style={{color: ui.dim, borderBottom: `1px solid ${ui.border}`}}>{h}</div>
          ))}
          {rows.map((r) => {
            const on = focus.has(r.name);
            const bg = on ? `rgba(255,168,28,${0.16 * tint})` : 'transparent';
            return (
              <React.Fragment key={r.address}>
                <div style={{color: syntax.number, background: bg}}>{r.address}</div>
                <div style={{color: syntax.number, background: bg, textAlign: 'right'}}>{r.size}</div>
                <div style={{color: on ? '#F4F6FC' : ui.text, fontWeight: on ? 700 : 400, background: bg}}>{r.name}</div>
              </React.Fragment>
            );
          })}
        </div>
      </div>
    </Window>
  );
};

const DecompPanel: React.FC<{call: Call; used: Set<string>}> = ({call, used}) => {
  const env = envelope(call) as {data?: {code?: string; address?: string}[]} | null;
  const item = env?.data?.[0];
  const code = item?.code?.replace(/\n+$/, '') ?? call.result;
  const lines = code.split('\n');
  const frame = useCurrentFrame();
  const shown = Math.max(0, (frame - 18) * 1.6);
  // Fit every line in the window (about 516 px tall) rather than cut any off.
  const fontSize = Math.min(14.5, 512 / (lines.length * 1.42));
  // Lines holding a number the agent later fed to python get a tint.
  const tint = interpolate(frame, [18 + lines.length / 1.6 + 30, 18 + lines.length / 1.6 + 42], [0, 1], clamp);
  const hits = lines.map((l) => [...used].some((n) => new RegExp(`\\b${n}\\b`).test(l)));
  const hl = highlightC(code);
  return (
    <Window title={`${callLabel(call)} → data[0].code${item?.address ? ` (${item.address})` : ''}`} accent={brand.violet} style={{flex: 1}}>
      <div style={{padding: '14px 20px', position: 'relative'}}>
        {hits.map((h, i) =>
          h ? (
            <div
              key={i}
              style={{
                position: 'absolute', left: 8, right: 8, top: 14 + i * fontSize * 1.42, height: fontSize * 1.42,
                background: `rgba(255,168,28,${0.16 * tint})`, borderLeft: `3px solid rgba(255,168,28,${tint})`, borderRadius: 3,
              }}
            />
          ) : null,
        )}
        <div style={{position: 'relative'}}>
          <Lines lines={hl} shown={shown} fontSize={fontSize} lineHeight={1.42} />
        </div>
      </div>
    </Window>
  );
};

const BashPanel: React.FC<{call: Call}> = ({call}) => {
  const out: Line[] = call.isError
    ? plain(call.result).map((l) => l.map((sp) => ({...sp, color: '#FF6B81'})))
    : plain(call.result);
  return (
    <Window title="Bash" accent={brand.orange} style={{flex: 1}}>
      <Terminal cmd={String(call.input.command ?? '')} out={out} fontSize={17} />
    </Window>
  );
};

const StepPanel: React.FC<{s: Session; index: number}> = ({s, index}) => {
  const st = s.steps[index];
  const frame = useCurrentFrame();
  const fade = interpolate(frame, [0, 8], [0, 1], clamp);
  let body: React.ReactNode = null;
  if (st.kind === 'text') body = <ToolsPanel s={s} />;
  else {
    const m = mcpName(st.call.name);
    if (m?.tool === 'list_functions') {
      const focus = new Set<string>();
      for (const later of s.steps.slice(index + 1))
        if (later.kind === 'call' && typeof later.call.input.name === 'string') focus.add(later.call.input.name);
      body = <ListPanel call={st.call} focus={focus} />;
    } else if (m?.tool === 'decompile') body = <DecompPanel call={st.call} used={numbersUsedLater(s.steps, index)} />;
    else if (st.call.name === 'Bash') body = <BashPanel call={st.call} />;
    else
      body = (
        <Window title={callLabel(st.call)} style={{flex: 1}}>
          <div style={{padding: '14px 20px'}}>
            <Lines lines={plain(st.call.result)} fontSize={14} />
          </div>
        </Window>
      );
  }
  return <div style={{flex: 1, display: 'flex', opacity: fade, minHeight: 0}}>{body}</div>;
};

const Caption: React.FC<{index: number; title: string; note: string}> = ({index, title, note}) => {
  const frame = useCurrentFrame();
  const enter = interpolate(frame, [0, 8], [0, 1], clamp);
  return (
    <div style={{display: 'flex', alignItems: 'baseline', gap: 16, fontFamily: sans, opacity: enter, height: 40}}>
      <GradientText style={{fontFamily: mono, fontWeight: 700, fontSize: 20}}>{String(index).padStart(2, '0')}</GradientText>
      <span style={{color: '#F4F6FC', fontWeight: 800, fontSize: 28, letterSpacing: -0.5}}>{title}</span>
      {note ? <span style={{color: ui.dim, fontSize: 18}}>{note}</span> : null}
    </div>
  );
};

export const Replay: React.FC<{s: Session}> = ({s}) => {
  const frame = useCurrentFrame();
  const starts: number[] = [];
  let t = promptFrames(s);
  for (const st of s.steps) {
    starts.push(t);
    t += stepFrames(st);
  }
  const current = starts.reduce((acc, st, i) => (frame >= st ? i : acc), -1);
  const duration = replayFrames(s);
  return (
    <SceneFade duration={duration}>
      <AbsoluteFill style={{padding: `30px ${PAD}px 52px`, display: 'flex', flexDirection: 'column', gap: 16}}>
        {current < 0 ? (
          <Sequence layout="none" durationInFrames={starts[0] ?? duration}>
            <Caption index={1} title="The task" note="one prompt, no source code" />
          </Sequence>
        ) : (
          <Sequence key={current} layout="none" from={starts[current]}>
            <Caption index={current + 2} {...stepCaption(s.steps[current])} />
          </Sequence>
        )}
        <div style={{flex: 1, display: 'flex', gap: 22, minHeight: 0}}>
          <Window title="Claude Code" accent={brand.violet} style={{width: 470, flexShrink: 0}}>
            <div
              style={{
                position: 'absolute', inset: 0, padding: '16px 18px', display: 'flex', flexDirection: 'column',
                justifyContent: 'flex-end', gap: 16, overflow: 'hidden',
              }}
            >
              <div style={{flex: 1}} />
              <PromptBox prompt={s.prompt} />
              {s.steps.map((st, i) =>
                frame >= starts[i] ? (
                  <Sequence key={i} layout="none" from={starts[i]}>
                    {st.kind === 'call' ? <CallRow call={st.call} at={0} /> : <TextRow text={st.text} at={0} />}
                  </Sequence>
                ) : null,
              )}
            </div>
          </Window>
          {current < 0 ? (
            <div style={{flex: 1, display: 'flex', opacity: interpolate(frame, [20, 30], [0, 1], clamp)}}>
              <ToolsPanel s={s} />
            </div>
          ) : (
            <Sequence key={current} layout="none" from={starts[current]}>
              <StepPanel s={s} index={current} />
            </Sequence>
          )}
        </div>
      </AbsoluteFill>
      <Footer s={s} />
    </SceneFade>
  );
};

// `inline code` and **bold**, the way Claude Code itself shows its answer.
const inline = (text: string): React.ReactNode[] =>
  text.split(/(`[^`]+`|\*\*[^*]+\*\*)/).map((part, i) => {
    if (part.startsWith('`') && part.endsWith('`') && part.length > 1)
      return (
        <span key={i} style={{fontFamily: mono, color: syntax.key, fontSize: '0.92em'}}>
          {part.slice(1, -1)}
        </span>
      );
    if (part.startsWith('**') && part.endsWith('**'))
      return (
        <span key={i} style={{fontWeight: 700, color: '#F4F6FC'}}>
          {part.slice(2, -2)}
        </span>
      );
    return <span key={i}>{part}</span>;
  });

export const AnswerScene: React.FC<{s: Session; duration: number}> = ({s, duration}) => {
  const frame = useCurrentFrame();
  const {fps} = useVideoConfig();
  const paras = s.answer.split('\n');
  const shown = Math.max(0, (frame - 10) / 7);
  const run = [...s.steps].reverse().find((st) => st.kind === 'call' && st.call.name === 'Bash');
  const runCall = run && run.kind === 'call' ? run.call : null;
  const pop = spring({frame: frame - 10 - paras.length * 7 - 10, fps, config: {damping: 14, stiffness: 140}});
  return (
    <SceneFade duration={duration}>
      <AbsoluteFill style={{padding: `30px ${PAD}px 52px`, display: 'flex', flexDirection: 'column', gap: 16}}>
        <Caption index={s.steps.length + 2} title="The answer" note="the agent's last message, as written" />
        <Window title="Claude Code" accent={brand.violet} style={{flex: 1}}>
          <div style={{padding: '24px 32px', fontFamily: sans, fontSize: 22, lineHeight: 1.5, color: ui.text}}>
            {paras.map((p, i) => (
              <div key={i} style={{minHeight: 22 * 0.75, visibility: i < shown ? 'visible' : 'hidden', whiteSpace: 'pre-wrap'}}>
                {inline(p)}
              </div>
            ))}
          </div>
        </Window>
        {runCall ? (
          <div
            style={{
              alignSelf: 'center', display: 'flex', alignItems: 'center', gap: 18, opacity: pop,
              transform: `scale(${0.92 + pop * 0.08})`, padding: '12px 26px', borderRadius: 14,
              background: 'rgba(79,209,165,0.08)', border: '1px solid rgba(79,209,165,0.45)',
              fontFamily: mono, fontSize: 19,
            }}
          >
            <svg width="30" height="30" viewBox="0 0 44 44">
              <circle cx="22" cy="22" r="20" fill="none" stroke={ui.prompt} strokeWidth="3" />
              <path d="M13 22.5 L19.5 29 L31.5 16" fill="none" stroke={ui.prompt} strokeWidth="3.5" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
            <span style={{color: ui.prompt, fontWeight: 700}}>$ </span>
            <span style={{color: '#F4F6FC'}}>{String(runCall.input.command ?? '')}</span>
            <span style={{color: ui.dim}}>→</span>
            <span style={{color: ui.prompt, fontWeight: 700}}>{runCall.result.replace(/\n+$/, '')}</span>
          </div>
        ) : null}
      </AbsoluteFill>
      <Footer s={s} />
    </SceneFade>
  );
};

export const AgentOutro: React.FC = () => {
  const frame = useCurrentFrame();
  const {fps} = useVideoConfig();
  const a = spring({frame: frame - 10, fps, config: {damping: 18}});
  const b = spring({frame: frame - 18, fps, config: {damping: 18}});
  const box: React.CSSProperties = {
    fontFamily: mono, fontSize: 24, color: '#F4F6FC', background: ui.window,
    border: `1px solid ${ui.border}`, borderRadius: 12, padding: '14px 24px',
  };
  return (
    <AbsoluteFill style={{alignItems: 'center', justifyContent: 'center', gap: 26}}>
      <div style={{display: 'flex', alignItems: 'center', gap: 22}}>
        <Mark size={84} />
        <div style={{fontFamily: sans, fontWeight: 800, fontSize: 60, letterSpacing: -2, color: '#F4F6FC'}}>Fission</div>
      </div>
      <div style={{opacity: a, transform: `translateY(${(1 - a) * 14}px)`, ...box}}>
        <span style={{color: ui.prompt, fontWeight: 700}}>$ </span>claude mcp add fission -- fission_cli mcp
      </div>
      <div style={{opacity: b, fontFamily: mono, fontSize: 21, color: ui.dim}}>
        github.com/<GradientText style={{fontWeight: 700}}>fission-systems/Fission</GradientText>
      </div>
    </AbsoluteFill>
  );
};

export const AgentDemo: React.FC<{session: Session | null}> = ({session}) => {
  if (!session) return null;
  return (
    <AbsoluteFill>
      <Background />
      <Series>
        <Series.Sequence durationInFrames={T.intro}><AgentIntro duration={T.intro} /></Series.Sequence>
        <Series.Sequence durationInFrames={replayFrames(session)}><Replay s={session} /></Series.Sequence>
        <Series.Sequence durationInFrames={T.answer}><AnswerScene s={session} duration={T.answer} /></Series.Sequence>
        <Series.Sequence durationInFrames={T.outro}><AgentOutro /></Series.Sequence>
      </Series>
    </AbsoluteFill>
  );
};
