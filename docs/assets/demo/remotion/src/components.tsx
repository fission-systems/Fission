import React from 'react';
import {AbsoluteFill, Easing, interpolate, spring, useCurrentFrame, useVideoConfig} from 'remotion';
import type {Line} from './highlight';
import {brand, brandGradient, mono, sans, ui} from './theme';

export const clamp = {extrapolateLeft: 'clamp', extrapolateRight: 'clamp'} as const;

// Static on purpose: a moving backdrop changes every pixel of every frame and
// multiplies the GIF size.
export const Background: React.FC = () => {
  return (
    <AbsoluteFill style={{background: ui.bg0}}>
      <AbsoluteFill
        style={{
          background: `radial-gradient(900px 520px at 18% 0%, rgba(62,133,251,0.20), transparent 70%),
            radial-gradient(800px 520px at 92% 100%, rgba(193,63,214,0.16), transparent 70%),
            linear-gradient(180deg, ${ui.bg1}, ${ui.bg0})`,
        }}
      />
      <AbsoluteFill
        style={{
          backgroundImage:
            'linear-gradient(rgba(148,163,214,0.045) 1px, transparent 1px), linear-gradient(90deg, rgba(148,163,214,0.045) 1px, transparent 1px)',
          backgroundSize: '40px 40px',
          maskImage: 'radial-gradient(ellipse at center, black 30%, transparent 80%)',
        }}
      />
    </AbsoluteFill>
  );
};

// docs/assets/branding/fission-mark.svg, drawn in: the spine and spurs trace out, then the pads land.
export const Mark: React.FC<{size: number; delay?: number}> = ({size, delay = 0}) => {
  const frame = useCurrentFrame() - delay;
  const {fps} = useVideoConfig();
  const draw = (start: number) =>
    interpolate(frame, [start, start + 18], [1, 0], {...clamp, easing: Easing.out(Easing.cubic)});
  const pad = (start: number) => spring({frame: frame - start, fps, config: {damping: 12, stiffness: 160}});
  const tile = spring({frame, fps, config: {damping: 16}});
  const paths = [
    {d: 'M146 436 V186 L194 138 H346', len: 520, at: 0},
    {d: 'M146 278 L194 230 H310', len: 190, at: 8},
    {d: 'M146 358 L194 310 H274', len: 150, at: 12},
  ];
  const pads = [
    {x: 338, y: 106, fill: '#FFA81C', at: 16},
    {x: 302, y: 198, fill: '#C13FD6', at: 20},
    {x: 266, y: 278, fill: '#7B61FF', at: 24},
  ];
  return (
    <svg viewBox="0 0 512 512" width={size} height={size} style={{overflow: 'visible'}}>
      <defs>
        <linearGradient id="trace" x1="140" y1="452" x2="400" y2="96" gradientUnits="userSpaceOnUse">
          <stop offset="0" stopColor="#159CFF" />
          <stop offset="0.22" stopColor="#3E85FB" />
          <stop offset="0.42" stopColor="#7059F6" />
          <stop offset="0.62" stopColor="#C13FD6" />
          <stop offset="0.84" stopColor="#FF7A2F" />
          <stop offset="1" stopColor="#FFA81C" />
        </linearGradient>
        <linearGradient id="tile" x1="256" y1="36" x2="256" y2="476" gradientUnits="userSpaceOnUse">
          <stop offset="0" stopColor="#FFFFFF" />
          <stop offset="1" stopColor="#F2F3F6" />
        </linearGradient>
      </defs>
      <rect
        x="36" y="36" width="440" height="440" rx="104" ry="104" fill="url(#tile)"
        style={{transform: `scale(${tile})`, transformOrigin: '256px 256px'}}
      />
      <g fill="none" stroke="url(#trace)" strokeWidth={32} strokeLinecap="round" strokeLinejoin="round">
        {paths.map((p) => (
          <path key={p.d} d={p.d} strokeDasharray={p.len} strokeDashoffset={p.len * draw(p.at)} />
        ))}
      </g>
      {pads.map((p) => (
        <rect
          key={p.fill} x={p.x} y={p.y} width={64} height={64} rx={17} ry={17} fill={p.fill}
          style={{transform: `scale(${pad(p.at)})`, transformOrigin: `${p.x + 32}px ${p.y + 32}px`}}
        />
      ))}
    </svg>
  );
};

export const GradientText: React.FC<{children: React.ReactNode; style?: React.CSSProperties}> = ({children, style}) => (
  <span
    style={{
      backgroundImage: brandGradient,
      WebkitBackgroundClip: 'text',
      backgroundClip: 'text',
      color: 'transparent',
      ...style,
    }}
  >
    {children}
  </span>
);

// "01  Inspect" style heading above a scene.
export const StepTitle: React.FC<{step: string; title: string; note?: string}> = ({step, title, note}) => {
  const frame = useCurrentFrame();
  const {fps} = useVideoConfig();
  const enter = spring({frame, fps, config: {damping: 18}});
  return (
    <div
      style={{
        display: 'flex', alignItems: 'baseline', gap: 18,
        opacity: enter, transform: `translateY(${(1 - enter) * 16}px)`,
        fontFamily: sans,
      }}
    >
      <GradientText style={{fontFamily: mono, fontWeight: 700, fontSize: 22}}>{step}</GradientText>
      <span style={{color: '#F4F6FC', fontWeight: 800, fontSize: 32, letterSpacing: -0.5}}>{title}</span>
      {note ? <span style={{color: ui.dim, fontSize: 20, fontWeight: 400}}>{note}</span> : null}
    </div>
  );
};

export const Window: React.FC<{
  title: string;
  children: React.ReactNode;
  style?: React.CSSProperties;
  accent?: string;
}> = ({title, children, style, accent = brand.violet}) => (
  <div
    style={{
      background: ui.window,
      borderRadius: 14,
      border: `1px solid ${ui.border}`,
      boxShadow: `0 30px 80px rgba(0,0,0,0.55), 0 0 0 1px rgba(255,255,255,0.02), 0 0 60px ${accent}22`,
      overflow: 'hidden',
      display: 'flex',
      flexDirection: 'column',
      ...style,
    }}
  >
    <div
      style={{
        height: 38, flexShrink: 0, background: ui.windowBar, display: 'flex', alignItems: 'center',
        padding: '0 16px', gap: 8, borderBottom: `1px solid ${ui.border}`,
      }}
    >
      {['#FF5F57', '#FEBC2E', '#28C840'].map((c) => (
        <div key={c} style={{width: 12, height: 12, borderRadius: 6, background: c}} />
      ))}
      <div style={{flex: 1, textAlign: 'center', color: ui.dim, fontFamily: mono, fontSize: 14, marginRight: 52}}>
        {title}
      </div>
    </div>
    <div style={{flex: 1, position: 'relative'}}>{children}</div>
  </div>
);

// Every line is laid out from the first frame (unrevealed ones are invisible),
// so a window never changes size while text appears.
export const Lines: React.FC<{lines: Line[]; shown?: number; fontSize: number; lineHeight?: number}> = ({
  lines,
  shown = lines.length,
  fontSize,
  lineHeight = 1.5,
}) => (
  <div style={{fontFamily: mono, fontSize, lineHeight, whiteSpace: 'pre-wrap', overflowWrap: 'anywhere', fontVariantLigatures: 'none'}}>
    {lines.map((line, i) => (
      <div key={i} style={{minHeight: fontSize * lineHeight, visibility: i < Math.floor(shown) ? 'visible' : 'hidden'}}>
        {line.map((s, j) => (
          <span key={j} style={{color: s.color, fontWeight: s.bold ? 700 : 400}}>
            {s.text}
          </span>
        ))}
      </div>
    ))}
  </div>
);

export type TermTiming = {typeAt: number; cps: number; enterPause: number; linesPerFrame: number};
export const defaultTiming: TermTiming = {typeAt: 10, cps: 42, enterPause: 9, linesPerFrame: 1.6};

// Frame at which the command has been typed and Enter pressed.
// Long commands type faster, so none takes more than ~1.8 s.
const typingCps = (cmd: string, t: TermTiming) => Math.max(t.cps, cmd.length / 1.8);
export const enterFrame = (cmd: string, fps: number, t: TermTiming = defaultTiming) =>
  t.typeAt + Math.ceil((cmd.length / typingCps(cmd, t)) * fps) + t.enterPause;

// A shell prompt that types `cmd`, then prints `out` line by line.
export const Terminal: React.FC<{
  cmd: string;
  out: Line[];
  fontSize: number;
  lineHeight?: number;
  timing?: TermTiming;
}> = ({cmd, out, fontSize, lineHeight = 1.5, timing = defaultTiming}) => {
  const frame = useCurrentFrame();
  const {fps} = useVideoConfig();
  const typed = Math.max(0, Math.floor(((frame - timing.typeAt) / fps) * typingCps(cmd, timing)));
  const enter = enterFrame(cmd, fps, timing);
  const shown = frame < enter ? 0 : (frame - enter + 1) * timing.linesPerFrame;
  const cursorOn = frame < enter ? Math.floor(frame / 15) % 2 === 0 || typed < cmd.length : false;
  return (
    <div style={{padding: '16px 22px'}}>
      <div
        style={{
          fontFamily: mono, fontSize, lineHeight, color: '#F4F6FC', whiteSpace: 'pre-wrap',
          overflowWrap: 'anywhere', marginBottom: 10, fontVariantLigatures: 'none',
        }}
      >
        <span style={{color: ui.prompt, fontWeight: 700}}>$ </span>
        {cmd.slice(0, typed)}
        {/* Zero-width anchor, so the cursor never re-wraps the command. */}
        <span style={{position: 'relative', display: 'inline-block', width: 0, height: fontSize * 1.15, verticalAlign: 'text-bottom'}}>
          <span
            style={{
              position: 'absolute', left: 1, top: 0, width: fontSize * 0.6, height: fontSize * 1.15,
              background: cursorOn ? '#F4F6FC' : 'transparent',
            }}
          />
        </span>
        <span style={{color: 'transparent'}}>{cmd.slice(typed)}</span>
      </div>
      <Lines lines={out} shown={shown} fontSize={fontSize} lineHeight={lineHeight} />
    </div>
  );
};

// Fade + lift a scene in, and fade it out over its last frames.
export const SceneFade: React.FC<{duration: number; children: React.ReactNode; out?: number}> = ({
  duration,
  children,
  out = 10,
}) => {
  const frame = useCurrentFrame();
  const {fps} = useVideoConfig();
  const enter = spring({frame, fps, config: {damping: 20, stiffness: 120}});
  const exit = interpolate(frame, [duration - out, duration], [1, 0], clamp);
  return (
    <AbsoluteFill style={{opacity: Math.min(enter, exit), transform: `translateY(${(1 - enter) * 24}px)`}}>
      {children}
    </AbsoluteFill>
  );
};
