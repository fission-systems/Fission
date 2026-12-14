import React from 'react';
import {AbsoluteFill, interpolate, spring, useCurrentFrame, useVideoConfig} from 'remotion';
import {useCapture, useSource} from './captures';
import {
  clamp, enterFrame, GradientText, Lines, Mark, SceneFade, StepTitle, Terminal, Window,
} from './components';
import {highlightC, highlightJson, parseAnsi} from './highlight';
import {brand, mono, sans, ui} from './theme';

const PAD = 56;

const Stage: React.FC<{
  step: string;
  title: string;
  note?: string;
  duration: number;
  children: React.ReactNode;
}> = ({step, title, note, duration, children}) => (
  <SceneFade duration={duration}>
    <AbsoluteFill style={{padding: `40px ${PAD}px ${PAD - 16}px`, display: 'flex', flexDirection: 'column', gap: 22}}>
      <StepTitle step={step} title={title} note={note} />
      <div style={{flex: 1, display: 'flex', gap: 24, minHeight: 0}}>{children}</div>
    </AbsoluteFill>
  </SceneFade>
);

export const Intro: React.FC<{duration: number}> = ({duration}) => {
  const frame = useCurrentFrame();
  const {fps} = useVideoConfig();
  const word = spring({frame: frame - 18, fps, config: {damping: 18}});
  const tag = interpolate(frame, [34, 50], [0, 1], clamp);
  const exit = interpolate(frame, [duration - 12, duration], [1, 0], clamp);
  const lift = interpolate(frame, [duration - 12, duration], [0, -30], clamp);
  return (
    <AbsoluteFill style={{alignItems: 'center', justifyContent: 'center', opacity: exit, transform: `translateY(${lift}px)`}}>
      <div style={{display: 'flex', alignItems: 'center', gap: 34}}>
        <Mark size={168} />
        <div style={{opacity: word, transform: `translateX(${(1 - word) * -24}px)`}}>
          <div style={{fontFamily: sans, fontWeight: 800, fontSize: 104, letterSpacing: -3, color: '#F4F6FC', lineHeight: 1}}>
            Fission
          </div>
          <div style={{fontFamily: mono, fontSize: 22, color: ui.dim, marginTop: 10}}>
            <GradientText style={{fontWeight: 700}}>fission_cli</GradientText> · decompiler
          </div>
        </div>
      </div>
      <div style={{marginTop: 46, fontFamily: sans, fontSize: 30, color: ui.text, opacity: tag, transform: `translateY(${(1 - tag) * 10}px)`}}>
        A binary analysis and decompilation CLI built for agents and scripts.
      </div>
    </AbsoluteFill>
  );
};

export const InfoScene: React.FC<{duration: number}> = ({duration}) => {
  const cap = useCapture('1-list');
  if (!cap) return null;
  return (
    <Stage step="01" title="Load any binary" note="ELF · PE · Mach-O" duration={duration}>
      <Window title="~/demo — fission_cli" style={{flex: 1, alignSelf: 'center'}}>
        <Terminal cmd={cap.cmd} out={parseAnsi(cap.out)} fontSize={22} />
      </Window>
    </Stage>
  );
};

export const DecompScene: React.FC<{duration: number}> = ({duration}) => {
  const cap = useCapture('2-decomp');
  const src = useSource('captures/source-shipping_cost.c');
  const frame = useCurrentFrame();
  const {fps} = useVideoConfig();
  if (!cap || src === null) return null;
  const out = highlightC(cap.out, ['kind']);
  const done = enterFrame(cap.cmd, fps) + out.length / 1.6;
  const srcIn = spring({frame: frame - done - 6, fps, config: {damping: 20}});
  return (
    <Stage step="02" title="Decompile to C" note="lifted through Sleigh, structured in Rust" duration={duration}>
      <Window title="fission_cli decomp" style={{flex: 1.25}}>
        <Terminal cmd={cap.cmd} out={out} fontSize={15} lineHeight={1.42} />
      </Window>
      <div
        style={{
          flex: 1, display: 'flex', flexDirection: 'column', gap: 14,
          opacity: srcIn, transform: `translateX(${(1 - srcIn) * 40}px)`,
        }}
      >
        <Window title="inventory.c · source, for comparison" accent={brand.orange} style={{flex: 1}}>
          <div style={{padding: '18px 22px'}}>
            <Lines lines={highlightC(src, ['kind'])} fontSize={15} lineHeight={1.42} />
          </div>
        </Window>
        <div style={{fontFamily: sans, fontSize: 17, color: ui.dim, lineHeight: 1.4}}>
          Fission reads only the compiled x86-64 ELF (and its DWARF), never this file.
        </div>
      </div>
    </Stage>
  );
};

export const JsonScene: React.FC<{duration: number}> = ({duration}) => {
  const cap = useCapture('3-json');
  if (!cap) return null;
  return (
    <Stage step="03" title="A versioned JSON contract" note="for agents and scripts" duration={duration}>
      <Window title="fission_cli --contract v1" style={{flex: 1, alignSelf: 'center'}} accent={brand.blue}>
        <Terminal cmd={cap.cmd} out={highlightJson(cap.out)} fontSize={21} />
      </Window>
    </Stage>
  );
};

export const VerifyScene: React.FC<{duration: number}> = ({duration}) => {
  const cap = useCapture('4-verify');
  const frame = useCurrentFrame();
  const {fps} = useVideoConfig();
  if (!cap) return null;
  const lines = parseAnsi(cap.out);
  const done = enterFrame(cap.cmd, fps) + lines.length / 1.6;
  const pop = spring({frame: frame - done - 8, fps, config: {damping: 14, stiffness: 140}});
  // The verdict chip only restates the captured line; nothing in it is typed by hand.
  const verdict = /(\w+): (Equivalent) \{ checked: (\d+) \}/.exec(cap.out.replace(/\x1b\[[0-9;]*m/g, ''));
  return (
    <Stage step="04" title="Check it against the machine code" note="in Fission's own emulator" duration={duration}>
      <div style={{flex: 1, display: 'flex', flexDirection: 'column', justifyContent: 'center', gap: 34}}>
        <Window title="fission_cli verify" accent={`rgba(79,209,165,${0.15 + pop * 0.5})`}>
          <Terminal cmd={cap.cmd} out={lines} fontSize={19} />
        </Window>
        {verdict ? (
          <div
            style={{
              alignSelf: 'center', display: 'flex', alignItems: 'center', gap: 22,
              opacity: pop, transform: `scale(${0.9 + pop * 0.1})`,
              padding: '18px 34px', borderRadius: 18, background: 'rgba(79,209,165,0.08)',
              border: '1px solid rgba(79,209,165,0.45)', boxShadow: '0 0 60px rgba(79,209,165,0.18)',
            }}
          >
            <svg width="44" height="44" viewBox="0 0 44 44">
              <circle cx="22" cy="22" r="20" fill="none" stroke={ui.prompt} strokeWidth="3" />
              <path d="M13 22.5 L19.5 29 L31.5 16" fill="none" stroke={ui.prompt} strokeWidth="3.5" strokeLinecap="round"
                strokeLinejoin="round" strokeDasharray="30" strokeDashoffset={30 * (1 - pop)} />
            </svg>
            <div style={{fontFamily: sans, fontWeight: 800, fontSize: 40, color: '#F4F6FC', letterSpacing: -1}}>{verdict[2]}</div>
            <div style={{fontFamily: mono, fontSize: 20, color: ui.dim, lineHeight: 1.35}}>
              tier <span style={{color: ui.text}}>{verdict[1]}</span>
              <br />
              checked <span style={{color: ui.text}}>{verdict[3]}</span>
            </div>
          </div>
        ) : null}
      </div>
    </Stage>
  );
};

export const Outro: React.FC = () => {
  const frame = useCurrentFrame();
  const {fps} = useVideoConfig();
  const a = spring({frame: frame - 10, fps, config: {damping: 18}});
  const b = spring({frame: frame - 18, fps, config: {damping: 18}});
  return (
    <AbsoluteFill style={{alignItems: 'center', justifyContent: 'center', gap: 34}}>
      <div style={{display: 'flex', alignItems: 'center', gap: 22}}>
        <Mark size={92} />
        <div style={{fontFamily: sans, fontWeight: 800, fontSize: 64, letterSpacing: -2, color: '#F4F6FC'}}>Fission</div>
      </div>
      <div
        style={{
          opacity: a, transform: `translateY(${(1 - a) * 14}px)`,
          fontFamily: mono, fontSize: 26, color: '#F4F6FC', background: ui.window,
          border: `1px solid ${ui.border}`, borderRadius: 12, padding: '16px 26px',
        }}
      >
        <span style={{color: ui.prompt, fontWeight: 700}}>$ </span>brew install fission-systems/tap/fission-cli
      </div>
      <div style={{opacity: b, fontFamily: mono, fontSize: 22, color: ui.dim}}>
        github.com/<GradientText style={{fontWeight: 700}}>fission-systems/Fission</GradientText>
      </div>
    </AbsoluteFill>
  );
};
