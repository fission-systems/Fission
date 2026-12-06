import React from 'react';
import {AbsoluteFill, Composition, Series} from 'remotion';
import {AgentDemo} from './agent';
import {Background} from './components';
import {DecompScene, InfoScene, Intro, JsonScene, Outro, VerifyScene} from './scenes';
import {FPS, loadSession, totalFrames, type Session} from './session';

// Scene lengths in frames at 30 fps.
const T = {intro: 80, info: 120, decomp: 210, json: 180, verify: 150, outro: 90};
const total = Object.values(T).reduce((a, b) => a + b, 0);

const Demo: React.FC = () => (
  <AbsoluteFill>
    <Background />
    <Series>
      <Series.Sequence durationInFrames={T.intro}><Intro duration={T.intro} /></Series.Sequence>
      <Series.Sequence durationInFrames={T.info}><InfoScene duration={T.info} /></Series.Sequence>
      <Series.Sequence durationInFrames={T.decomp}><DecompScene duration={T.decomp} /></Series.Sequence>
      <Series.Sequence durationInFrames={T.json}><JsonScene duration={T.json} /></Series.Sequence>
      <Series.Sequence durationInFrames={T.verify}><VerifyScene duration={T.verify} /></Series.Sequence>
      <Series.Sequence durationInFrames={T.outro}><Outro /></Series.Sequence>
    </Series>
  </AbsoluteFill>
);

export const Root: React.FC = () => (
  <>
    <Composition id="FissionDemo" component={Demo} durationInFrames={total} fps={30} width={1280} height={720} />
    {/* Its length follows the captured session (see session.ts). */}
    <Composition
      id="AgentDemo"
      component={AgentDemo}
      defaultProps={{session: null as Session | null}}
      calculateMetadata={async () => {
        const session = await loadSession();
        return {durationInFrames: totalFrames(session), props: {session}};
      }}
      durationInFrames={1}
      fps={FPS}
      width={1280}
      height={720}
    />
  </>
);
