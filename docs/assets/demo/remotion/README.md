# README demo videos

Source of the two demo videos, made with [Remotion](https://www.remotion.dev/):

- [`../fission-demo.gif`](../fission-demo.gif) /
  [`.mp4`](../fission-demo.mp4): the CLI on a small sample (composition
  `FissionDemo`, captured by [`capture.sh`](capture.sh)).
- [`../fission-agent-demo.gif`](../fission-agent-demo.gif) /
  [`.mp4`](../fission-agent-demo.mp4): Claude Code cracking a small crackme
  through `fission_cli mcp` (composition `AgentDemo`, captured by
  [`capture-agent.sh`](capture-agent.sh)); see
  [the agent demo](#the-agent-demo) below.

This folder is a dev tool only. It is not part of the Cargo workspace, ships in
no release artifact, and adds no dependency to Fission. Its npm packages are
pinned to exact versions in `package.json`; `node_modules/` and the lockfile
stay out of git. Remotion is free to use for individuals and small teams;
see [its license](https://www.remotion.dev/license) before using it elsewhere.

## Nothing in the videos is made up

Neither video contains hand-written terminal output.
[`capture.sh`](capture.sh) runs every command the README demo shows against
[`../inventory.c`](../inventory.c) (built by [`../build.sh`](../build.sh)) and
saves, for each step, the exact command line (`<step>.cmd`) and everything it
printed, stdout and stderr (`<step>.out`), under `public/captures/`. The
composition types the `.cmd` and prints the `.out` verbatim; the colouring in
[`src/highlight.ts`](src/highlight.ts) only splits lines into coloured spans.
The verdict badge in the last step is parsed from the captured `verify` line.
`public/captures/PROVENANCE.txt` records the CLI version, the commit and the
sample's hash.

The inventory sample is only decompiled and emulated by Fission; it is never
executed on the host.

## The agent demo

[`capture-agent.sh`](capture-agent.sh) runs one real Claude Code session
(`claude -p`) in an empty directory that holds only
[`../crackme`](../crackme), built from [`../crackme.c`](../crackme.c) and
committed so the addresses in the video reproduce. The agent gets the five
tools of `fission_cli mcp`, plus a Bash tool allowed to run only `python3` and
`run-linux`, a wrapper the script writes that runs a Linux x86-64 program in a
throwaway `ubuntu:24.04` `linux/amd64` docker container. It has no file tools,
no source and none of this machine's settings, plugins or other MCP servers.

The script saves the prompt (`public/agent/prompt.txt`) and the conversation
from the `stream-json` output (`public/agent/session.jsonl`): every assistant
message, tool call and tool result, unchanged, plus the turn count, duration
and cost. It leaves out the stream's account and machine metadata (rate limits,
local paths, session ids). The composition ([`src/agent.tsx`](src/agent.tsx),
[`src/session.ts`](src/session.ts)) replays that file: its length follows the
session, the tool results are shown as returned (a decompile result as its
`data[0].code`, a function list as the rows of its `data[]`), and the footer
gives the session's real duration and cost, since the replay is slower. The
badge under the answer restates the last `run-linux` call and its output. The
only other things it adds are emphasis: the function the agent decompiled next is
tinted in the list, and code lines holding a number the agent later passed to
`python3` are tinted in the decompiled code.

A new capture is a new session, so the agent's steps and words can differ from
the committed ones; commit the new `public/agent/` with the re-rendered video.

## Re-render

From this folder, with node, ffmpeg, zig and jq installed (and, for the agent
demo, a signed-in `claude` and docker):

```bash
cargo build --profile quick-release -p fission-cli   # from the repo root
./capture.sh                                         # or ./capture.sh path/to/fission_cli
./capture-agent.sh                                   # FISSION_DEMO_MODEL picks the model
npm install
./render.sh                                          # README demo
./render.sh agent                                    # agent demo
```

`npm run studio` opens the compositions in Remotion Studio for editing. The
README demo's scene lengths are in [`src/Root.tsx`](src/Root.tsx) and its
scenes in [`src/scenes.tsx`](src/scenes.tsx); the agent demo's pacing is in
[`src/session.ts`](src/session.ts). Commit the new captures together with the
re-rendered GIF and MP4, so the repository always holds the output the video
shows.
