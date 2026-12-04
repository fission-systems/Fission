# README demo video

Source of [`../fission-demo.gif`](../fission-demo.gif) and
[`../fission-demo.mp4`](../fission-demo.mp4), made with
[Remotion](https://www.remotion.dev/).

This folder is a dev tool only. It is not part of the Cargo workspace, ships in
no release artifact, and adds no dependency to Fission. Its npm packages are
pinned to exact versions in `package.json`; `node_modules/` and the lockfile
stay out of git. Remotion is free to use for individuals and small teams;
see [its license](https://www.remotion.dev/license) before using it elsewhere.

## Nothing in the video is made up

The video never contains hand-written terminal output.
[`capture.sh`](capture.sh) runs every command the video shows against
[`../inventory.c`](../inventory.c) (built by [`../build.sh`](../build.sh)) and
saves, for each step, the exact command line (`<step>.cmd`) and everything it
printed, stdout and stderr (`<step>.out`), under `public/captures/`. The
composition types the `.cmd` and prints the `.out` verbatim; the colouring in
[`src/highlight.ts`](src/highlight.ts) only splits lines into coloured spans.
The verdict badge in the last step is parsed from the captured `verify` line.
`public/captures/PROVENANCE.txt` records the CLI version, the commit and the
sample's hash.

The sample is only decompiled and emulated by Fission; it is never executed on
the host.

## Re-render

From this folder, with node, ffmpeg, zig and jq installed:

```bash
cargo build --profile quick-release -p fission-cli   # from the repo root
./capture.sh                                         # or ./capture.sh path/to/fission_cli
npm install
./render.sh
```

`npm run studio` opens the composition in Remotion Studio for editing. Scene
lengths are in [`src/Root.tsx`](src/Root.tsx); the scenes are in
[`src/scenes.tsx`](src/scenes.tsx). Commit the new captures together with the
re-rendered GIF and MP4, so the repository always holds the output the video
shows.
