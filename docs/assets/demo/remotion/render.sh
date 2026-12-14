#!/bin/sh
# Renders a demo video from the captures in public/ as a GIF and an MP4:
#
#   ./render.sh          README demo (run capture.sh first)
#                        -> ../fission-demo.gif, ../fission-demo.mp4
#   ./render.sh agent    agent demo (run capture-agent.sh first)
#                        -> ../fission-agent-demo.gif, ../fission-agent-demo.mp4
#
# Needs node (for Remotion) and ffmpeg. Run `npm install` here once.
set -eu
cd "$(dirname "$0")"

case ${1:-readme} in
  readme) comp=FissionDemo name=fission-demo ;;
  agent) comp=AgentDemo name=fission-agent-demo ;;
  *) echo "usage: $0 [readme|agent]" >&2; exit 2 ;;
esac

frames=out/frames-$comp
rm -rf "$frames"

# The GIF is built from lossless PNG frames rendered natively at 960x540:
# encoding it from a lossy video makes every frame differ and triples its size.
npx remotion render src/index.ts "$comp" "$frames" \
  --sequence --image-format=png --scale=0.75 --log=error

# 15 fps, one 192-colour palette for the whole clip, Bayer dithering (no
# banding in the background gradient) and only changed rectangles per frame.
ffmpeg -loglevel error -y -framerate 30 -pattern_type glob -i "$frames/element-*.png" \
  -vf "fps=15,split[a][b];[a]palettegen=max_colors=192:stats_mode=diff[p];[b][p]paletteuse=dither=bayer:bayer_scale=4:diff_mode=rectangle" \
  "../$name.gif"

# The sharper version, linked under the GIF in the README.
npx remotion render src/index.ts "$comp" "../$name.mp4" \
  --codec=h264 --crf=23 --log=error

ls -l "../$name.gif" "../$name.mp4"
