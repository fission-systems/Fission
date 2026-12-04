#!/bin/sh
# Renders docs/assets/demo/fission-demo.gif and fission-demo.mp4 from the
# captures in public/captures/ (run capture.sh first).
#
# Needs node (for Remotion) and ffmpeg. Run `npm install` here once.
set -eu
cd "$(dirname "$0")"

frames=out/frames
rm -rf "$frames"

# The GIF is built from lossless PNG frames rendered natively at 960x540:
# encoding it from a lossy video makes every frame differ and triples its size.
npx remotion render src/index.ts FissionDemo "$frames" \
  --sequence --image-format=png --scale=0.75 --log=error

# 15 fps, one 192-colour palette for the whole clip, Bayer dithering (no
# banding in the background gradient) and only changed rectangles per frame.
ffmpeg -loglevel error -y -framerate 30 -i "$frames/element-%03d.png" \
  -vf "fps=15,split[a][b];[a]palettegen=max_colors=192:stats_mode=diff[p];[b][p]paletteuse=dither=bayer:bayer_scale=4:diff_mode=rectangle" \
  ../fission-demo.gif

# The sharper version, linked under the GIF in the README.
npx remotion render src/index.ts FissionDemo ../fission-demo.mp4 \
  --codec=h264 --crf=23 --log=error

ls -l ../fission-demo.gif ../fission-demo.mp4
