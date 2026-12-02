# Records the README demo GIF from a real run of fission_cli.
# Nothing in the GIF is edited: every frame is what the commands print.
#
# Re-record from the repository root (needs vhs, zig and jq; dev tools only):
#
#   cargo build --profile quick-release -p fission-cli
#   vhs docs/assets/demo/demo.tape
#
# The sample is decompiled, never executed.

Output docs/assets/demo/fission-demo.gif

Require zig
Require jq

Set Shell "bash"
Set FontSize 15
Set Width 1200
Set Height 680
Set Padding 16
Set WindowBar Colorful
Set TypingSpeed 30ms
Set Framerate 12

# Setup, not recorded: build the sample, put the fresh fission_cli on PATH and
# work from an empty directory outside the repository, as an installed binary
# would (inside the checkout the CLI also reports loading the repo's
# fission.toml on stderr).
Hide
Type "export BASH_SILENCE_DEPRECATION_WARNING=1 PATH=$PWD/target/quick-release:$PATH && docs/assets/demo/build.sh && D=$(mktemp -d) && cp docs/assets/demo/inventory $D/ && cd $D && PS1='$ ' && clear"
Enter
Sleep 2s
Show

Type "fission_cli info inventory"
Sleep 300ms
Enter
Sleep 3s

Ctrl+L
Type "fission_cli list inventory"
Sleep 300ms
Enter
Sleep 3s

# The switch.
Ctrl+L
Type "fission_cli decomp inventory --name shipping_cost --no-header"
Sleep 300ms
Enter
Sleep 4.5s

# The struct.
Ctrl+L
Type "fission_cli decomp inventory --name item_cost --no-header"
Sleep 300ms
Enter
Sleep 4.5s

# The loop.
Ctrl+L
Type "fission_cli decomp inventory --name order_cost --no-header"
Sleep 300ms
Enter
Sleep 4.5s

# The same call through the machine contract, for agents and scripts.
Ctrl+L
Type "fission_cli --contract v1 decomp inventory --name order_cost --json | jq '{ok, contract, name: .data[0].name}'"
Sleep 300ms
Enter
Sleep 4s
