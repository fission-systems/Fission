#!/usr/bin/env bash
# Shared-machine health in a few lines: load, swap, disk, build processes.
set -euo pipefail
echo "load: $(uptime | sed -E 's/.*load averages?: //')  cores: $(sysctl -n hw.ncpu)"
echo "swap: $(sysctl -n vm.swapusage)"
echo "disk: $(df -h / | awk 'NR==2{print $4" free of "$2}')"
echo "rustc: $(pgrep -f 'bin/rustc ' | wc -l | tr -d ' ')  cargo: $(pgrep -f 'cargo (build|test|nextest|check|clippy)' | wc -l | tr -d ' ')  mutants: $(pgrep -f 'cargo-mutants' | wc -l | tr -d ' ')"
echo "heavy cwd:"
for p in $(pgrep -f 'cargo (build|test|nextest|check|clippy)|cargo-mutants' || true); do
  lsof -a -p "$p" -d cwd -Fn 2>/dev/null | sed -n 's/^n//p'
done | sort | uniq -c | sort -rn | head -8 || true
