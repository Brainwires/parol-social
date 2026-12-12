#!/usr/bin/env bash
# rtci-chat-simnet replay checks and a freeze hunt, for one CI run (agent-test.yml):
#   1. the simnet suite (and rtci-chat-rtc's) passes;
#   2. a seed replays: tests/replay.rs a_seed_replays_exactly, in two processes, whose
#      digests must match too;
#   3. the 2% loss sweep over SEEDS (default 1-48), the longest freezes listed;
#   4. the timeline of the seed with the longest freeze (tests/replay.rs freeze_timeline).
# Usage: scripts/simnet-replay.sh [first-last]
set -uo pipefail
seeds="${1:-1-48}"
status=0
t() { cargo test -q --release -p rtci-chat-rtc -p rtci-chat-simnet "$@" 2>&1; }

# SWEEP_ONLY=1: steps 3 and 4 only (a variant's distribution). SIMNET_BEFORE_MS and SIMNET_QUIET
# reach the timeline (tests/replay.rs).
if [ -z "${SWEEP_ONLY:-}" ]; then
echo "== 1. suites"
t > suites.log || status=1
grep -E '^test result|FAILED|panicked' suites.log

echo "== 2. replay"
for n in 1 2; do
  cargo test -q --release -p rtci-chat-simnet --test replay -- --exact a_seed_replays_exactly \
    --nocapture > "replay-$n.log" 2>&1 || status=1
  grep -E '^figure replay|did not replay|part at|^  [ >][0-9]+: |^(first|second) run|differ|panicked' \
    "replay-$n.log" | cut -c1-400
done
if [ "$(grep -o 'run 1 | .*' replay-1.log)" != "$(grep -o 'run 1 | .*' replay-2.log)" ]; then
  echo "REPLAY: the two processes differ"; status=1
else
  echo "REPLAY: the two processes agree"
fi
fi

echo "== 3. sweep $seeds"
SIMNET_SEEDS="$seeds" cargo test -q --release -p rtci-chat-simnet --test m1 -- --ignored --exact \
  sweep_profile_two_percent_loss --nocapture > sweep.log 2>&1
worst=$(python3 - sweep.log <<'EOF'
import re, sys
def secs(d):
    m = re.match(r'([0-9.]+)(ns|µs|us|ms|s)$', d)
    return float(m.group(1)) * {'ns': 1e-9, 'µs': 1e-6, 'us': 1e-6, 'ms': 1e-3, 's': 1}[m.group(2)]
rows = []
for line in open(sys.argv[1], encoding='utf-8'):
    m = re.search(r'seed (\d+), (\w+) \| audio good .*= \("([0-9.]+)", ([^,]+), ([^,]+), (\w+)\)', line)
    if m:
        rows.append((secs(m.group(5).strip()), int(m.group(1)), m.group(2), m.group(3), m.group(4).strip(), m.group(5).strip()))
rows.sort(reverse=True)
for r in rows[:16]:
    print(f"freeze {r[0]:.3f} s  seed {r[1]} {r[2]}  audio {r[3]} %  dropout {r[4]}", file=sys.stderr)
print(f"{rows[0][1]} {rows[0][2]} {rows[0][5]}" if rows else "2 caller none")
EOF
)
read -r worst side freeze <<< "$worst"
echo "worst: seed $worst, $side receives, longest freeze $freeze"

echo "== 4. timeline, seed $worst"
SIMNET_SEED="$worst" cargo test -q --release -p rtci-chat-simnet --test replay -- --ignored --exact \
  freeze_timeline --nocapture 2>&1 | grep -E '^(figure timeline|timeline)' > timeline.log
cat timeline.log
if grep -qF "$side receives: longest freeze $freeze (" timeline.log; then
  echo "SWEEP = TIMELINE: seed $worst $side $freeze in both"
else
  echo "SWEEP != TIMELINE for seed $worst $side ($freeze)"; status=1
fi
exit $status
