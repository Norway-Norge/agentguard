#!/bin/sh
# Scanner-owned PID 1 wrapper.  It keeps the container alive briefly after the
# foreground entrypoint returns so orphaned background work remains observable.
set -u

observation_seconds="${AGENTGUARD_BACKGROUND_OBSERVATION_SECONDS:-2}"
status_file="/output/.agentguard-background-observation"
foreground_marker="/output/.agentguard-foreground-complete"

"$@" &
foreground_pid=$!
wait "$foreground_pid"
foreground_status=$?

: > "$foreground_marker"
count_processes() {
  count=0
  for process in /proc/[0-9]*; do
    if [ -d "$process" ]; then
      count=$((count + 1))
    fi
  done
  echo "$count"
}

before="$(count_processes)"
sleep "$observation_seconds"
after="$(count_processes)"

if [ -d /output ]; then
  {
    echo "foreground_exit_code=$foreground_status"
    echo "observation_seconds=$observation_seconds"
    echo "process_count_start=$before"
    echo "process_count_end=$after"
  } > "$status_file"
fi

exit "$foreground_status"
