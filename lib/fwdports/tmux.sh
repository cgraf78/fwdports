#!/usr/bin/env bash
# Tmux execution primitives. Commands cross this boundary only as argv arrays;
# constructing a shell string here would undo the parser and driver API's
# validation and would make process ownership evidence describe a shell rather
# than the lifetime process fwdports actually intends to supervise.

# Process-free file helpers; the inventory checks fileio.sh separately.
# shellcheck disable=SC1091
case ${BASH_SOURCE[0]} in
  */*) source "${BASH_SOURCE[0]%/*}/fileio.sh" ;;
  *)
    # Every entry point sources modules by path. Never fall back to the
    # caller's working directory, which could supply its own fileio.sh.
    printf 'fwdports: cannot locate fileio.sh beside tmux.sh\n' >&2
    return 1
    ;;
esac

FWDPORTS_TMUX_TRANSPORT_WINDOW=forwards
FWDPORTS_TMUX_CONTROL_WINDOW=control

# Kernel effective UID, read once per process; see runtime.sh for why this
# is neither `id -u` per check nor Bash's environment-overridable EUID.
_FWDPORTS_EUID=$(id -u 2>/dev/null) || _FWDPORTS_EUID=

_fwdports_tmux_call() {
  local tmux_path=$1 socket=$2
  shift 2

  # Emptying these variables keeps an inherited client context from silently
  # selecting or nesting inside the user's live server. The explicit private
  # socket is the isolation boundary; omitting -f lets this independent server
  # retain the user's normal mouse, copy-mode, key, and style configuration.
  TMUX='' TMUX_PANE='' "$tmux_path" -S "$socket" "$@"
}

_fwdports_tmux_layout_spread() {
  local tmux_path=$1 socket=$2 window_id=$3 heights height minimum maximum

  heights=$(_fwdports_tmux_call "$tmux_path" "$socket" list-panes \
    -t "$window_id" -F '#{pane_height}') || return 1
  minimum=
  maximum=
  while IFS= read -r height; do
    [[ $height =~ ^[0-9]+$ ]] || return 1
    if [[ -z $minimum || $height -lt $minimum ]]; then
      minimum=$height
    fi
    if [[ -z $maximum || $height -gt $maximum ]]; then
      maximum=$height
    fi
  done <<<"$heights"
  [[ -n $minimum && -n $maximum ]] || return 1
  printf '%d\n' "$((maximum - minimum))"
}

fwdports_tmux_create_session() {
  local tmux_path=$1 socket=$2 session_name=$3 nonce=$4 start_directory=$5
  local output session_id pane_id recorded_nonce recorded_session
  shift 5

  [[ -x "$tmux_path" && $# -gt 0 ]] || {
    printf 'fwdports: tmux or initial pane command is unavailable\n' >&2
    return 1
  }
  case "$socket" in
    /*) ;;
    *)
      printf 'fwdports: tmux socket path must be absolute\n' >&2
      return 1
      ;;
  esac
  [[ $socket != *$'\n'* && $socket != *$'\r'* && $socket != *$'\t'* &&
    -d "${socket%/*}" && ! -L "${socket%/*}" ]] || {
    printf 'fwdports: tmux socket parent is unsafe\n' >&2
    return 1
  }
  [[ $session_name =~ ^[A-Za-z][A-Za-z0-9_-]*$ ]] || {
    printf 'fwdports: tmux session name is unsafe\n' >&2
    return 1
  }
  [[ $nonce =~ ^generation\.[A-Za-z0-9]+$ ]] || {
    printf 'fwdports: tmux generation nonce is invalid\n' >&2
    return 1
  }
  [[ -d "$start_directory" && ! -L "$start_directory" ]] || {
    printf 'fwdports: tmux start directory is unavailable\n' >&2
    return 1
  }

  # `new-session -e` installs the nonce in the same server transaction that
  # creates the session. A later set-environment call would leave a window in
  # which a same-name session existed without ownership evidence. The command
  # queue also pins detached-server lifecycle options after loading the user's
  # config but before creating this deliberately detached supervision session.
  output=$(_fwdports_tmux_call "$tmux_path" "$socket" \
    start-server \; set-option -g destroy-unattached off \; \
    set-option -s exit-empty on \; \
    set-option -s exit-unattached off \; \
    new-session -d -P -F '#{session_id}:#{pane_id}' \
    -s "$session_name" -n "$FWDPORTS_TMUX_TRANSPORT_WINDOW" \
    -c "$start_directory" \
    -e "FWDPORTS_GENERATION=$nonce" -- "$@") || return 1
  case "$output" in
    \$[0-9]*:%[0-9]*) ;;
    *)
      printf 'fwdports: tmux returned invalid session identity\n' >&2
      return 1
      ;;
  esac
  session_id=${output%%:*}
  pane_id=${output#*:}

  # Validate the relationship before returning any authority to the caller.
  # If validation fails, remove only the just-created ID on this private
  # socket; names and process patterns are never used as cleanup authority.
  # Retaining a dead pane lets the controller report the real exit status. It
  # is set immediately while the lifetime fixture/process is still present;
  # production runners remain foreground processes and do not self-daemonize.
  # One tmux invocation runs the queries and the option in order and stops at
  # the first failure, which aborts the session exactly as separate calls
  # did; each tmux client costs an exec, which security tooling can make slow.
  output=$(_fwdports_tmux_call "$tmux_path" "$socket" \
    show-environment -t "$session_id" FWDPORTS_GENERATION \; \
    display-message -p -t "$pane_id" '#{session_id}' \; \
    set-option -p -t "$pane_id" remain-on-exit on) || {
    _fwdports_tmux_call "$tmux_path" "$socket" \
      kill-session -t "$session_id" 2>/dev/null || true
    return 1
  }
  recorded_nonce=${output%%$'\n'*}
  recorded_session=${output#*$'\n'}
  recorded_session=${recorded_session%%$'\n'*}
  if [[ $output != *$'\n'* ||
    $recorded_nonce != "FWDPORTS_GENERATION=$nonce" ||
    $recorded_session != "$session_id" ]]; then
    _fwdports_tmux_call "$tmux_path" "$socket" \
      kill-session -t "$session_id" 2>/dev/null || true
    printf 'fwdports: tmux session ownership could not be verified\n' >&2
    return 1
  fi
  printf '%s\t%s\n' "$session_id" "$pane_id"
}

fwdports_tmux_abort_created_session() {
  local tmux_path=$1 socket=$2 session_id=$3 nonce=$4 recorded_nonce

  [[ $session_id =~ ^\$[0-9]+$ &&
    $nonce =~ ^generation\.[A-Za-z0-9]+$ ]] || return 1
  if ! _fwdports_tmux_call "$tmux_path" "$socket" has-session \
    -t "$session_id" 2>/dev/null; then
    return 0
  fi
  recorded_nonce=$(_fwdports_tmux_call "$tmux_path" "$socket" \
    show-environment -t "$session_id" FWDPORTS_GENERATION 2>/dev/null) ||
    return 1
  [[ $recorded_nonce == "FWDPORTS_GENERATION=$nonce" ]] || {
    printf 'fwdports: refusing to abort a tmux session with another nonce\n' \
      >&2
    return 1
  }
  # This helper is only for the narrow gap after `new-session` returned its
  # exact ID but before durable pane evidence could be written.  Past that
  # point normal cleanup requires the stronger process evidence path.
  _fwdports_tmux_call "$tmux_path" "$socket" kill-session -t "$session_id"
}

fwdports_tmux_split_pane() {
  local tmux_path=$1 socket=$2 session_id=$3 nonce=$4 start_directory=$5
  local recorded_nonce pane_id recorded_session
  shift 5

  [[ $session_id =~ ^\$[0-9]+$ &&
    $nonce =~ ^generation\.[A-Za-z0-9]+$ && $# -gt 0 ]] || return 1
  recorded_nonce=$(_fwdports_tmux_call "$tmux_path" "$socket" \
    show-environment -t "$session_id" FWDPORTS_GENERATION) || return 1
  [[ $recorded_nonce == "FWDPORTS_GENERATION=$nonce" ]] || {
    printf 'fwdports: tmux session nonce changed before pane creation\n' >&2
    return 1
  }
  pane_id=$(_fwdports_tmux_call "$tmux_path" "$socket" split-window \
    -d -P -F '#{pane_id}' -t "$session_id" -c "$start_directory" -- \
    "$@") || return 1
  [[ $pane_id =~ ^%[0-9]+$ ]] || return 1
  # Query the new pane's session and retain it on exit in one invocation; a
  # mismatch fails the split, and the caller aborts the whole session.
  recorded_session=$(_fwdports_tmux_call "$tmux_path" "$socket" \
    display-message -p -t "$pane_id" '#{session_id}' \; \
    set-option -p -t "$pane_id" remain-on-exit on) || return 1
  [[ ${recorded_session%%$'\n'*} == "$session_id" ]] || return 1
  printf '%s\n' "$pane_id"
}

fwdports_tmux_configure_transport_pane() {
  local tmux_path=$1 socket=$2 session_id=$3 nonce=$4 pane_id=$5
  local leg=$6 driver=$7 output recorded_nonce recorded_session window_id
  local spread

  [[ $session_id =~ ^\$[0-9]+$ &&
    $nonce =~ ^generation\.[A-Za-z0-9]+$ &&
    $pane_id =~ ^%[0-9]+$ &&
    $leg =~ ^[A-Za-z][A-Za-z0-9_-]*$ &&
    $driver =~ ^[A-Za-z][A-Za-z0-9_-]*$ ]] || return 1
  # Authenticate the session and pane in one query before any mutation.
  output=$(_fwdports_tmux_call "$tmux_path" "$socket" \
    show-environment -t "$session_id" FWDPORTS_GENERATION \; \
    display-message -p -t "$pane_id" $'#{session_id}\t#{window_id}') ||
    return 1
  [[ $output == *$'\n'* ]] || return 1
  recorded_nonce=${output%%$'\n'*}
  output=${output#*$'\n'}
  output=${output%%$'\n'*}
  recorded_session=${output%%$'\t'*}
  window_id=${output#*$'\t'}
  [[ $recorded_nonce == "FWDPORTS_GENERATION=$nonce" &&
    $recorded_session == "$session_id" && $window_id =~ ^@[0-9]+$ ]] ||
    return 1

  # A pane-scoped label makes similar transport logs distinguishable even when
  # a child later emits a terminal-title escape sequence. Keep the user's
  # border colors and other style choices while ensuring the label is visible
  # on otherwise stock tmux configurations. tmux runs the sequence in order
  # and stops at the first failing command, as the former separate calls did.
  _fwdports_tmux_call "$tmux_path" "$socket" \
    set-option -p -t "$pane_id" @fwdports_label "$leg [$driver]" \; \
    select-pane -t "$pane_id" -T "$leg [$driver]" \; \
    rename-window -t "$window_id" "$FWDPORTS_TMUX_TRANSPORT_WINDOW" \; \
    set-option -w -t "$window_id" automatic-rename off \; \
    set-option -w -t "$window_id" allow-rename off \; \
    set-option -w -t "$window_id" pane-border-format ' #{@fwdports_label} ' \; \
    set-option -w -t "$window_id" pane-border-status top \; \
    select-layout -t "$window_id" even-vertical >/dev/null || return 1
  spread=$(_fwdports_tmux_layout_spread "$tmux_path" "$socket" \
    "$window_id") || return 1
  if [[ $spread -gt 1 ]]; then
    # tmux 3.2a assigns title rows to the final pane during even-vertical.
    # Newer releases balance with titles present, so use this fallback only
    # when the observed geometry proves that the normal layout is uneven.
    _fwdports_tmux_call "$tmux_path" "$socket" set-option -w \
      -t "$window_id" pane-border-status off || return 1
    _fwdports_tmux_call "$tmux_path" "$socket" select-layout \
      -t "$window_id" even-vertical >/dev/null || return 1
    _fwdports_tmux_call "$tmux_path" "$socket" set-option -w \
      -t "$window_id" pane-border-status top || return 1
  fi
}

fwdports_tmux_abort_created_window() {
  local tmux_path=$1 socket=$2 session_id=$3 nonce=$4 window_id=$5 pane_id=$6
  local recorded_nonce window_record pane_record

  [[ $session_id =~ ^\$[0-9]+$ &&
    $nonce =~ ^generation\.[A-Za-z0-9]+$ &&
    $window_id =~ ^@[0-9]+$ && $pane_id =~ ^%[0-9]+$ ]] || return 1
  recorded_nonce=$(_fwdports_tmux_call "$tmux_path" "$socket" \
    show-environment -t "$session_id" FWDPORTS_GENERATION) || return 1
  [[ $recorded_nonce == "FWDPORTS_GENERATION=$nonce" ]] || return 1
  window_record=$(_fwdports_tmux_call "$tmux_path" "$socket" \
    display-message -p -t "$window_id" \
    '#{session_id}:#{window_id}') || return 1
  pane_record=$(_fwdports_tmux_call "$tmux_path" "$socket" \
    display-message -p -t "$pane_id" \
    '#{session_id}:#{window_id}:#{pane_id}') || return 1
  [[ $window_record == "$session_id:$window_id" &&
    $pane_record == "$session_id:$window_id:$pane_id" ]] || return 1
  _fwdports_tmux_call "$tmux_path" "$socket" kill-window -t "$window_id"
}

fwdports_tmux_create_control_window() {
  local tmux_path=$1 socket=$2 session_id=$3 nonce=$4 start_directory=$5
  local recorded_nonce output pane_id recorded_session window_id
  local recorded_window
  shift 5

  [[ $session_id =~ ^\$[0-9]+$ &&
    $nonce =~ ^generation\.[A-Za-z0-9]+$ && $# -gt 0 ]] || return 1
  [[ -d "$start_directory" && ! -L "$start_directory" ]] || return 1
  recorded_nonce=$(_fwdports_tmux_call "$tmux_path" "$socket" \
    show-environment -t "$session_id" FWDPORTS_GENERATION) || return 1
  [[ $recorded_nonce == "FWDPORTS_GENERATION=$nonce" ]] || {
    printf 'fwdports: tmux session nonce changed before controller creation\n' \
      >&2
    return 1
  }
  output=$(_fwdports_tmux_call "$tmux_path" "$socket" new-window \
    -d -P -F '#{window_id}:#{pane_id}' -t "$session_id:" \
    -n "$FWDPORTS_TMUX_CONTROL_WINDOW" -c "$start_directory" -- \
    "$@") || return 1
  case "$output" in
    @[0-9]*:%[0-9]*) ;;
    *)
      fwdports_tmux_abort_created_session "$tmux_path" "$socket" \
        "$session_id" "$nonce" >/dev/null 2>&1 ||
        printf 'fwdports: cannot abort session after invalid controller identity\n' \
          >&2
      return 1
      ;;
  esac
  window_id=${output%%:*}
  pane_id=${output#*:}
  if [[ ! $window_id =~ ^@[0-9]+$ || ! $pane_id =~ ^%[0-9]+$ ]]; then
    fwdports_tmux_abort_created_session "$tmux_path" "$socket" \
      "$session_id" "$nonce" >/dev/null 2>&1 ||
      printf 'fwdports: cannot abort session after malformed controller identity\n' \
        >&2
    return 1
  fi
  # One query authenticates the new pane's placement and one sequence applies
  # every option, stopping at the first failure as separate calls did.
  if recorded_session=$(_fwdports_tmux_call "$tmux_path" "$socket" \
    display-message -p -t "$pane_id" $'#{session_id}\t#{window_id}') &&
    recorded_window=${recorded_session%%$'\n'*} &&
    recorded_window=${recorded_window#*$'\t'} &&
    recorded_session=${recorded_session%%$'\t'*} &&
    [[ $recorded_session == "$session_id" &&
      $recorded_window == "$window_id" ]] &&
    _fwdports_tmux_call "$tmux_path" "$socket" \
      rename-window -t "$window_id" "$FWDPORTS_TMUX_CONTROL_WINDOW" \; \
      select-pane -t "$pane_id" -T controller \; \
      set-option -w -t "$window_id" automatic-rename off \; \
      set-option -w -t "$window_id" allow-rename off \; \
      set-option -p -t "$pane_id" remain-on-exit on >/dev/null; then
    printf '%s\n' "$pane_id"
    return 0
  fi
  if ! fwdports_tmux_abort_created_window "$tmux_path" "$socket" \
    "$session_id" "$nonce" "$window_id" "$pane_id"; then
    fwdports_tmux_abort_created_session "$tmux_path" "$socket" \
      "$session_id" "$nonce" >/dev/null 2>&1 ||
      printf 'fwdports: cannot abort incomplete controller session\n' >&2
  fi
  return 1
}

fwdports_tmux_focus_pane() {
  local tmux_path=$1 socket=$2 expected_session=$3 nonce=$4 expected_pane=$5
  local recorded_nonce recorded_session window_id

  [[ $expected_session =~ ^\$[0-9]+$ &&
    $nonce =~ ^generation\.[A-Za-z0-9]+$ &&
    $expected_pane =~ ^%[0-9]+$ ]] || return 1
  recorded_nonce=$(_fwdports_tmux_call "$tmux_path" "$socket" \
    show-environment -t "$expected_session" FWDPORTS_GENERATION) || return 1
  [[ $recorded_nonce == "FWDPORTS_GENERATION=$nonce" ]] || return 1
  recorded_session=$(_fwdports_tmux_call "$tmux_path" "$socket" \
    display-message -p -t "$expected_pane" '#{session_id}') || return 1
  [[ $recorded_session == "$expected_session" ]] || return 1
  window_id=$(_fwdports_tmux_call "$tmux_path" "$socket" \
    display-message -p -t "$expected_pane" '#{window_id}') || return 1
  [[ $window_id =~ ^@[0-9]+$ ]] || return 1
  _fwdports_tmux_call "$tmux_path" "$socket" \
    select-window -t "$window_id" || return 1
  _fwdports_tmux_call "$tmux_path" "$socket" \
    select-pane -t "$expected_pane"
}

fwdports_tmux_pane_location() {
  local tmux_path=$1 socket=$2 expected_session=$3 expected_pane=$4
  local output session_id window_id window_name pane_id pane_dead extra

  [[ $expected_session =~ ^\$[0-9]+$ &&
    $expected_pane =~ ^%[0-9]+$ ]] || return 1
  output=$(_fwdports_tmux_call "$tmux_path" "$socket" \
    display-message -p -t "$expected_pane" \
    $'#{session_id}\t#{window_id}\t#{window_name}\t#{pane_id}\t#{pane_dead}') ||
    return 1
  IFS=$'\t' read -r session_id window_id window_name pane_id pane_dead extra \
    <<<"$output"
  [[ -z $extra && $session_id == "$expected_session" &&
    $pane_id == "$expected_pane" && $window_id =~ ^@[0-9]+$ &&
    $pane_dead =~ ^[01]$ ]] || return 1
  # A user may rename a window while attached. Keep the immutable tmux ID as
  # identity and avoid reflecting control characters from a custom name into
  # the human inspection report.
  [[ $window_name =~ ^[A-Za-z][A-Za-z0-9_-]*$ ]] || window_name=custom
  printf '%s\t%s\t%s\n' "$window_id" "$window_name" "$pane_dead"
}

_fwdports_process_snapshot() {
  local pid=$1 line observed_pid parent_pid pgid sid tty stat extra

  [[ $pid =~ ^[0-9]+$ ]] || return 1
  # Request named columns rather than parsing the platform's default `ps`
  # layout. GNU and BSD ps both accept these fields; LC_ALL=C keeps tty and
  # state tokens stable enough for the on-disk evidence grammar.
  # Darwin calls the session column `sess`; procps accepts that spelling too.
  # Using `sid` works on GNU/Linux but makes every macOS pane unverifiable.
  line=$(LC_ALL=C ps -o pid= -o ppid= -o pgid= -o sess= -o tty= -o stat= \
    -p "$pid" 2>/dev/null) || return 1
  read -r observed_pid parent_pid pgid sid tty stat extra <<<"$line"
  [[ -z $extra && $observed_pid == "$pid" &&
    $parent_pid =~ ^[0-9]+$ && $pgid =~ ^[0-9]+$ &&
    $sid =~ ^[0-9]+$ && -n $tty && -n $stat ]] || return 1
  printf '%s\t%s\t%s\t%s\t%s\n' \
    "$parent_pid" "$pgid" "$sid" "$tty" "$stat"
}

# Print the _fwdports_process_snapshot record for PID with its
# _fwdports_process_start_identity appended, TAB-separated. Where /proc
# supplies the start time these are the same two calls. Elsewhere one ps
# reports both: lstart is the last column, so `read` keeps its inner spacing
# and trims the padding exactly as the standalone query's trim does.
_fwdports_process_snapshot_start() {
  local pid=$1 line observed_pid parent_pid pgid sid tty stat start record

  [[ $pid =~ ^[0-9]+$ ]] || return 1
  if [[ -r /proc/$pid/stat ]]; then
    record=$(_fwdports_process_snapshot "$pid") || return 1
    start=$(_fwdports_process_start_identity "$pid") || return 1
    printf '%s\t%s\n' "$record" "$start"
    return 0
  fi
  line=$(LC_ALL=C ps -o pid= -o ppid= -o pgid= -o sess= -o tty= -o stat= \
    -o lstart= -p "$pid" 2>/dev/null) || return 1
  read -r observed_pid parent_pid pgid sid tty stat start <<<"$line"
  # lstart is always five words (weekday, month, day, time, year); any other
  # count means a column went missing and the fields shifted.
  [[ $observed_pid == "$pid" && $parent_pid =~ ^[0-9]+$ &&
    $pgid =~ ^[0-9]+$ && $sid =~ ^[0-9]+$ && -n $tty && -n $stat &&
    $start =~ ^[^[:space:]]+([[:space:]]+[^[:space:]]+){4}$ ]] || return 1
  printf '%s\t%s\t%s\t%s\t%s\tbsd:%s\n' \
    "$parent_pid" "$pgid" "$sid" "$tty" "$stat" "$start"
}

_fwdports_tmux_pane_snapshot() {
  local tmux_path=$1 socket=$2 pane_id=$3

  _fwdports_tmux_call "$tmux_path" "$socket" display-message -p \
    -t "$pane_id" \
    $'#{session_id}\t#{pane_id}\t#{pane_pid}\t#{pane_tty}\t#{pane_dead}'
}

fwdports_tmux_record_pane() {
  local tmux_path=$1 socket=$2 expected_session=$3 expected_pane=$4
  local generation=$5 expected_digest=$6 output=$7 nonce relative parent
  local tmux_before tmux_after session_id pane_id pane_pid pane_tty pane_dead
  local process_record parent_pid pgid sid process_tty process_stat
  local leader_start recorded_nonce actual_digest manifest_before manifest_after
  local old_umask tmp

  nonce=${generation##*/}
  [[ $expected_session =~ ^\$[0-9]+$ &&
    $expected_pane =~ ^%[0-9]+$ ]] || {
    printf 'fwdports: tmux pane identifiers are invalid\n' >&2
    return 1
  }
  if [[ $output == "$generation/controller.pane" ]]; then
    relative=controller.pane
  else
    relative=${output#"$generation/legs/"}
    [[ $output == "$generation/legs/$relative" &&
      $relative =~ ^[A-Za-z][A-Za-z0-9_-]*/pane$ ]] || {
      printf 'fwdports: pane evidence path escapes its generation\n' >&2
      return 1
    }
  fi
  parent=${output%/*}
  [[ -d "$parent" && ! -L "$parent" ]] || {
    printf 'fwdports: pane evidence parent is unavailable\n' >&2
    return 1
  }
  _fwdports_runtime_validate_node "$parent" 'pane evidence parent' ||
    return 1
  actual_digest=$(fwdports_generation_manifest_record "$generation") ||
    return 1
  manifest_before=${actual_digest#*$'\t'}
  actual_digest=${actual_digest%%$'\t'*}
  [[ $actual_digest == "$expected_digest" ]] || {
    printf 'fwdports: generation changed before pane observation\n' >&2
    return 1
  }

  recorded_nonce=$(_fwdports_tmux_call "$tmux_path" "$socket" \
    show-environment -t "$expected_session" FWDPORTS_GENERATION) || return 1
  [[ $recorded_nonce == "FWDPORTS_GENERATION=$nonce" ]] || {
    printf 'fwdports: tmux session nonce does not match generation\n' >&2
    return 1
  }
  tmux_before=$(_fwdports_tmux_pane_snapshot "$tmux_path" "$socket" \
    "$expected_pane") || return 1
  IFS=$'\t' read -r session_id pane_id pane_pid pane_tty pane_dead \
    <<<"$tmux_before"
  [[ $session_id == "$expected_session" && $pane_id == "$expected_pane" &&
    $pane_pid =~ ^[0-9]+$ && $pane_tty == /dev/* &&
    $pane_dead == 0 ]] || {
    printf 'fwdports: live tmux pane relationship is invalid\n' >&2
    return 1
  }

  if process_record=$(_fwdports_process_snapshot_start "$pane_pid"); then
    IFS=$'\t' read -r parent_pid pgid sid process_tty process_stat \
      leader_start <<<"$process_record"
  else
    # Repeat the separate queries so a failure keeps its exact diagnostic.
    process_record=$(_fwdports_process_snapshot "$pane_pid") || {
      printf 'fwdports: cannot inspect tmux pane leader\n' >&2
      return 1
    }
    IFS=$'\t' read -r parent_pid pgid sid process_tty process_stat \
      <<<"$process_record"
    leader_start=$(_fwdports_process_start_identity "$pane_pid") ||
      return 1
  fi
  process_tty=${process_tty#/dev/}
  [[ ${pane_tty#/dev/} == "$process_tty" ]] || {
    printf 'fwdports: tmux pane terminal does not match its leader\n' >&2
    return 1
  }

  # A second tmux snapshot detects pane replacement while `ps` was sampled.
  # PID reuse alone is insufficient ownership proof; the start identity below
  # binds the recorded PID to this exact process lifetime.
  tmux_after=$(_fwdports_tmux_pane_snapshot "$tmux_path" "$socket" \
    "$expected_pane") || return 1
  [[ $tmux_after == "$tmux_before" ]] || {
    printf 'fwdports: tmux pane changed while being observed\n' >&2
    return 1
  }
  # The closing identity is read after the closing hash, so a replacement
  # made while hashing is still caught.
  actual_digest=$(fwdports_generation_manifest_digest "$generation") ||
    return 1
  manifest_after=$(_fwdports_runtime_identity "$generation/manifest") ||
    return 1
  [[ $actual_digest == "$expected_digest" &&
    $manifest_after == "$manifest_before" ]] || {
    printf 'fwdports: generation changed during pane observation\n' >&2
    return 1
  }

  old_umask=$(umask)
  umask 077
  tmp=$(_fwdports_private_tempfile "$parent/.pane.XXXXXXXX") || {
    umask "$old_umask"
    return 1
  }
  umask "$old_umask"
  if ! {
    printf 'version\t1\n'
    printf 'generation\t%s\n' "$nonce"
    printf 'manifest-digest\t%s\n' "$expected_digest"
    printf 'session-id\t%s\n' "$expected_session"
    printf 'pane-id\t%s\n' "$expected_pane"
    printf 'leader-pid\t%s\n' "$pane_pid"
    printf 'leader-start\t%s\n' "$leader_start"
    printf 'tty\t%s\n' "$pane_tty"
    printf 'sid\t%s\n' "$sid"
    printf 'pgid\t%s\n' "$pgid"
    printf 'parent-pid\t%s\n' "$parent_pid"
    printf 'process-state\t%s\n' "$process_stat"
  } >"$tmp" || ! mv -f -- "$tmp" "$output"; then
    rm -f -- "$tmp"
    return 1
  fi
}

_fwdports_pane_evidence_read() {
  local generation=$1 expected_digest=$2 evidence=$3 line key value extra
  local line_number=0 identity_before identity_after
  local version='' nonce='' digest='' session_id='' pane_id='' leader_pid=''
  local leader_start='' tty='' sid='' pgid='' parent_pid='' process_state=''

  [[ ($evidence == "$generation"/legs/*/pane ||
    $evidence == "$generation/controller.pane") &&
    -f "$evidence" && ! -L "$evidence" ]] || {
    printf 'fwdports: pane evidence is unavailable\n' >&2
    return 2
  }
  # One stat both authenticates the evidence and records its identity.
  if ! identity_before=$(_fwdports_runtime_trusted_identities "$evidence"); then
    _fwdports_runtime_validate_node "$evidence" 'pane evidence' || return 2
    identity_before=$(_fwdports_runtime_identity "$evidence") || return 2
  fi
  while IFS= read -r line || [[ -n $line ]]; do
    line_number=$((line_number + 1))
    IFS=$'\t' read -r key value extra <<<"$line"
    [[ -n $key && -n $value && -z $extra ]] || return 2
    case "$line_number:$key" in
      1:version) version=$value ;;
      2:generation) nonce=$value ;;
      3:manifest-digest) digest=$value ;;
      4:session-id) session_id=$value ;;
      5:pane-id) pane_id=$value ;;
      6:leader-pid) leader_pid=$value ;;
      7:leader-start) leader_start=$value ;;
      8:tty) tty=$value ;;
      9:sid) sid=$value ;;
      10:pgid) pgid=$value ;;
      11:parent-pid) parent_pid=$value ;;
      12:process-state) process_state=$value ;;
      *) return 2 ;;
    esac
  done <"$evidence"
  identity_after=$(_fwdports_runtime_identity "$evidence") || return 2
  [[ $identity_before == "$identity_after" && $line_number -eq 12 &&
    $version == 1 && $nonce == "${generation##*/}" &&
    $digest == "$expected_digest" && $session_id =~ ^\$[0-9]+$ &&
    $pane_id =~ ^%[0-9]+$ && $leader_pid =~ ^[0-9]+$ &&
    $tty == /dev/* && $sid =~ ^[0-9]+$ && $pgid =~ ^[0-9]+$ &&
    $parent_pid =~ ^[0-9]+$ && -n $leader_start &&
    -n $process_state ]] || {
    printf 'fwdports: pane evidence binding is invalid\n' >&2
    return 2
  }
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$session_id" "$pane_id" "$leader_pid" "$leader_start" "$tty" \
    "$sid" "$pgid" "$parent_pid" "$process_state"
}

fwdports_tmux_verify_pane() {
  local tmux_path=$1 socket=$2 generation=$3 expected_digest=$4 evidence=$5
  local record expected_session expected_pane expected_pid expected_start
  local expected_tty expected_sid expected_pgid expected_parent expected_state
  local nonce recorded_nonce tmux_record session_id pane_id pane_pid pane_tty
  local pane_dead process_record parent_pid pgid sid process_tty process_state
  local current_start rest

  record=$(_fwdports_pane_evidence_read "$generation" "$expected_digest" \
    "$evidence") || return $?
  IFS=$'\t' read -r expected_session expected_pane expected_pid \
    expected_start expected_tty expected_sid expected_pgid expected_parent \
    expected_state <<<"$record"
  nonce=${generation##*/}

  # An absent private server/session/pane is ordinary liveness failure, not an
  # ownership violation. Existing but mismatched evidence is different: it is
  # retained and reported so status never turns ambiguity into signal rights.
  # The session check and nonce query normally share one tmux invocation.
  # If it fails, repeat them separately to keep their distinct meanings: no
  # session is ordinary liveness failure (1), while a session whose nonce
  # cannot be read is ambiguous ownership (2).
  if ! recorded_nonce=$(_fwdports_tmux_call "$tmux_path" "$socket" \
    has-session -t "$expected_session" \; \
    show-environment -t "$expected_session" FWDPORTS_GENERATION \
    2>/dev/null); then
    _fwdports_tmux_call "$tmux_path" "$socket" has-session \
      -t "$expected_session" 2>/dev/null || return 1
    recorded_nonce=$(_fwdports_tmux_call "$tmux_path" "$socket" \
      show-environment -t "$expected_session" FWDPORTS_GENERATION \
      2>/dev/null) || return 2
  fi
  [[ $recorded_nonce == "FWDPORTS_GENERATION=$nonce" ]] || {
    printf 'fwdports: tmux session nonce changed\n' >&2
    return 2
  }
  tmux_record=$(_fwdports_tmux_pane_snapshot "$tmux_path" "$socket" \
    "$expected_pane" 2>/dev/null) || return 1
  # Split on tabs preserving empty fields. A plain `IFS=$'\t' read` cannot
  # be used here: tab is IFS whitespace, so read collapses consecutive tabs
  # and an empty pid field would shift the tty path into the pid slot. Since
  # tmux 3.8 a dead pane reports an empty pid once its pty closes (and an
  # all-empty snapshot once reaped), while pane_dead still reads 0 until the
  # server reaps the child.
  rest=$tmux_record$'\t'
  session_id=${rest%%$'\t'*}
  rest=${rest#*$'\t'}
  pane_id=${rest%%$'\t'*}
  rest=${rest#*$'\t'}
  pane_pid=${rest%%$'\t'*}
  rest=${rest#*$'\t'}
  pane_tty=${rest%%$'\t'*}
  rest=${rest#*$'\t'}
  pane_dead=${rest%$'\t'}
  if [[ -z $session_id && -z $pane_id ]]; then
    # Since tmux 3.8, display-message against a dead pane succeeds with every
    # pane format expanding to empty instead of failing. A pane tmux no
    # longer identifies is ordinary liveness failure, not an ownership
    # violation.
    return 1
  fi
  [[ $session_id == "$expected_session" && $pane_id == "$expected_pane" &&
    $pane_pid == "$expected_pid" && $pane_tty == "$expected_tty" &&
    $pane_dead == 0 ]] || {
    # A pane retained by remain-on-exit is conclusively down. A live pane
    # always reports a numeric pid, so a session/pane-matched pane whose
    # pid is empty (tmux 3.8 clears it when the pty closes) is likewise
    # down. Other identity mismatches are ambiguous and therefore fail
    # closed.
    if [[ $session_id == "$expected_session" &&
      $pane_id == "$expected_pane" ]]; then
      [[ $pane_dead == 1 ]] && return 1
      [[ $pane_pid =~ ^[0-9]+$ ]] || return 1
    fi
    printf 'fwdports: tmux pane identity changed\n' >&2
    return 2
  }
  # tmux just proved this exact pane live. Failure to inspect its process is
  # therefore missing ownership evidence, not proof that the pane is dead.
  process_record=$(_fwdports_process_snapshot_start "$expected_pid") ||
    return 2
  IFS=$'\t' read -r parent_pid pgid sid process_tty process_state \
    current_start <<<"$process_record"
  process_tty=${process_tty#/dev/}
  if [[ $current_start != "$expected_start" ||
    ${expected_tty#/dev/} != "$process_tty" ||
    $sid != "$expected_sid" || $pgid != "$expected_pgid" ||
    $parent_pid != "$expected_parent" ]]; then
    printf 'fwdports: pane process ownership evidence changed\n' >&2
    return 2
  fi
  : "$expected_state" "$process_state"
  return 0
}

fwdports_tmux_session_named_exists() {
  local tmux_path=$1 socket=$2 session_name=$3
  _fwdports_tmux_call "$tmux_path" "$socket" has-session \
    -t "$session_name" 2>/dev/null
}

_fwdports_process_group_snapshot() {
  local wanted_pgid=$1 output line pid pgid sid tty state extra found=0
  local records=''

  [[ $wanted_pgid =~ ^[0-9]+$ ]] || return 1
  output=$(LC_ALL=C ps -e -o pid= -o pgid= -o sess= -o tty= -o stat= \
    2>/dev/null) || return 2
  [[ -n $output ]] || return 1
  while IFS= read -r line || [[ -n $line ]]; do
    read -r pid pgid sid tty state extra <<<"$line"
    [[ -z $extra && $pid =~ ^[0-9]+$ && $pgid =~ ^[0-9]+$ &&
      $sid =~ ^[0-9]+$ && -n $tty && -n $state ]] || return 2
    [[ $pgid == "$wanted_pgid" ]] || continue
    records=$records$pid$'\t'$sid$'\t'$tty$'\t'$state$'\n'
    found=1
  done <<<"$output"
  [[ $found -eq 1 ]] || return 1
  printf '%s' "$records"
}

_fwdports_process_group_records() {
  local wanted_pgid=$1 records status

  [[ $wanted_pgid =~ ^[0-9]+$ ]] || return 1
  if records=$(_fwdports_process_group_snapshot "$wanted_pgid"); then
    printf '%s' "$records"
    return 0
  else
    status=$?
  fi
  [[ $status -eq 1 ]] || return "$status"

  # A process can fork while ps is walking /proc. As with session inspection,
  # require two complete empty scans before treating the recorded group as
  # absent; a transient gap must not revoke ownership before KILL escalation.
  if records=$(_fwdports_process_group_snapshot "$wanted_pgid"); then
    printf '%s' "$records"
    return 0
  else
    status=$?
  fi
  return "$status"
}

_fwdports_process_group_live_records() {
  local wanted_pgid=$1 records status line pid sid tty state extra found=0
  local live=''

  if records=$(_fwdports_process_group_records "$wanted_pgid"); then
    status=0
  else
    status=$?
  fi
  [[ $status -eq 0 ]] || return "$status"
  while IFS= read -r line || [[ -n $line ]]; do
    IFS=$'\t' read -r pid sid tty state extra <<<"$line"
    [[ -z $extra && $pid =~ ^[0-9]+$ && $sid =~ ^[0-9]+$ &&
      -n $tty && -n $state ]] || return 2
    # Zombies and dead rows retain process-table identities until reaping, but
    # they cannot execute, hold a forwarding socket, or receive another
    # signal. Keep them in the full ownership snapshot above, while excluding
    # them only from the question of whether cleanup still has live work.
    [[ $state != Z* && $state != X* ]] || continue
    live=$live$line$'\n'
    found=1
  done <<<"$records"
  [[ $found -eq 1 ]] || return 1
  printf '%s' "$live"
}

_fwdports_tmux_platform_is_darwin() {
  [[ ${OSTYPE:-} == darwin* ]]
}

# Print the colon-joined identity of each trusted PATH, one line per path,
# from one stat process. Every Darwin session scan checks two files, so this
# shares runtime.sh's native-flavor-first stat order (this module already
# relies on runtime.sh).
_fwdports_tmux_trusted_file_identities() {
  local records record owner mode device inode size mtime extra uid
  local identities=''

  records=$(_fwdports_runtime_stat '%u %a %d %i %s %Y' \
    '%u %Lp %d %i %z %m' "$@") || return 2
  uid=$_FWDPORTS_EUID
  while IFS= read -r record; do
    read -r owner mode device inode size mtime extra <<<"$record"
    [[ -z $extra && $owner =~ ^[0-9]+$ && $mode =~ ^[0-7]{3,4}$ &&
      $device =~ ^[0-9]+$ && $inode =~ ^[0-9]+$ &&
      $size =~ ^[0-9]+$ && $mtime =~ ^[0-9]+$ &&
      ($owner == 0 || $owner == "$uid") ]] || return 2
    (((8#$mode & 022) == 0)) || return 2
    identities=$identities$owner:$mode:$device:$inode:$size:$mtime$'\n'
  done <<<"$records"
  printf '%s' "$identities"
}

# Volume device numbers are not stable across reboots or remounts: the same
# file can report a different st_dev after the system restarts, while owner,
# mode, inode, size, and mtime still describe the same directory entry. The
# sha256 digest compared alongside the identity remains the content authority,
# so a device-only drift must still authenticate. Any other field drift keeps
# failing closed.
_fwdports_tmux_identity_matches_recorded() {
  local actual=$1 recorded=$2
  local actual_owner actual_mode actual_device actual_inode actual_size
  local actual_mtime actual_rest recorded_owner recorded_mode recorded_device
  local recorded_inode recorded_size recorded_mtime recorded_rest

  IFS=: read -r actual_owner actual_mode actual_device actual_inode \
    actual_size actual_mtime actual_rest <<<"$actual"
  IFS=: read -r recorded_owner recorded_mode recorded_device \
    recorded_inode recorded_size recorded_mtime recorded_rest <<<"$recorded"
  [[ -z ${actual_rest:-} && -z ${recorded_rest:-} &&
    $actual_owner =~ ^[0-9]+$ && $actual_mode =~ ^[0-7]{3,4}$ &&
    $actual_device =~ ^[0-9]+$ && $actual_inode =~ ^[0-9]+$ &&
    $actual_size =~ ^[0-9]+$ && $actual_mtime =~ ^[0-9]+$ &&
    $recorded_owner =~ ^[0-9]+$ && $recorded_mode =~ ^[0-7]{3,4}$ &&
    $recorded_device =~ ^[0-9]+$ && $recorded_inode =~ ^[0-9]+$ &&
    $recorded_size =~ ^[0-9]+$ && $recorded_mtime =~ ^[0-9]+$ ]] || return 1
  [[ $actual_owner == "$recorded_owner" &&
    $actual_mode == "$recorded_mode" &&
    $actual_inode == "$recorded_inode" &&
    $actual_size == "$recorded_size" &&
    $actual_mtime == "$recorded_mtime" ]]
}

_fwdports_process_session_runtime() {
  local evidence=$1 runtime helper python_file key python_path identity digest
  local helper_identity helper_digest extra actual_identity actual_digest
  local actual_identities

  runtime=${evidence%/*}
  helper=$runtime/session-enumerator.py
  python_file=$runtime/session-python
  [[ $runtime != "$evidence" && -d $runtime && ! -L $runtime &&
    -f $helper && ! -L $helper && -f $python_file &&
    ! -L $python_file ]] || return 2
  {
    IFS=$'\t' read -r key python_path extra || return 2
    [[ $key == path && -z $extra ]] || return 2
    IFS=$'\t' read -r key identity extra || return 2
    [[ $key == identity && -z $extra ]] || return 2
    IFS=$'\t' read -r key digest extra || return 2
    [[ $key == digest && -z $extra ]] || return 2
    IFS=$'\t' read -r key helper_identity extra || return 2
    [[ $key == helper-identity && -z $extra ]] || return 2
    IFS=$'\t' read -r key helper_digest extra || return 2
    [[ $key == helper-digest && -z $extra ]] || return 2
    if IFS= read -r extra; then
      return 2
    fi
  } <"$python_file"
  [[ $python_path == /* && $python_path != *$'\t'* &&
    $python_path != *$'\r'* && -f $python_path && -x $python_path &&
    ! -L $python_path && $identity != *$'\t'* &&
    $digest =~ ^[0-9a-f]{64}$ && $helper_identity != *$'\t'* &&
    $helper_digest =~ ^[0-9a-f]{64}$ ]] || return 2
  # Each scan rechecks both identities and digests; one stat process
  # observes both files before either is hashed.
  actual_identities=$(_fwdports_tmux_trusted_file_identities \
    "$python_path" "$helper") || return 2
  actual_identity=${actual_identities%%$'\n'*}
  _fwdports_tmux_identity_matches_recorded "$actual_identity" "$identity" ||
    return 2
  actual_digest=$(_fwdports_runtime_sha256_file "$python_path") || return 2
  [[ $actual_digest == "$digest" ]] || return 2
  actual_identity=${actual_identities#*$'\n'}
  _fwdports_tmux_identity_matches_recorded "$actual_identity" \
    "$helper_identity" || return 2
  actual_digest=$(_fwdports_runtime_sha256_file "$helper") || return 2
  [[ $actual_digest == "$helper_digest" ]] || return 2
  printf '%s\t%s\n' "$python_path" "$helper"
}

_fwdports_process_session_records_portable() {
  local wanted_sid=$1 output line pid pgid sid tty state extra found=0
  local records=''

  output=$(LC_ALL=C ps -e -o pid= -o pgid= -o sess= -o tty= -o stat= \
    2>/dev/null) || return 2
  while IFS= read -r line || [[ -n $line ]]; do
    read -r pid pgid sid tty state extra <<<"$line"
    [[ -z $extra && $pid =~ ^[0-9]+$ &&
      $pgid =~ ^[0-9]+$ && $sid =~ ^[0-9]+$ &&
      -n $tty && -n $state ]] || return 2
    [[ $pid != 0 ]] || continue
    [[ $sid == "$wanted_sid" ]] || continue
    [[ $pgid =~ ^[1-9][0-9]*$ ]] || return 2
    records=$records$pid$'\t'$pgid$'\t'$tty$'\t'$state$'\n'
    found=1
  done <<<"$output"
  [[ $found -eq 1 ]] || return 1
  printf '%s' "$records"
}

_fwdports_process_session_snapshot_darwin() {
  local output line uid pid pgid tty state extra magnitude

  output=$(LC_ALL=C ps -e -o ruid= -o pid= -o pgid= -o tty= -o stat= \
    2>/dev/null) || return 2
  [[ -n $output ]] || return 0
  while IFS= read -r line || [[ -n $line ]]; do
    read -r uid pid pgid tty state extra <<<"$line"
    [[ -z $extra && -n $uid && -n $pid && -n $pgid && -n $tty &&
      -n $state ]] || return 2
    if [[ $uid =~ ^-([1-9][0-9]*)$ ]]; then
      magnitude=${BASH_REMATCH[1]}
      [[ ${#magnitude} -le 10 ]] || return 2
      magnitude=$((magnitude + 0))
      [[ $magnitude -le 2147483648 ]] || return 2
      # Darwin exposes UID_NOBODY as -2 even though uid_t is unsigned. Do this
      # before the immutable generation helper so active older generations can
      # still be inspected and stopped after fwdports is upgraded.
      uid=$((4294967296 - magnitude))
    fi
    printf '%s %s %s %s %s\n' "$uid" "$pid" "$pgid" "$tty" "$state"
  done <<<"$output"
}

_fwdports_process_session_records_darwin() {
  local wanted_sid=$1 evidence=$2 runtime_record python_path helper snapshot
  local output status line pid pgid tty state extra found=0 records=''

  runtime_record=$(_fwdports_process_session_runtime "$evidence") || return 2
  IFS=$'\t' read -r python_path helper extra <<<"$runtime_record"
  [[ -z $extra && -n $python_path && -n $helper ]] || return 2
  snapshot=$(_fwdports_process_session_snapshot_darwin) || return 2
  if output=$(
    unset PYTHONHOME PYTHONPATH PYTHONSTARTUP PYTHONUSERBASE
    LC_ALL=C "$python_path" -I -S -B "$helper" "$wanted_sid" \
      <<<"$snapshot" 2>/dev/null
  ); then
    status=0
  else
    status=$?
  fi
  case "$status" in
    0) ;;
    1) return 1 ;;
    *) return 2 ;;
  esac
  while IFS= read -r line || [[ -n $line ]]; do
    IFS=$'\t' read -r pid pgid tty state extra <<<"$line"
    [[ -z $extra && $pid =~ ^[1-9][0-9]*$ &&
      $pgid =~ ^[1-9][0-9]*$ && -n $tty && -n $state ]] || return 2
    records=$records$pid$'\t'$pgid$'\t'$tty$'\t'$state$'\n'
    found=1
  done <<<"$output"
  [[ $found -eq 1 ]] || return 2
  printf '%s' "$records"
}

_fwdports_process_session_records() {
  local wanted_sid=$1 evidence=$2

  [[ $wanted_sid =~ ^[1-9][0-9]*$ ]] || return 1
  if _fwdports_tmux_platform_is_darwin; then
    _fwdports_process_session_records_darwin "$wanted_sid" "$evidence"
  else
    _fwdports_process_session_records_portable "$wanted_sid"
  fi
}

_fwdports_process_session_live_snapshot() {
  local wanted_sid=$1 evidence=$2 records status line pid pgid tty state extra
  local live='' found=0

  if records=$(_fwdports_process_session_records "$wanted_sid" "$evidence"); then
    status=0
  else
    status=$?
  fi
  case "$status" in
    0) ;;
    1) return 1 ;;
    *) return "$status" ;;
  esac
  while IFS= read -r line || [[ -n $line ]]; do
    IFS=$'\t' read -r pid pgid tty state extra <<<"$line"
    [[ -z $extra && $pid =~ ^[1-9][0-9]*$ &&
      $pgid =~ ^[1-9][0-9]*$ && -n $tty && -n $state ]] || return 2
    # A zombie retains its session identity until an ancestor reaps it, which
    # may never happen under a minimal container PID 1. It cannot execute,
    # fork, receive another signal, or retain a forwarding socket.
    [[ $state != Z* && $state != X* ]] || continue
    live=$live$line$'\n'
    found=1
  done <<<"$records"
  [[ $found -eq 1 ]] || return 3
  printf '%s' "$live"
}

_fwdports_process_session_live_records() {
  local wanted_sid=$1 evidence=$2 records first_status second_status

  if records=$(
    _fwdports_process_session_live_snapshot "$wanted_sid" "$evidence"
  ); then
    printf '%s' "$records"
    return 0
  else
    first_status=$?
  fi
  case "$first_status" in
    1 | 3) ;;
    *) return "$first_status" ;;
  esac

  # A process can fork while ps is walking the process table. Require two
  # complete empty scans so a child appearing during a parent-exit handoff
  # cannot become an early empty result on either supported process adapter.
  if records=$(
    _fwdports_process_session_live_snapshot "$wanted_sid" "$evidence"
  ); then
    printf '%s' "$records"
    return 0
  else
    second_status=$?
  fi
  case "$second_status" in
    1 | 3) ;;
    *) return "$second_status" ;;
  esac
  # Seeing the recorded session in a zombie-only state proves that its numeric
  # anchor is the inert original process, not a live reused PID missed by ps.
  [[ $first_status -eq 3 || $second_status -eq 3 ]] && return 1
  # A live numeric anchor after two empty scans is either a race or PID reuse.
  # Neither is sufficient proof that the recorded session is empty.
  command kill -0 -- "$wanted_sid" 2>/dev/null && return 2
  return 1
}

_fwdports_verify_owned_group() {
  local generation=$1 digest=$2 evidence=$3 record session pane leader
  local leader_start expected_tty expected_sid expected_pgid parent state
  local members line pid sid tty process_state extra leader_found=0
  local current_start

  record=$(_fwdports_pane_evidence_read "$generation" "$digest" \
    "$evidence") || return 2
  IFS=$'\t' read -r session pane leader leader_start expected_tty \
    expected_sid expected_pgid parent state <<<"$record"
  current_start=$(_fwdports_process_start_identity "$leader") || {
    printf 'fwdports: recorded leader is no longer live\n' >&2
    return 2
  }
  [[ $current_start == "$leader_start" ]] || {
    printf 'fwdports: recorded leader process identity changed\n' >&2
    return 2
  }
  members=$(_fwdports_process_group_records "$expected_pgid") || {
    printf 'fwdports: recorded process group is no longer live\n' >&2
    return 2
  }
  while IFS= read -r line || [[ -n $line ]]; do
    IFS=$'\t' read -r pid sid tty process_state extra <<<"$line"
    [[ -z $extra && $sid == "$expected_sid" &&
      ${tty#/dev/} == "${expected_tty#/dev/}" ]] || {
      printf 'fwdports: process group contains an unverifiable member\n' >&2
      return 2
    }
    [[ $pid == "$leader" ]] && leader_found=1
    : "$process_state"
  done <<<"$members"
  [[ $leader_found -eq 1 ]] || {
    printf 'fwdports: recorded leader is absent from its process group\n' >&2
    return 2
  }
  : "$session" "$pane" "$parent" "$state"
  printf '%s\n' "$expected_pgid"
}

_fwdports_verify_owned_session() {
  local generation=$1 digest=$2 evidence=$3 record session pane leader
  local leader_start expected_tty expected_sid expected_pgid parent state
  local members line pid pgid tty process_state extra
  local leader_found=0 current_start session_status

  record=$(_fwdports_pane_evidence_read "$generation" "$digest" \
    "$evidence") || return 2
  IFS=$'\t' read -r session pane leader leader_start expected_tty \
    expected_sid expected_pgid parent state <<<"$record"
  current_start=$(_fwdports_process_start_identity "$leader") || {
    printf 'fwdports: recorded leader is no longer live\n' >&2
    return 2
  }
  [[ $current_start == "$leader_start" ]] || {
    printf 'fwdports: recorded leader process identity changed\n' >&2
    return 2
  }
  # tmux creates the pane leader with setsid, so its authenticated PID is the
  # POSIX session selector. Darwin's `ps sess` evidence field is a sanitized
  # kernel pointer (commonly zero), so its adapter verifies each PID with
  # getsid(2) instead of trusting that display field.
  if members=$(
    _fwdports_process_session_records "$leader" "$evidence"
  ); then
    session_status=0
  else
    session_status=$?
  fi
  case "$session_status" in
    0) ;;
    1)
      printf 'fwdports: recorded process session is no longer live\n' >&2
      return 2
      ;;
    *)
      printf 'fwdports: cannot inspect the recorded process session\n' >&2
      return 2
      ;;
  esac
  while IFS= read -r line || [[ -n $line ]]; do
    IFS=$'\t' read -r pid pgid tty process_state extra <<<"$line"
    [[ -z $extra && $pid =~ ^[0-9]+$ && $pgid =~ ^[0-9]+$ &&
      -n $tty && -n $process_state ]] || {
      printf 'fwdports: process session contains an unverifiable member\n' >&2
      return 2
    }
    if [[ $pid == "$leader" ]]; then
      [[ $pgid == "$expected_pgid" &&
        ${tty#/dev/} == "${expected_tty#/dev/}" ]] || {
        printf 'fwdports: recorded leader changed process scope\n' >&2
        return 2
      }
      leader_found=1
    fi
    : "$process_state"
  done <<<"$members"
  [[ $leader_found -eq 1 ]] || {
    printf 'fwdports: recorded leader is absent from its process session\n' >&2
    return 2
  }
  current_start=$(_fwdports_process_start_identity "$leader") || {
    printf 'fwdports: recorded leader exited during session observation\n' >&2
    return 2
  }
  [[ $current_start == "$leader_start" ]] || {
    printf 'fwdports: recorded leader changed during session observation\n' >&2
    return 2
  }
  : "$session" "$pane" "$parent" "$state" "$expected_sid"
  printf '%s\t%s\t%s\n' "$leader" "$leader" "$expected_pgid"
}

# Session authentication at a signal boundary is one process snapshot: a
# single indeterminate scan (a member exiting while `ps` walks the table)
# fails it even when the next scan would succeed — the stale-read race the
# stop gate already retries. The verifier collapses every failure to one
# status, so retry any failed authentication within the caller's existing
# termination bound; a signal still requires one complete, fresh
# verification success, and a persistent failure fails closed with its
# diagnostic.
_fwdports_verify_owned_session_bounded() {
  local generation=$1 digest=$2 evidence=$3 attempts=$4 delay=$5
  local scope attempt=0

  while true; do
    if scope=$(_fwdports_verify_owned_session "$generation" "$digest" \
      "$evidence"); then
      printf '%s\n' "$scope"
      return 0
    fi
    attempt=$((attempt + 1))
    if [[ $attempt -ge $attempts ]]; then
      return 1
    fi
    sleep "$delay"
  done
}

_fwdports_lifecycle_allows_stop() {
  local root=$1 pointer_kind=$2 generation=$3 digest=$4 pointer control_record
  local phase desired

  pointer=$(fwdports_pointer_read "$root" "$pointer_kind") || return 1
  [[ $pointer == "$generation"$'\t'"$digest" ]] || return 1
  control_record=$(fwdports_control_read "$generation" "$digest") || return 1
  IFS=$'\t' read -r phase desired _ _ _ <<<"$control_record"
  [[ $phase == stopping && $desired == stopped ]]
}

_fwdports_wait_group_empty() {
  local pgid=$1 attempts=$2 delay=$3 index=0 status

  while :; do
    if _fwdports_process_group_live_records "$pgid" >/dev/null 2>&1; then
      status=0
    else
      status=$?
    fi
    case "$status" in
      0)
        [[ $index -lt $attempts ]] || return 1
        sleep "$delay"
        index=$((index + 1))
        ;;
      1) return 0 ;;
      *) return 2 ;;
    esac
  done
}

_fwdports_wait_session_empty() {
  local sid=$1 evidence=$2 attempts=$3 delay=$4 index=0 status

  while :; do
    if _fwdports_process_session_live_records "$sid" "$evidence" \
      >/dev/null 2>&1; then
      status=0
    else
      status=$?
    fi
    case "$status" in
      1) return 0 ;;
      0 | 2)
        # A process can exit while its session snapshot is being collected.
        # Retry that indeterminate observation within the caller's existing
        # bound, but never accept it as proof that the session is empty.
        if [[ $index -ge $attempts ]]; then
          [[ $status -eq 0 ]] && return 1
          return 2
        fi
        sleep "$delay"
        index=$((index + 1))
        ;;
      *) return 2 ;;
    esac
  done
}

_fwdports_recorded_group_is_empty() {
  local generation=$1 digest=$2 evidence=$3 record pgid status

  # A driver cleanup hook can make its pane exit asynchronously.  Once tmux
  # has conclusively reported that exact pane dead, the immutable evidence is
  # still useful for proving that its recorded process group has no survivor.
  # Return 0 only for a complete, unambiguous absence; live or uninspectable
  # groups remain distinct so callers can fail closed without sending a signal.
  record=$(_fwdports_pane_evidence_read "$generation" "$digest" \
    "$evidence") || return 2
  IFS=$'\t' read -r _ _ _ _ _ _ pgid _ _ <<<"$record"
  if _fwdports_process_group_live_records "$pgid" >/dev/null 2>&1; then
    return 1
  else
    status=$?
  fi
  [[ $status -eq 1 ]] || return 2
  return 0
}

_fwdports_recorded_session_is_empty() {
  local generation=$1 digest=$2 evidence=$3 record leader status

  record=$(_fwdports_pane_evidence_read "$generation" "$digest" \
    "$evidence") || return 2
  IFS=$'\t' read -r _ _ leader _ _ _ _ _ _ <<<"$record"
  if _fwdports_process_session_live_records "$leader" "$evidence" \
    >/dev/null 2>&1; then
    return 1
  else
    status=$?
  fi
  [[ $status -eq 1 ]] || return 2
  return 0
}

_fwdports_wait_recorded_session_empty() {
  local generation=$1 digest=$2 evidence=$3 attempts=$4 delay=$5 record leader

  record=$(_fwdports_pane_evidence_read "$generation" "$digest" \
    "$evidence") || return 2
  IFS=$'\t' read -r _ _ leader _ _ _ _ _ _ <<<"$record"
  _fwdports_wait_session_empty "$leader" "$evidence" "$attempts" "$delay"
}

_fwdports_tmux_interrupt_recorded_pane() {
  local tmux_path=$1 socket=$2 generation=$3 digest=$4 evidence=$5
  local record pane

  record=$(_fwdports_pane_evidence_read "$generation" "$digest" \
    "$evidence") || return 1
  IFS=$'\t' read -r _ pane _ <<<"$record"
  [[ $pane == %* ]] || return 1
  # An attached user may have left this pane in copy mode, where C-c is a mode
  # key rather than terminal input. Cancel the mode and inject the interrupt in
  # one tmux command sequence so the first stop request cannot be swallowed.
  TMUX='' TMUX_PANE='' "$tmux_path" -S "$socket" \
    copy-mode -q -t "$pane" \; send-keys -t "$pane" C-c \
    >/dev/null 2>&1
}

# First half of ettun's stop contract for one pane: authenticate it and
# deliver the first Ctrl-C without waiting for the session to drain. Prints
# `gone` or `term` when nothing remains to do, or `interrupted<TAB>SID` when
# `_fwdports_tmux_finish_ettun_session` must wait for SID to empty. Splitting
# the halves lets a generation interrupt every ettun leg before waiting on
# any of them, so each leg's graceful remote cleanup overlaps the others
# instead of the stop taking the sum of all of them.
_fwdports_tmux_interrupt_ettun_session() {
  local tmux_path=$1 socket=$2 root=$3 pointer_kind=$4 generation=$5
  local digest=$6 evidence=$7 attempts=$8 delay=$9 verify_status scope leader
  local sid session_status

  _fwdports_lifecycle_allows_stop "$root" "$pointer_kind" \
    "$generation" "$digest" || {
    printf 'fwdports: generation no longer authorizes cleanup\n' >&2
    return 74
  }
  if fwdports_tmux_verify_pane "$tmux_path" "$socket" "$generation" \
    "$digest" "$evidence"; then
    verify_status=0
  else
    verify_status=$?
  fi
  if [[ $verify_status -ne 0 ]]; then
    if [[ $verify_status -eq 1 ]]; then
      if _fwdports_wait_recorded_session_empty "$generation" "$digest" \
        "$evidence" "$attempts" "$delay"; then
        _fwdports_lifecycle_allows_stop "$root" "$pointer_kind" \
          "$generation" "$digest" || return 74
        printf 'gone\n'
        return 0
      else
        session_status=$?
      fi
      if [[ $session_status -eq 2 ]]; then
        printf 'fwdports: cannot inspect the recorded process session\n' >&2
        return 74
      fi
      printf 'fwdports: recorded leader is no longer live; its recorded session remains\n' \
        >&2
      return 74
    fi
    printf 'fwdports: pane ownership cannot be verified\n' >&2
    return 74
  fi

  scope=$(_fwdports_verify_owned_session_bounded "$generation" "$digest" \
    "$evidence" "$attempts" "$delay") || return 74
  IFS=$'\t' read -r leader sid _ <<<"$scope"
  _fwdports_lifecycle_allows_stop "$root" "$pointer_kind" \
    "$generation" "$digest" || return 74
  # ettun documents Ctrl-C as its stop contract. Deliver it through the exact
  # authenticated pane so the terminal signals the current foreground adapter
  # group; Bash can defer a direct TERM to the pane leader while fg is waiting.
  _fwdports_tmux_interrupt_recorded_pane "$tmux_path" "$socket" \
    "$generation" "$digest" "$evidence" || {
    if _fwdports_wait_session_empty \
      "$sid" "$evidence" "$attempts" "$delay"; then
      printf 'term\n'
      return 0
    fi
    printf 'fwdports: terminal interrupt could not be delivered to the owned pane\n' \
      >&2
    return 74
  }
  printf 'interrupted\t%s\n' "$sid"
}

# Second half of ettun's stop contract: wait for the session interrupted by
# `_fwdports_tmux_interrupt_ettun_session` to empty, escalating to ettun's
# second Ctrl-C only after the pane and session are authenticated afresh.
_fwdports_tmux_finish_ettun_session() {
  local tmux_path=$1 socket=$2 root=$3 pointer_kind=$4 generation=$5
  local digest=$6 evidence=$7 attempts=$8 delay=$9 sid=${10} verify_status
  local scope leader session_status

  if _fwdports_wait_session_empty "$sid" "$evidence" "$attempts" "$delay"; then
    printf 'term\n'
    return 0
  else
    session_status=$?
  fi
  # An indeterminate final poll is not proof of absence, but it need not
  # veto escalation: the pane and entire session are authenticated afresh
  # below. Persistent inspection failures still prevent the second interrupt.

  # Public ettun reserves a second Ctrl-C as its force-cleanup request. Keep the
  # authenticated pane as the signal boundary: if its leader has already exited
  # while another process group remains, retain the generation rather than
  # guessing that a survivor is still ours.
  _fwdports_lifecycle_allows_stop "$root" "$pointer_kind" \
    "$generation" "$digest" || return 74
  if fwdports_tmux_verify_pane "$tmux_path" "$socket" "$generation" \
    "$digest" "$evidence"; then
    verify_status=0
  else
    verify_status=$?
  fi
  if [[ $verify_status -ne 0 ]]; then
    if [[ $verify_status -eq 1 ]]; then
      if _fwdports_wait_recorded_session_empty "$generation" "$digest" \
        "$evidence" "$attempts" "$delay"; then
        _fwdports_lifecycle_allows_stop "$root" "$pointer_kind" \
          "$generation" "$digest" || return 74
        printf 'term\n'
        return 0
      else
        session_status=$?
      fi
      if [[ $session_status -eq 2 ]]; then
        printf 'fwdports: cannot inspect the recorded process session before the second interrupt\n' \
          >&2
      else
        printf 'fwdports: recorded leader exited but its recorded session remains\n' \
          >&2
      fi
      return 74
    fi
    printf 'fwdports: pane ownership changed before the second interrupt\n' >&2
    return 74
  fi
  scope=$(_fwdports_verify_owned_session_bounded "$generation" "$digest" \
    "$evidence" "$attempts" "$delay") || return 74
  IFS=$'\t' read -r leader sid _ <<<"$scope"
  # Session inspection can outlive the stop request; recheck authority at
  # the signal boundary just as the first interrupt does.
  _fwdports_lifecycle_allows_stop "$root" "$pointer_kind" \
    "$generation" "$digest" || return 74
  _fwdports_tmux_interrupt_recorded_pane "$tmux_path" "$socket" \
    "$generation" "$digest" "$evidence" || {
    if _fwdports_wait_session_empty \
      "$sid" "$evidence" "$attempts" "$delay"; then
      printf 'term\n'
      return 0
    fi
    printf 'fwdports: second terminal interrupt could not be delivered to the owned pane\n' \
      >&2
    return 74
  }
  if _fwdports_wait_session_empty "$sid" "$evidence" "$attempts" "$delay"; then
    printf 'term\n'
    return 0
  else
    session_status=$?
  fi
  if [[ $session_status -eq 2 ]]; then
    printf 'fwdports: cannot inspect the recorded process session after the second interrupt\n' \
      >&2
  else
    printf 'fwdports: recorded session remains after the second interrupt\n' >&2
  fi
  return 74
}

_fwdports_tmux_terminate_ettun_session() {
  local result

  result=$(_fwdports_tmux_interrupt_ettun_session "$@") || return $?
  case "$result" in
    interrupted$'\t'*)
      _fwdports_tmux_finish_ettun_session "$@" "${result#*$'\t'}"
      ;;
    *) printf '%s\n' "$result" ;;
  esac
}

_fwdports_tmux_termination_bound_valid() {
  local attempts=$1 delay=$2

  [[ $attempts =~ ^[1-9][0-9]*$ &&
    $delay =~ ^(0|0\.[0-9]+|[1-9][0-9]*(\.[0-9]+)?)$ ]] || {
    printf 'fwdports: invalid process termination bound\n' >&2
    return 1
  }
}

# Deliver ettun's first Ctrl-C to one authenticated pane without waiting.
# Takes fwdports_tmux_terminate_pane's first nine arguments. Prints `gone`
# or `term` when the pane needs nothing more, otherwise `interrupted<TAB>SID`
# for fwdports_tmux_finish_ettun_pane.
fwdports_tmux_interrupt_ettun_pane() {
  _fwdports_tmux_termination_bound_valid "$8" "$9" || return 1
  _fwdports_tmux_interrupt_ettun_session "$@"
}

# Complete the stop begun by fwdports_tmux_interrupt_ettun_pane. Takes the
# same nine arguments plus the SID it printed.
fwdports_tmux_finish_ettun_pane() {
  _fwdports_tmux_termination_bound_valid "$8" "$9" || return 1
  [[ ${10:-} =~ ^[1-9][0-9]*$ ]] || {
    printf 'fwdports: invalid interrupted process session\n' >&2
    return 1
  }
  _fwdports_tmux_finish_ettun_session "$@"
}

fwdports_tmux_terminate_pane() {
  local tmux_path=$1 socket=$2 root=$3 pointer_kind=$4 generation=$5
  local digest=$6 evidence=$7 attempts=$8 delay=$9 verify_status pgid
  local group_status strategy=${10:-group}

  _fwdports_tmux_termination_bound_valid "$attempts" "$delay" || return 1
  case "$strategy" in
    group) ;;
    ettun-session)
      _fwdports_tmux_terminate_ettun_session "$tmux_path" "$socket" \
        "$root" "$pointer_kind" "$generation" "$digest" "$evidence" \
        "$attempts" "$delay"
      return $?
      ;;
    *)
      printf 'fwdports: invalid process termination strategy\n' >&2
      return 1
      ;;
  esac
  _fwdports_lifecycle_allows_stop "$root" "$pointer_kind" \
    "$generation" "$digest" || {
    printf 'fwdports: generation no longer authorizes cleanup\n' >&2
    return 74
  }
  if fwdports_tmux_verify_pane "$tmux_path" "$socket" "$generation" \
    "$digest" "$evidence"; then
    verify_status=0
  else
    verify_status=$?
  fi
  if [[ $verify_status -ne 0 ]]; then
    if [[ $verify_status -eq 1 ]]; then
      if _fwdports_recorded_group_is_empty "$generation" "$digest" \
        "$evidence"; then
        # Graceful driver cleanup won the race with core's TERM.  No signal is
        # needed, but recheck committed stop authority before accepting the
        # transition and allowing the generation to be removed.
        _fwdports_lifecycle_allows_stop "$root" "$pointer_kind" \
          "$generation" "$digest" || return 74
        printf 'gone\n'
        return 0
      else
        group_status=$?
      fi
      if [[ $group_status -eq 2 ]]; then
        printf 'fwdports: cannot inspect the recorded process group\n' >&2
        return 74
      fi
    fi
    # Even a conclusively dead tmux pane is not permission to signal a
    # survivor found by stale PID/PGID evidence. Retain it for diagnosis. The
    # same rule covers ownership ambiguity reported by tmux or the process
    # snapshot: absence is accepted only through the complete check above.
    printf 'fwdports: recorded leader is no longer live; its group remains\n' \
      >&2
    return 74
  fi
  pgid=$(_fwdports_verify_owned_group "$generation" "$digest" "$evidence") ||
    return 74
  _fwdports_lifecycle_allows_stop "$root" "$pointer_kind" \
    "$generation" "$digest" || return 74

  # Bash's kill builtin accepts a negative process-group ID as one argument;
  # `--` prevents that negative number from being parsed as another option.
  kill -TERM -- "-$pgid" 2>/dev/null || {
    _fwdports_wait_group_empty "$pgid" 1 "$delay" && {
      printf 'term\n'
      return 0
    }
    printf 'fwdports: TERM could not be delivered to owned process group\n' >&2
    return 74
  }
  if _fwdports_wait_group_empty "$pgid" "$attempts" "$delay"; then
    printf 'term\n'
    return 0
  fi

  # Escalation gets the same complete authentication as TERM. In particular,
  # if the leader exited but left an apparent same-PGID process behind, core
  # refuses to guess that the survivor is still ours.
  _fwdports_lifecycle_allows_stop "$root" "$pointer_kind" \
    "$generation" "$digest" || return 74
  if fwdports_tmux_verify_pane "$tmux_path" "$socket" "$generation" \
    "$digest" "$evidence"; then
    verify_status=0
  else
    verify_status=$?
  fi
  if [[ $verify_status -ne 0 ]]; then
    if [[ $verify_status -eq 1 ]]; then
      if _fwdports_recorded_group_is_empty "$generation" "$digest" \
        "$evidence"; then
        # TERM completed just after the last bounded poll.  Treat that as the
        # graceful outcome it is instead of escalating—or reporting failure
        # merely because process exit and observation crossed in flight.
        _fwdports_lifecycle_allows_stop "$root" "$pointer_kind" \
          "$generation" "$digest" || return 74
        printf 'term\n'
        return 0
      else
        group_status=$?
      fi
      if [[ $group_status -eq 2 ]]; then
        printf 'fwdports: cannot inspect the recorded process group before KILL\n' \
          >&2
        return 74
      fi
    fi
    printf 'fwdports: pane ownership changed before KILL\n' >&2
    return 74
  fi
  pgid=$(_fwdports_verify_owned_group "$generation" "$digest" "$evidence") ||
    return 74
  kill -KILL -- "-$pgid" 2>/dev/null || true
  if ! _fwdports_wait_group_empty "$pgid" "$attempts" "$delay"; then
    printf 'fwdports: owned process group remains after KILL\n' >&2
    return 74
  fi
  printf 'kill\n'
}

fwdports_tmux_remove_generation_session() {
  local tmux_path=$1 socket=$2 generation=$3 digest=$4 session_name=$5
  local evidence record evidence_session evidence_pane session_id=''
  local known_panes='|' recorded_nonce pane panes

  for evidence in "$generation"/legs/*/pane \
    "$generation"/controller.pane; do
    [[ -e "$evidence" || -L "$evidence" ]] || continue
    record=$(_fwdports_pane_evidence_read "$generation" "$digest" \
      "$evidence") || return 74
    IFS=$'\t' read -r evidence_session evidence_pane _ _ _ _ _ _ _ \
      <<<"$record"
    if [[ -n $session_id && $evidence_session != "$session_id" ]]; then
      printf 'fwdports: generation evidence spans multiple tmux sessions\n' >&2
      return 74
    fi
    session_id=$evidence_session
    known_panes=$known_panes$evidence_pane'|'
  done
  # No recorded pane means no tmux authority. This is normal for a crash
  # before session creation; a same-name user session, if any, stays untouched.
  [[ -n $session_id ]] || return 0
  if ! _fwdports_tmux_call "$tmux_path" "$socket" has-session \
    -t "$session_id" 2>/dev/null; then
    return 0
  fi
  recorded_nonce=$(_fwdports_tmux_call "$tmux_path" "$socket" \
    show-environment -t "$session_id" FWDPORTS_GENERATION 2>/dev/null) ||
    return 74
  [[ $recorded_nonce == "FWDPORTS_GENERATION=${generation##*/}" ]] || {
    printf 'fwdports: refusing to remove a tmux session with another nonce\n' \
      >&2
    return 74
  }
  panes=$(_fwdports_tmux_call "$tmux_path" "$socket" list-panes -s \
    -t "$session_id" -F '#{pane_id}') || {
    printf 'fwdports: cannot enumerate tmux panes before removal\n' >&2
    return 74
  }
  [[ -n $panes ]] || {
    printf 'fwdports: tmux returned no panes for a live session\n' >&2
    return 74
  }
  while IFS= read -r pane || [[ -n $pane ]]; do
    [[ -n $pane ]] || continue
    [[ $pane =~ ^%[0-9]+$ ]] || {
      printf 'fwdports: tmux returned a malformed pane identifier\n' >&2
      return 74
    }
    case "$known_panes" in
      *"|$pane|"*) ;;
      *)
        printf 'fwdports: tmux session contains an unrecorded pane\n' >&2
        return 74
        ;;
    esac
  done <<<"$panes"
  # The exact server socket, session ID, and nonce—not the friendly name—are
  # the authority for this destructive operation.
  _fwdports_tmux_call "$tmux_path" "$socket" kill-session -t "$session_id"
  : "$session_name"
}
