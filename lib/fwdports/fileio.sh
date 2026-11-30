#!/usr/bin/env bash
# shellcheck shell=bash
# Exec-free file helpers shared by the runtime, driver, tmux, and core
# modules. Each of those modules sources this file itself so it stays
# independently sourceable. Helpers here exist because security tooling can
# make every exec of `sed` or `mktemp` cost tens of milliseconds, and a
# single lifecycle command reads and writes hundreds of small private
# records. They may fork, which costs far less than an exec. Each helper
# keeps the result its callers relied on from the command it replaces;
# callers already validate the records they read.

# Fail, as sed does, when FILE is a directory: reading one is not an error
# for every Bash, and an empty answer must not pass for a missing record.
_fwdports_readable_file() {
  [[ ! -d $1 ]] || {
    printf 'fwdports: not a regular file: %s\n' "$1" >&2
    return 1
  }
}

# Succeed when OUTPUT (command-substitution text) holds exactly COUNT lines.
# Multi-path stat callers use it to reject output that does not describe
# exactly the paths they asked about.
_fwdports_stat_line_count_is() {
  local rest=$1 count=1

  while [[ $rest == *$'\n'* ]]; do
    rest=${rest#*$'\n'}
    count=$((count + 1))
  done
  [[ $count -eq $2 ]]
}

# Print the value of every TAB-separated KEY record in FILE, one per line,
# exactly like `LC_ALL=C sed -n 's/^KEY\t//p' FILE`. Fails only when FILE
# cannot be read; no matching record is an empty success.
_fwdports_record_value() {
  local file=$1 key=$2 line prefix

  _fwdports_readable_file "$file" || return 1
  prefix=$key$'\t'
  while IFS= read -r line || [[ -n $line ]]; do
    [[ $line == "$prefix"* ]] || continue
    printf '%s\n' "${line#"$prefix"}"
  done <"$file"
}

# Print the value of the KEY record on line NUMBER of FILE, exactly like
# `LC_ALL=C sed -n 'NUMBERs/^KEY\t//p' FILE`.
_fwdports_line_value() {
  local file=$1 wanted=$2 key=$3 line number=0 prefix

  _fwdports_readable_file "$file" || return 1
  prefix=$key$'\t'
  while IFS= read -r line || [[ -n $line ]]; do
    number=$((number + 1))
    [[ $number -eq $wanted ]] || continue
    [[ $line != "$prefix"* ]] || printf '%s\n' "${line#"$prefix"}"
    return 0
  done <"$file"
}

# Print the directory part of PATH with dirname(1)'s rules: trailing slashes
# name no component, a bare name yields `.`, and the root stays `/`.
_fwdports_dirname() {
  local path=$1

  while [[ $path == ?*/ ]]; do
    path=${path%/}
  done
  case $path in
    */*) path=${path%/*} ;;
    *)
      printf '.\n'
      return 0
      ;;
  esac
  while [[ $path == ?*/ ]]; do
    path=${path%/}
  done
  printf '%s\n' "${path:-/}"
}

# Create a new empty regular file from TEMPLATE, whose last eight characters
# must be `XXXXXXXX`, and print its path, like `mktemp TEMPLATE`. The file is
# mode 0600, so callers need no chmod. Use it only inside a directory that
# fwdports owns privately.
#
# On Darwin, where an exec is what costs, the file is created without one:
# noclobber opens a name that does not exist with O_EXCL, and the subshell's
# umask 077 yields 0600 because Darwin has no POSIX default ACLs that would
# override it. The names are not cryptographically random, which is harmless
# in a private directory. Elsewhere a POSIX default ACL can widen a file that
# Bash creates with mode 0666 even under umask 077, so those platforms keep
# mktemp, which requests 0600 itself. The subshell body keeps umask and
# noclobber changes away from the caller.
_fwdports_private_tempfile() (
  local template=$1 prefix alphabet suffix candidate attempt index position

  [[ $template == *XXXXXXXX ]] || {
    printf 'fwdports: invalid temporary file template: %s\n' "$template" >&2
    return 1
  }
  case ${OSTYPE:-} in
    darwin*) ;;
    *)
      mktemp "$template"
      return
      ;;
  esac
  prefix=${template%XXXXXXXX}
  alphabet=ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789
  umask 077
  set -C
  for ((attempt = 0; attempt < 100; attempt++)); do
    suffix=
    for ((position = 0; position < 8; position++)); do
      index=$((RANDOM % 62))
      suffix=$suffix${alphabet:index:1}
    done
    candidate=$prefix$suffix
    if { : >"$candidate"; } 2>/dev/null; then
      # Noclobber opens an existing non-regular file without O_EXCL. Only a
      # newly created regular file is a temporary file this caller owns.
      [[ -f $candidate && ! -L $candidate ]] || break
      printf '%s\n' "$candidate"
      return 0
    fi
    # Only an existing name is a collision worth retrying; anything else,
    # such as a missing or unwritable directory, cannot succeed later.
    [[ -e $candidate || -L $candidate ]] || break
  done
  printf 'fwdports: cannot create temporary file: %s\n' "$template" >&2
  return 1
)

# Print FILE from line number FIRST to the end, like `sed -n 'FIRST,$p'`.
_fwdports_lines_from() {
  local file=$1 first=$2 line number=0

  _fwdports_readable_file "$file" || return 1
  while IFS= read -r line || [[ -n $line ]]; do
    number=$((number + 1))
    [[ $number -ge $first ]] || continue
    printf '%s\n' "$line"
  done <"$file"
}
