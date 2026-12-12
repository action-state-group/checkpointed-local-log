#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# The containers of scripts/check.sh. check.sh removes its own in an EXIT trap,
# which never runs on SIGKILL, a killed terminal or a reboot, so each run also
# holds a lock for its whole life and labels its containers with it. Ported from
# capsule-evidence's scripts/check-reap.sh.
#
#   scripts/check-reap.sh   only reaps; check.sh does the same before it starts
#                           any container.
#
# A container is removed only when all of these hold: its name starts with
# $CLL_CHECK_CONTAINER_PREFIX- (default cll-check-), it has check.sh's labels,
# they name this host and this Docker endpoint, the endpoint is a Colima socket
# of this user with that profile's own daemon behind it, and the reaper itself
# gets the run's lock.
# Everything else with that prefix is only listed.
#
# check.sh sources this file; the functions return non-zero themselves, because
# errexit does not apply to callers that test their status.

# docker_resolve: the endpoint the Docker CLI would use now (it applies
# DOCKER_HOST, DOCKER_CONTEXT and the current context itself), resolved once.
# Sets docker_endpoint, and docker_args, which pins every dk call to it.
docker_resolve() {
  local out name host path
  out=$(command docker context inspect --format '{{println .Name}}{{.Endpoints.docker.Host}}') || return 1
  name=${out%%$'\n'*}
  host=${out#*$'\n'}
  [[ -n "$name" && -n "$host" && "$out" == *$'\n'* ]] || return 1
  if [[ "$host" == unix://* ]]; then
    # Symlinks (/var/run/docker.sock) are resolved now, once.
    path=$(perl -MCwd=realpath -e '$p = shift; print realpath($p) // $p' "${host#unix://}") || return 1
    host="unix://$path"
  fi
  docker_endpoint=$host
  # A named context carries the TLS or SSH settings of a remote endpoint, which
  # --host would drop.
  if [[ "$host" != unix://* && "$name" != default ]]; then
    docker_args=(--context "$name")
  else
    docker_args=(--host "$host")
  fi
}

dk() { command docker "${docker_args[@]}" "$@"; }

host_id() { scutil --get LocalHostName 2> /dev/null || uname -n; }

# local_endpoint: a Colima socket of this user, the only daemons the reaper
# removes containers from. Another daemon's socket may be forwarded to the same
# path, so the daemon must have the ID that the profile's VM reports over
# `colima ssh`. Docker Desktop offers no such second channel: it is only listed.
local_endpoint() {
  local home profile id
  home=$(cd "$HOME" && pwd -P) || return 1
  case "$docker_endpoint" in
    "unix://$home/.colima/"*docker.sock | "unix://$home/.config/colima/"*docker.sock) ;;
    *) return 1 ;;
  esac
  profile=${docker_endpoint%/docker.sock}
  profile=${profile##*/}
  case "$profile" in
    .colima | colima) profile=default ;;
  esac
  id=$(dk info --format '{{.ID}}' 2> /dev/null) && [[ -n "$id" ]] || return 1
  # A connection ssh keeps open must not inherit a lock descriptor.
  [[ "$(colima ssh --profile "$profile" -- docker info --format '{{.ID}}' 2> /dev/null < /dev/null 7<&- 8<&-)" == "$id" ]]
}

# The one place for run locks, so every run finds every other's.
lock_dir() { echo "$HOME/.cache/cll-check/locks"; }

# run_lock_take: creates this run's lock file and locks it on descriptor 8, which
# every subshell and child inherits: the lock is free only once all of them have
# exited. Needs docker_resolve first. Sets run_token, run_lock and run_labels.
run_lock_take() {
  local ino token
  mkdir -p "$(lock_dir)" || return 1
  token="$(date +%s)-$$-$RANDOM$RANDOM"
  run_lock="$(lock_dir)/$token"
  (set -C && echo "$token" > "$run_lock") || return 1
  exec 8< "$run_lock" || return 1
  perl -MFcntl=:flock -e 'open(my $f, "<&=", 8) or die "lock: $!"; flock($f, LOCK_EX | LOCK_NB) or die "lock: $!"' || return 1
  ino=$(perl -e 'print((stat shift)[1])' "$run_lock") || return 1
  run_token=$token
  run_labels=(
    --label "cll-check.run=$run_token"
    --label "cll-check.host=$(host_id)"
    --label "cll-check.endpoint=$docker_endpoint"
    --label "cll-check.lock-id=$ino"
  )
}

# reap_one ID INODE TOKEN: removes container ID if this process gets the
# run's lock. Exit 0 removed; 1 the removal failed; 3 the lock is missing or
# unreadable; 4 it is not that run's file; 5 the run still holds it; 6 it is
# free, but the endpoint is not a local one.
reap_one() {
  (
    # The token comes from a label and names the file deleted afterwards.
    [[ "$3" =~ ^[0-9]+-[0-9]+-[0-9]+$ ]] || exit 4
    lock="$(lock_dir)/$3"
    [[ -f "$lock" ]] || exit 3
    { exec 7< "$lock"; } 2> /dev/null || exit 3
    # The inode, the token and the lock are checked on the one open descriptor.
    perl -MFcntl=:flock -e '
      open(my $f, "<&=", 7) or exit 3;
      my @s = stat($f) or exit 3;
      my $t = <$f>;
      exit 4 unless $s[1] eq $ARGV[0] && defined $t && $t eq "$ARGV[1]\n";
      exit(flock($f, LOCK_EX | LOCK_NB) ? 0 : 5);
    ' "$2" "$3" || exit $?
    local_endpoint || exit 6
    dk rm -f -v "$1" > /dev/null || exit 1 # -v: its anonymous volume too
  )
}

# pid_evidence PID: for a person judging a container without labels. A PID may
# have been reused, and a worker can outlive its run's PID.
pid_evidence() {
  if ps -ax -o pid= -o pgid= | awk -v p="$1" '$1 == p || $2 == p { found = 1 } END { exit !found }'; then
    echo "a process with PID or process group $1 is alive"
  else
    echo "no process has PID or process group $1"
  fi
}

reap_containers() {
  local rows sep=$'\x1f' me id name created token host endpoint ino lock rc said
  local prefix=${CLL_CHECK_CONTAINER_PREFIX:-cll-check}
  local gone=() keep=" " status=0 format label
  # Labels are read as JSON strings, so no value can hold a separator or a newline.
  format="{{.ID}}$sep{{.Names}}$sep{{.CreatedAt}}"
  for label in run host endpoint lock-id; do
    format+="$sep{{json (.Label \"cll-check.$label\")}}"
  done
  rows=$(dk ps -a --no-trunc --filter "name=^$prefix-" --format "$format") || return 1
  me=$(host_id)
  while IFS=$sep read -r id name created token host endpoint ino; do
    # Docker reads the name filter as a regular expression; compare literally.
    [[ -n "$id" && "$name" == "$prefix-"* ]] || continue
    token=${token#\"} token=${token%\"} host=${host#\"} host=${host%\"}
    endpoint=${endpoint#\"} endpoint=${endpoint%\"}
    ino=${ino#\"} ino=${ino%\"}
    said="check-reap: kept $name:"
    if [[ -z "$token" ]]; then
      # check.sh names a container <prefix>-<step>-<pid>.
      echo "$said no labels (listed only); created $created, $(pid_evidence "${name##*-}")"
    elif [[ "$host" != "$me" ]]; then
      echo "$said made on host $host, this is $me"
    elif [[ "$endpoint" != "$docker_endpoint" ]]; then
      echo "$said made through $endpoint, this is $docker_endpoint"
    else
      rc=0 lock="$(lock_dir)/$token"
      reap_one "$id" "$ino" "$token" < /dev/null || rc=$?
      case "$rc" in
        0)
          echo "check-reap: removed $name: its run's lock was free"
          gone+=("$lock")
          ;;
        3) echo "$said its run's lock $lock is missing or unreadable" ;;
        4) echo "$said $lock is not its run's lock file" ;;
        5) echo "$said its run is still going" ;;
        6) echo "$said its run's lock is free, but $docker_endpoint is not a local Colima socket" ;;
        *)
          echo "$said removing it failed"
          status=1
          ;;
      esac
      # The lock file stays while any container of its run does.
      ((rc == 0)) || keep+="$lock "
    fi
  done <<< "$rows"
  for lock in ${gone[@]+"${gone[@]}"}; do
    [[ "$keep" == *" $lock "* ]] || rm -f "$lock"
  done
  return "$status"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  set -euo pipefail
  (($# == 0)) || { echo "usage: scripts/check-reap.sh" >&2; exit 2; }
  docker_resolve || { echo "check-reap: cannot resolve the Docker endpoint" >&2; exit 2; }
  echo "check-reap: $docker_endpoint"
  reap_containers
fi
