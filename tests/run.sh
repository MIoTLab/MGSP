#!/bin/bash
# Tests MGSP:  ./run.sh [DIRECTORY [PROGRAM...]]
#
#   DIRECTORY   for the files and the logs of the tests, /mnt/pmem by default. It needs about 2 GB, and any file system
#               will do: the tests look at what a program reads back, not at what is left after a power failure.
#   PROGRAM     only these tests, like threads
#
# A library with small logs is built for the tests, and every case runs in a process of its own. JOBS cases run at the same
# time, 4 by default, and each has LIMIT seconds, 60 by default. PMEM2 is handed on to make. Exit 0 if every case is right.
set -u
here=$(cd "$(dirname "$0")" && pwd)
directory=${1:-/mnt/pmem}
[ $# -gt 0 ] && shift
[ $# -gt 0 ] || set -- contents lengths calls access threads reopen ending interrupt names lock
work=$(mktemp -d "$directory/mgsp-tests.XXXXXX") || exit 2
build=$(mktemp -d "${TMPDIR:-/tmp}/mgsp-tests.XXXXXX") || exit 2
trap 'rm -rf "${work:?}" "${build:?}"' EXIT

cp -r "$here/../src" "$build/src" || exit 2
make -C "$build/src" clean all EXTRA="-DLOG_FILE_SIZE='(1UL << 27)' -DNR_ALLOC_TABLES='(1UL << 14)'" \
  ${PMEM2:+PMEM2="$PMEM2"} ${CC:+CC="$CC"} > "$build/make.txt" 2>&1 || { tail -30 "$build/make.txt"; exit 2; }

run() { # PROGRAM CASE
  local own="$work/$1.$2" status result
  mkdir "$own" # with the logs, which a program that crashes leaves behind
  PMEM_PATH=$own LD_PRELOAD=$build/src/mgsp.so "$build/$1" "$2" "$own/file" > "$build/$1.$2.txt" 2>&1
  status=$?
  case $status in
    0) result=ok ;;
    1) result=WRONG ;;
    142) result="HANGS" ;;
    *) result="ENDED WITH $status" ;;
  esac
  result=$(printf '%-10s %s %s' "$result" "$1" "$2")
  echo "$result" >> "$build/results.txt"
  [ $status -eq 0 ] || result="$result: $(tail -1 "$build/$1.$2.txt")"
  echo "$result" # at once, for others do the same meanwhile
  rm -rf "${own:?}"
}

running=0
build_and_run() { # NAME PROGRAM MORE...
  local name=$1 program=$2 case_
  shift 2
  ${CC:-cc} -std=gnu11 -O1 -g -Wall -I"$build/src" "$@" "$here/$program.c" -lpthread -o "$build/$name" || exit 2
  for case_ in $(PMEM_PATH=$work "$build/$name"); do
    run "$name" "$case_" &
    running=$((running + 1))
    [ $((running % ${JOBS:-4})) -eq 0 ] && wait
  done
}

for program in "$@"; do
  case $program in
    lock) build_and_run lock lock -DNR_ENTRIES=1 "$build/src/bravo.c" ;;
    names) build_and_run names names -rdynamic ;;
    # with the names that a program calls for large files, like pread64, and with the others
    lengths | calls | access)
      build_and_run "$program" "$program" -D_FILE_OFFSET_BITS=64
      build_and_run "$program-plain" "$program" ;;
    *) build_and_run "$program" "$program" -D_FILE_OFFSET_BITS=64 ;;
  esac
done
wait
echo "$(grep -c '^ok ' "$build/results.txt") of $(grep -c '' "$build/results.txt") cases are right"
! grep -qv '^ok ' "$build/results.txt"
