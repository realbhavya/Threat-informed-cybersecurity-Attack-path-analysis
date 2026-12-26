#!/bin/sh
# Lists the operating-system packages that running processes actually use, one per line. Run as root on the asset:
#   sudo sh running-packages.sh [seconds] > running.txt
#   docker exec -i --privileged -u 0 <container> sh < scripts/running-packages.sh > running.txt
# With seconds, it keeps sampling that long, which catches programs started on demand. Do that under real traffic:
# a program or library that never ran while sampling is treated as not running.
duration=${1:-0}
tmp=$(mktemp) || exit 1
trap 'rm -f "$tmp" "$tmp.all" "$tmp.denied"' EXIT

mine() { # is this process part of this script?
  q=$1
  while [ "${q:-0}" -gt 1 ]; do
    [ "$q" = "$$" ] && return 0
    q=$(sed 's/.*) //' "/proc/$q/stat" 2>/dev/null | cut -d' ' -f2)
  done
  return 1
}

sample() {
  for d in /proc/[0-9]*; do
    mine "${d#/proc/}" && continue
    # A process we may not inspect would leave its packages off the list. Kernel threads have no command line.
    if ! readlink "$d/exe"; then
      [ -n "$(tr -d '\0' < "$d/cmdline")" ] && [ -d "$d" ] && echo "${d#/proc/}" >> "$tmp.denied"
      continue
    fi
    awk '$6 ~ /^\// {print $6}' "$d/maps"
    tr '\0' '\n' < "$d/cmdline" | grep '^/' # scripts run by an interpreter
  done 2>/dev/null >> "$tmp"
}

end=$(($(date +%s) + duration))
sample
while [ "$(date +%s)" -lt "$end" ]; do sleep 2; sample; done
if [ -s "$tmp.denied" ]; then
  echo "cannot inspect $(sort -u "$tmp.denied" | wc -l) running processes, so no list: run as root (containers: docker exec --privileged -u 0)" >&2
  exit 1
fi

# Package databases may list a file with or without the /usr prefix.
sort -u "$tmp" | while read -r f; do
  [ -f "$f" ] || continue
  echo "$f"
  case $f in /usr/*) echo "${f#/usr}" ;; *) echo "/usr$f" ;; esac
done > "$tmp.all"

if command -v dpkg >/dev/null; then
  xargs -r dpkg -S < "$tmp.all" 2>/dev/null | grep -v '^diversion' | sed 's|: /.*||' | tr ',' '\n' | sed 's/^ *//; s/:.*//'
elif command -v rpm >/dev/null; then
  xargs -r rpm -qf --qf '%{NAME}\n' < "$tmp.all" 2>/dev/null | grep -v ' '
elif command -v apk >/dev/null; then
  while read -r f; do apk info -W "$f" 2>/dev/null; done < "$tmp.all" | sed -n 's/.* is owned by //p' | sed 's/-[0-9][^-]*-r[0-9]*$//'
else
  echo "no dpkg, rpm or apk here" >&2; exit 1
fi | sort -u
