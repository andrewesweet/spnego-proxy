#!/bin/sh
set -u
here=$(cd "$(dirname "$0")" && pwd -P)

sc=${STATECHART:-$(command -v statechart 2>/dev/null)}
if [ ! -x "$sc" ]; then
  echo "run-model.sh: statechart unavailable; set STATECHART to an executable path or put statechart on PATH." >&2
  exit 2
fi

arg=${1:-all}
out=${2:-${TMPDIR:-/tmp}/spnego-formal-runs/$(date -u +%Y%m%dT%H%M%SZ)}
if ! mkdir -p "$out"; then
  echo "run-model.sh: cannot create the output directory $out." >&2
  exit 2
fi
set --
for d in "$here"/m*/; do
  [ -d "$d" ] || continue
  if [ "$arg" = all ] || [ "$arg" = "$(basename "$d")" ]; then
    set -- "$@" "$d"
  fi
done
if [ "$#" -eq 0 ]; then
  echo "run-model.sh: no model folder named $arg; use all or an exact model folder name." >&2
  echo "Usage: formal/run-model.sh [MODEL|all] [OUT_ROOT]" >&2
  for d in "$here"/m*/; do
    [ -d "$d" ] && echo "  $(basename "$d")" >&2
  done
  exit 2
fi

expected=$here/expected.txt
records=$(grep -v '^[[:space:]]*#' "$expected" | awk 'NF {print $1}')
dups=$(printf '%s\n' "$records" | sort | uniq -d)
if [ -n "$dups" ]; then
  echo "run-model.sh: expected.txt records a config twice:" >&2
  printf '  %s\n' "$dups" >&2
  exit 1
fi

rc=0
seen=
for dir in "$@"; do
  model=$(basename "$dir")
  spec=
  for f in "$dir"/*.tla; do
    [ -f "$f" ] && spec=$f && break
  done
  echo "$model"
  for cfg in "$dir"/*.cfg; do
    name=$(basename "$cfg" .cfg)
    seen="$seen $model/$name"
    set -- "$spec" --config "$cfg"
    [ -f "$dir/view.mjs" ] && set -- "$@" --view "$dir/view.mjs"
    "$sc" "$@" --out "$out/$name" >"$out/$name.log" 2>&1
    code=$?
    case $code in
      0|1) ;;
      *)
        echo "  $name: statechart error (exit $code), see $out/$name.log"
        [ $rc -lt 2 ] && rc=2
        continue
        ;;
    esac
    if [ ! -s "$out/$name/report.md" ] ||
      ! grep -qE '^## (Rules that hold|Rules not checked|.+ breaks)$' "$out/$name.log"; then
      echo "  $name: no verdict in $out/$name.log (missing or empty report.md); treating as a checker error"
      [ $rc -lt 2 ] && rc=2
      continue
    fi
    breaks=$(sed -n 's/^## \(.*\) breaks$/\1/p' "$out/$name.log" | sort | paste -sd, -)
    unchecked=$(awk '/^## Rules not checked$/{getline; gsub(/[[:space:]]/, ""); print; exit}' \
      "$out/$name.log" | tr ',' '\n' | sort | paste -sd, -)
    [ -z "$breaks" ] && breaks=-
    [ -z "$unchecked" ] && unchecked=-
    actual="breaks=$breaks unchecked=$unchecked"
    want=$(grep "^$model/$name " "$expected" | head -n 1 | cut -d' ' -f2-)
    if [ -z "$want" ]; then
      echo "  $name: no line in expected.txt, actual $actual"
      [ $rc -eq 0 ] && rc=1
    elif [ "$actual" = "$want" ]; then
      echo "  $name: ok, $actual"
    else
      echo "  $name: MISMATCH"
      echo "    expected $want"
      echo "    actual   $actual"
      [ $rc -eq 0 ] && rc=1
    fi
  done
done

for key in $records; do
  model=${key%%/*}
  if [ "$arg" != all ] && [ "$model" != "$arg" ]; then
    continue
  fi
  case " $seen " in
    *" $key "*) ;;
    *)
      echo "run-model.sh: expected.txt records $key, which no config produced." >&2
      [ $rc -eq 0 ] && rc=1
      ;;
  esac
done

echo "outputs: $out"
exit $rc
