#!/bin/sh
# Generate docs/adr/INDEX.md and validate the ADR set.
#
# Why generated: the index is the only thing a reader scans before deciding
# whether to open a record. If it is maintained by hand it drifts on the first
# busy day, and a stale index is worse than none — it certifies decisions that
# no longer exist.
#
# Front-matter is restricted to single-line `key: value` pairs between `---`
# fences so this parses with awk alone (no YAML dependency).
#
# Usage:
#   adr-index.sh [--root DIR] [--check] [--quiet]
#
# Exit: 0 ok, 1 validation failure or stale index under --check, 2 usage.
set -eu

ROOT="."
CHECK=0
QUIET=0

while [ $# -gt 0 ]; do
    case "$1" in
        --root) ROOT="$2"; shift 2 ;;
        --check) CHECK=1; shift ;;
        --quiet) QUIET=1; shift ;;
        -h|--help) sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "adr-index: unknown argument: $1" >&2; exit 2 ;;
    esac
done

ROOT=$(cd "$ROOT" && pwd)
ADR_DIR="$ROOT/docs/adr"
[ -d "$ADR_DIR" ] || { [ "$QUIET" -eq 1 ] || echo "adr-index: no docs/adr in $ROOT"; exit 0; }

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

FAILED=0
fail() { FAILED=1; echo "adr-index: $*" >&2; }

read_fm() {
    awk -v key="$2" '
        NR == 1 && $0 != "---" { exit }
        NR == 1 { inside = 1; next }
        inside && $0 == "---" { exit }
        inside && index($0, key ":") == 1 {
            v = substr($0, length(key) + 2)
            sub(/^[ \t]+/, "", v); sub(/[ \t]+$/, "", v)
            # Unquote so the one-liners render as prose in the index rather
            # than carrying YAML punctuation into Markdown.
            sub(/^"/, "", v); sub(/"$/, "", v)
            print v; exit
        }
    ' "$1"
}

# A continuation line inside the fence means real YAML; refuse to guess.
multiline_fm() {
    awk '
        NR == 1 { if ($0 != "---") { done = 1 } else { inside = 1 }; next }
        inside && !done && $0 == "---" { done = 1; next }
        inside && !done && /^[ \t]+[^ \t]/ { bad = 1 }
        END { exit (bad ? 0 : 1) }
    ' "$1"
}

resolve_id() {
    # Accept only the canonical ADR-NNNN form; the filename carries the
    # slug, so the number is the join key.
    case "$1" in
        ADR-[0-9][0-9][0-9][0-9]) ;;
        *) printf ''; return 0 ;;
    esac
    num=${1#ADR-}
    find "$ADR_DIR" -maxdepth 1 -type f -name "$num-*.md" 2>/dev/null | sort | head -n 1
}

supersedes_display() {
    case "$1" in ""|null) printf '–' ;; *) printf '%s' "$1" ;; esac
}

valid_status() {
    case "$1" in
        Proposed|Accepted|Superseded|Deprecated|Frozen) return 0 ;;
        *) return 1 ;;
    esac
}

ROWS="$TMP/rows"
: > "$ROWS"
count=0

for f in "$ADR_DIR"/[0-9][0-9][0-9][0-9]-*.md; do
    [ -f "$f" ] || continue
    count=$((count + 1))
    base=$(basename "$f")
    fileprefix=${base%%-*}

    if ! head -n 1 "$f" | grep -qx -- '---'; then
        fail "$base has no front-matter"
        continue
    fi
    if multiline_fm "$f"; then
        fail "$base uses multiline front-matter; keep single-line key: value pairs"
        continue
    fi

    id=$(read_fm "$f" id)
    title=$(read_fm "$f" title)
    status=$(read_fm "$f" status)
    date=$(read_fm "$f" date)
    decision=$(read_fm "$f" decision)
    rejected=$(read_fm "$f" rejected)
    supersedes=$(read_fm "$f" supersedes)
    superseded_by=$(read_fm "$f" superseded_by)

    [ -n "$id" ] || { fail "$base has no id"; continue; }
    case "$id" in
        "ADR-$fileprefix") ;;
        *) fail "$base declares id '$id' but the filename says 'ADR-$fileprefix'" ;;
    esac
    [ -n "$title" ] || fail "$base has no title"
    [ -n "$decision" ] || fail "$base has no decision one-liner"
    [ -n "$rejected" ] || fail "$base has no rejected one-liner"
    valid_status "${status:-}" || fail "$base has invalid status '${status:-}'"
    case "$date" in
        [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]) ;;
        *) fail "$base has invalid date '${date:-}'" ;;
    esac

    if [ "${status:-}" = "Superseded" ]; then
        case "$superseded_by" in
            ""|null) fail "$base is Superseded but names no superseded_by" ;;
        esac
    fi
    if [ -n "${supersedes:-}" ] && [ "$supersedes" != "null" ]; then
        [ -n "$(resolve_id "$supersedes")" ] || fail "$base supersedes '$supersedes' which does not exist"
    fi
    if [ -n "${superseded_by:-}" ] && [ "$superseded_by" != "null" ]; then
        [ -n "$(resolve_id "$superseded_by")" ] || fail "$base names superseded_by '$superseded_by' which does not exist"
    fi

    # Pipes would break the table; escape them once here.
    esc() { printf '%s' "$1" | sed 's/|/\\|/g'; }
    printf '%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$id" "${status:-?}" "$(esc "${title:-}")" "$(esc "${decision:-}")" \
        "$(esc "${rejected:-}")" "$(supersedes_display "$supersedes")" >> "$ROWS"
done

if [ "$count" -eq 0 ]; then
    [ "$QUIET" -eq 1 ] || echo "adr-index: no ADR files yet, nothing to index"
    exit "$FAILED"
fi

# Duplicate ids: the same record number twice means one of them is invisible.
dups=$(cut -f1 "$ROWS" | sort | uniq -d || true)
if [ -n "$dups" ]; then
    printf '%s\n' "$dups" | while IFS= read -r d; do fail "duplicate id $d"; done
fi

# Supersede symmetry: A superseded_by B implies B.supersedes A.
while IFS="$(printf '\t')" read -r id _ _ _ _ _; do
    file=$(find "$ADR_DIR" -maxdepth 1 -type f -name "${id#ADR-}-*.md" 2>/dev/null | sort | head -n 1)
    [ -n "$file" ] || continue
    by=$(read_fm "$file" superseded_by)
    case "$by" in ""|null) continue ;; esac
    back=$(resolve_id "$by")
    if [ -n "$back" ]; then
        if [ "$(read_fm "$back" supersedes)" != "$id" ]; then
            fail "$(basename "$file") is superseded_by $by, but $by does not declare supersedes: $id"
        fi
    fi
done < "$ROWS"

INDEX="$ADR_DIR/INDEX.md"
{
    echo "# Architectural Decision Index"
    echo
    echo "<!-- Generated by scripts/adr-index.sh; do not edit by hand. -->"
    echo "<!-- Run \`scripts/adr-index.sh\` after adding or changing an ADR. -->"
    echo
    echo "| ID | Status | Title | Decision | Rejected | Supersedes |"
    echo "|---|---|---|---|---|---|"
    sort -t"$(printf '\t')" -k1,1 "$ROWS" | while IFS="$(printf '\t')" read -r id status title decision rejected supersedes; do
        printf '| %s | %s | %s | %s | %s | %s |\n' \
            "$id" "$status" "$title" "$decision" "$rejected" "$supersedes"
    done
} > "$TMP/INDEX.md"

if [ "$CHECK" -eq 1 ]; then
    if [ ! -f "$INDEX" ]; then
        fail "docs/adr/INDEX.md is missing (run scripts/adr-index.sh)"
    elif ! cmp -s "$TMP/INDEX.md" "$INDEX"; then
        fail "docs/adr/INDEX.md is stale (run scripts/adr-index.sh)"
        diff -u "$INDEX" "$TMP/INDEX.md" | sed -n '1,40p' >&2 || true
    fi
else
    cp "$TMP/INDEX.md" "$INDEX"
    [ "$QUIET" -eq 1 ] || echo "adr-index: wrote docs/adr/INDEX.md ($count record(s))"
fi

[ "$FAILED" -eq 0 ] || exit 1
exit 0