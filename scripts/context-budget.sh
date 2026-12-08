#!/bin/sh
# Measure and enforce context budgets for agent rules, skills and procedures.
#
# Why: always-on rules are paid for on every request, and the failure mode is
# never one big jump but slow accumulation. A budget that is only documented
# erodes; a budget that fails a commit does not.
#
# Budgets (lines / bytes):
#   delivery file (AGENTS.<env>.md)  L0 <= 50, env <= 55, total <= 110 / 11 KiB
#   project rules (AGENTS.md)        <= 80 / 12 KiB
#   skill (skills/<id>/SKILL.md)     <= 150
#   procedure (docs/procedures/*.md) <= 200  (warning only)
#
# Delivery files must carry an `<!-- env -->` marker line: everything above is
# the universal L0 block, everything below is the environment block. Without
# the marker the whole file is treated as L0, which normally fails the budget.
#
# Usage:
#   context-budget.sh [--root DIR] [--check] [--json]
#
# Exit: 0 ok (warnings allowed), 1 budget violation under --check,
#       2 usage or environment error.
set -eu

ROOT="."
CHECK=0
JSON=0

while [ $# -gt 0 ]; do
    case "$1" in
        --root) ROOT="$2"; shift 2 ;;
        --check) CHECK=1; shift ;;
        --json) JSON=1; shift ;;
        -h|--help) sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "context-budget: unknown argument: $1" >&2; exit 2 ;;
    esac
done

[ -d "$ROOT" ] || { echo "context-budget: no such directory: $ROOT" >&2; exit 2; }
ROOT=$(cd "$ROOT" && pwd)

L0_MAX_LINES=50
ENV_MAX_LINES=55
DELIVERY_MAX_LINES=110
DELIVERY_MAX_BYTES=11264
RULES_MAX_LINES=80
RULES_MAX_BYTES=12288
SKILL_MAX_LINES=150
PROCEDURE_MAX_LINES=200

TAB=$(printf '\t')
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

FAILED=0
ITEMS="$TMP/items"
: > "$ITEMS"

# Tokens are estimated at 4 characters per token; English prose lands close to
# this, Russian is denser. It is a ranking device, not a billing figure.
tokens() {
    chars=$1
    echo $(( (chars + 3) / 4 ))
}

emit() {
    # emit <class> <path> <lines> <bytes> <status> <detail>
    printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" "$5" "$6" >> "$ITEMS"
    if [ "$5" = "fail" ]; then FAILED=1; fi
}

verdict() {
    # verdict <value> <limit> -> ok|fail
    if [ "$1" -gt "$2" ]; then echo fail; else echo ok; fi
}

check_delivery() {
    file=$1
    rel=${file#"$ROOT"/}
    lines=$(wc -l < "$file" | tr -d ' ')
    bytes=$(wc -c < "$file" | tr -d ' ')
    marker=$(grep -n '^<!-- env -->$' "$file" | head -n 1 | cut -d: -f1 || true)

    if [ -z "$marker" ]; then
        emit delivery "$rel" "$lines" "$bytes" fail \
            "missing <!-- env --> marker; whole file counted as L0"
        return
    fi

    l0=$((marker - 1))
    env=$((lines - marker))
    status=ok
    detail="L0=$l0 env=$env"
    if [ "$l0" -gt "$L0_MAX_LINES" ]; then
        status=fail
        detail="$detail (L0 over $L0_MAX_LINES)"
    fi
    if [ "$env" -gt "$ENV_MAX_LINES" ]; then
        status=fail
        detail="$detail (env over $ENV_MAX_LINES)"
    fi
    if [ "$lines" -gt "$DELIVERY_MAX_LINES" ] || [ "$bytes" -gt "$DELIVERY_MAX_BYTES" ]; then
        status=fail
        detail="$detail (total over budget)"
    fi
    emit delivery "$rel" "$lines" "$bytes" "$status" "$detail"
}

check_rules() {
    file=$1
    rel=${file#"$ROOT"/}
    lines=$(wc -l < "$file" | tr -d ' ')
    bytes=$(wc -c < "$file" | tr -d ' ')
    status=ok
    detail="--"
    if [ "$lines" -gt "$RULES_MAX_LINES" ] || [ "$bytes" -gt "$RULES_MAX_BYTES" ]; then
        status=fail
        detail="over ${RULES_MAX_LINES} lines / 12 KiB"
    fi
    emit rules "$rel" "$lines" "$bytes" "$status" "$detail"
}

check_skill() {
    file=$1
    rel=${file#"$ROOT"/}
    lines=$(wc -l < "$file" | tr -d ' ')
    bytes=$(wc -c < "$file" | tr -d ' ')
    status=$(verdict "$lines" "$SKILL_MAX_LINES")
    detail="--"
    [ "$status" = fail ] && detail="over ${SKILL_MAX_LINES} lines"
    emit skill "$rel" "$lines" "$bytes" "$status" "$detail"
}

check_procedure() {
    file=$1
    rel=${file#"$ROOT"/}
    lines=$(wc -l < "$file" | tr -d ' ')
    bytes=$(wc -c < "$file" | tr -d ' ')
    status=ok
    detail="--"
    if [ "$lines" -gt "$PROCEDURE_MAX_LINES" ]; then
        status=warn
        detail="over ${PROCEDURE_MAX_LINES} lines (warning)"
    fi
    emit procedure "$rel" "$lines" "$bytes" "$status" "$detail"
}

# --- collection -------------------------------------------------------------

for f in "$ROOT"/AGENTS.*.md; do
    [ -f "$f" ] || continue
    case "$(basename "$f")" in
        AGENTS.md) continue ;;
    esac
    check_delivery "$f"
done

[ -f "$ROOT/AGENTS.md" ] && check_rules "$ROOT/AGENTS.md"

for f in "$ROOT"/skills/*/SKILL.md; do
    [ -f "$f" ] || continue
    check_skill "$f"
done

for f in "$ROOT"/docs/procedures/*.md; do
    [ -f "$f" ] || continue
    check_procedure "$f"
done

# --- duplicate norm detection (D8, warning only) ----------------------------

# A norm that lives in both an always-on file and a skill will drift. Compare
# long lines, normalised, and report overlap without failing the build.
: > "$TMP/rules.lines"
: > "$TMP/skill.lines"

for f in "$ROOT"/AGENTS.*.md "$ROOT/AGENTS.md"; do
    [ -f "$f" ] || continue
    awk 'NF >= 8 { $1=$1; print tolower($0) }' "$f" >> "$TMP/rules.lines" 2>/dev/null || true
done
for f in "$ROOT"/skills/*/SKILL.md; do
    [ -f "$f" ] || continue
    awk 'NF >= 8 { $1=$1; print tolower($0) }' "$f" >> "$TMP/skill.lines" 2>/dev/null || true
done

DUPLICATES=0
if [ -s "$TMP/rules.lines" ] && [ -s "$TMP/skill.lines" ]; then
    sort -u "$TMP/rules.lines" > "$TMP/rules.sorted"
    sort -u "$TMP/skill.lines" > "$TMP/skill.sorted"
    comm -12 "$TMP/rules.sorted" "$TMP/skill.sorted" > "$TMP/dup"
    DUPLICATES=$(wc -l < "$TMP/dup" | tr -d ' ')
fi

# --- output -----------------------------------------------------------------

estimate_total() {
    # A session loads exactly one delivery file and one project rules file, so
    # the worst case is the largest of each class, not the sum of all files.
    awk -F'\t' '
        $1 == "delivery" && $4 > d { d = $4 }
        $1 == "rules"    && $4 > r { r = $4 }
        END { printf "%d", (d + r + 3) / 4 }
    ' "$ITEMS"
}

if [ "$JSON" -eq 1 ]; then
    printf '{\n  "files": [\n'
    first=1
    while IFS="$TAB" read -r class path lines bytes status detail; do
        [ "$first" -eq 1 ] || printf ',\n'
        first=0
        # shellcheck disable=SC2016
        printf '    {"path":"%s","class":"%s","lines":%s,"bytes":%s,"tokens":%s,"status":"%s","detail":"%s"}' \
            "$path" "$class" "$lines" "$bytes" "$(tokens "$bytes")" "$status" "$detail"
    done < "$ITEMS"
    printf '\n  ],\n  "duplicates": %s,\n  "failed": %s\n}\n' "$DUPLICATES" "$FAILED"
else
    printf '%-11s %-46s %6s %8s %7s  %s\n' CLASS FILE LINES BYTES TOKENS STATUS
    while IFS="$TAB" read -r class path lines bytes status detail; do
        printf '%-11s %-46s %6s %8s %7s  %s%s\n' \
            "$class" "$path" "$lines" "$bytes" "$(tokens "$bytes")" "$status" \
            "$([ "$status" = ok ] && echo '' || echo " ($detail)")"
    done < "$ITEMS"
    printf '\nestimated always-on cost: %s tokens\n' "$(estimate_total)"
    if [ "$DUPLICATES" -gt 0 ]; then
        printf 'warning: %s line(s) appear in both rules and a skill (D8 one-home rule):\n' "$DUPLICATES"
        head -n 5 "$TMP/dup" | sed 's/^/  - /'
    fi
fi

if [ "$CHECK" -eq 1 ] && [ "$FAILED" -eq 1 ]; then
    [ "$JSON" -eq 1 ] || echo "context-budget: FAILED (see rows above)" >&2
    exit 1
fi

exit 0