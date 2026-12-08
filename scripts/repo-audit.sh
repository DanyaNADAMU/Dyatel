#!/bin/sh
# Audit every project against the current agent-rules version.
#
# Why: "we will upgrade the other repositories when we get to them" is only
# safe if getting to them is detected mechanically. The marker lives in each
# repository's AGENTS.md front-matter; this script turns the marker into a
# list, and the list into an exit code.
#
# Front-matter is deliberately restricted to single-line `key: value` pairs
# between `---` fences so POSIX awk can parse it without a YAML library.
#
# Usage:
#   repo-audit.sh [--root DIR] [--current N] [--stale] [--check] [--json]
#                 [--worktrees [--worktrees-root DIR]]
#
# --worktrees audits every registered tree: a primary that is off main or dirty,
# a tree outside the host mount, a tree without a bound task, and a clean tree
# whose branch is merged (removable with `wt gc`). Counting defects in a
# subshell does not work, so they are appended to a file and counted once.
#
# Exit: 0 ok, 1 defects under --check, 2 usage error.
set -eu

ROOT="/Projects"
CURRENT=2
STALE_ONLY=0
CHECK=0
JSON=0
WORKTREES=0
WORKTREES_ROOT_OVERRIDE=""

while [ $# -gt 0 ]; do
    case "$1" in
        --root) ROOT="$2"; shift 2 ;;
        --current) CURRENT="$2"; shift 2 ;;
        --stale) STALE_ONLY=1; shift ;;
        --check) CHECK=1; shift ;;
        --json) JSON=1; shift ;;
        --worktrees) WORKTREES=1; shift ;;
        --worktrees-root) WORKTREES_ROOT_OVERRIDE="$2"; shift 2 ;;
        -h|--help) sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "repo-audit: unknown argument: $1" >&2; exit 2 ;;
    esac
done

[ -d "$ROOT" ] || { echo "repo-audit: no such directory: $ROOT" >&2; exit 2; }
ROOT=$(cd "$ROOT" && pwd)

TAB=$(printf '\t')
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
ROWS="$TMP/rows"
: > "$ROWS"

# read_fm <file> <key> -> value or empty. Strict: stops at the second `---`,
# ignores indented or multiline values, so a malformed file is visible instead
# of silently mis-parsed.
read_fm() {
    file=$1
    key=$2
    awk -v key="$key" '
        NR == 1 && $0 != "---" { exit }
        NR == 1 { inside = 1; next }
        inside && $0 == "---" { exit }
        inside && index($0, key ":") == 1 {
            value = substr($0, length(key) + 2)
            sub(/^[ \t]+/, "", value)
            sub(/[ \t]+$/, "", value)
            print value
            exit
        }
    ' "$file"
}

has_multiline_fm() {
    # A continuation line (indented, no `key:` prefix) inside the fence means
    # the file uses YAML we cannot parse. Report it rather than guess.
    # Exit 0 = multiline detected, 1 = single-line front-matter.
    awk '
        NR == 1 { if ($0 != "---") { done = 1 } else { inside = 1 }; next }
        inside && !done && $0 == "---" { done = 1; next }
        inside && !done && /^[ \t]+[^ \t]/ { bad = 1 }
        END { exit (bad ? 0 : 1) }
    ' "$1"
}

# shellcheck disable=SC2016
for dir in "$ROOT"/*/; do
    name=$(basename "$dir")
    case "$name" in
        .*) continue ;;
    esac
    # A linked worktree (`.git` is a file) is part of the repository that owns
    # it: iterating it would report the same trees twice and count the checkout
    # as a repository of its own.
    [ -d "${dir}.git" ] || continue

    rules="$dir/AGENTS.md"
    if [ ! -f "$rules" ]; then
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
            "$name" "-" "-" "0" "0" "no" "no" "no" "unversioned" "no rules file" >> "$ROWS"
        continue
    fi

    ruleset=$(read_fm "$rules" ruleset)
    class=$(read_fm "$rules" class)
    staging=$(read_fm "$rules" staging)
    production=$(read_fm "$rules" production)
    lines=$(wc -l < "$rules" | tr -d ' ')
    adrs=$(find "$dir/docs/adr" -maxdepth 1 -type f -name '[0-9]*.md' 2>/dev/null | wc -l | tr -d ' ')
    index=no
    [ -f "$dir/docs/adr/INDEX.md" ] && index=yes
    hooks=no
    [ -x "$dir/.githooks/pre-commit" ] && hooks=yes
    # OpenTimestamps is mandatory; the scheduler is the cron in this file.
    ots=no
    [ -f "$dir/.github/workflows/ots-cron.yml" ] && ots=yes

    malformed=no
    if has_multiline_fm "$rules"; then
        malformed=yes
    fi

    state=ok
    note=""
    if [ "$ruleset" = frozen ]; then
        # Frozen means deliberately out of scope: shape inside is not policed.
        state=frozen
    elif [ "$malformed" = yes ]; then
        state=malformed
        note="multiline front-matter"
    elif [ -z "$ruleset" ]; then
        state=unversioned
        note="no ruleset marker"
    elif [ "$ruleset" -lt "$CURRENT" ] 2>/dev/null; then
        state=stale
        note="ruleset $ruleset < $CURRENT"
    fi

    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$name" "${ruleset:--}" "${class:--}:${staging:--}/${production:--}" \
        "$lines" "$adrs" "$index" "$hooks" "$ots" "$state" "$note" >> "$ROWS"
done

# --- output -----------------------------------------------------------------

if [ "$JSON" -eq 1 ]; then
    printf '{\n  "current": %s,\n  "repos": [\n' "$CURRENT"
    first=1
    while IFS="$TAB" read -r name ruleset env lines adrs index hooks ots state note; do
        [ "$first" -eq 1 ] || printf ',\n'
        first=0
        printf '    {"repo":"%s","ruleset":"%s","env":"%s","lines":%s,"adrs":%s,"index":"%s","hooks":"%s","ots":"%s","state":"%s"}' \
            "$name" "$ruleset" "$env" "$lines" "$adrs" "$index" "$hooks" "$ots" "$state"
    done < "$ROWS"
    printf '\n  ]\n}\n'
else
    printf '%-12s %-7s %-22s %6s %5s %5s %5s %4s  %s\n' \
        REPO RULESET ENV LINES ADRS INDEX HOOKS OTS STATE
    while IFS="$TAB" read -r name ruleset env lines adrs index hooks ots state note; do
        if [ "$STALE_ONLY" -eq 1 ]; then
            case "$state" in
                stale|unversioned|malformed) ;;
                *) continue ;;
            esac
        fi
        suffix=""
        [ -n "$note" ] && suffix=" ($note)"
        printf '%-12s %-7s %-22s %6s %5s %5s %5s %4s  %s%s\n' \
            "$name" "$ruleset" "$env" "$lines" "$adrs" "$index" "$hooks" "$ots" "$state" "$suffix"
    done < "$ROWS"
fi

STALE_COUNT=$(awk -F'\t' '$9 == "stale" || $9 == "unversioned" || $9 == "malformed"' "$ROWS" | wc -l | tr -d ' ')
# OTS is mandatory but a missing scheduler is reported, not failed here: this
# audit answers "is the repository current", and the cron belongs to it.
OTS_MISSING=$(awk -F'\t' '$8 == "no" && $9 != "frozen" && $2 != "-"' "$ROWS" | wc -l | tr -d ' ')

# --- worktree audit (--worktrees) -------------------------------------------
#
# A tree that outlives its task is how the next session inherits somebody's
# unfinished branch; a tree outside the host mount is how work dies with a
# container. Both are visible here so `wt gc` is a decision, not a surprise.

WORKTREE_DEFECTS=0
if [ "$WORKTREES" -eq 1 ]; then
    WR_ROOT=${WORKTREES_ROOT_OVERRIDE:-$ROOT/.worktrees}
    WT_ROWS="$TMP/wt_rows"
    : > "$WT_ROWS"

    printf '\n%-46s %-34s %-16s %s\n' TREE BRANCH TASKS STATE
    for dir in "$ROOT"/*/; do
        [ -d "${dir}.git" ] || continue
        git -C "$dir" worktree list --porcelain 2>/dev/null \
            | awk '/^worktree /{t=$2} /^branch /{sub("refs/heads/","",$2); print t"\t"$2} /^detached/{print t"\t(detached)"}' \
            | while IFS="$TAB" read -r tree branch; do
                tgd=$(git -C "$tree" rev-parse --absolute-git-dir 2>/dev/null) || continue
                tasks=""
                if [ -s "$tgd/tracker-task" ]; then
                    tasks=$(tr '\n' ',' < "$tgd/tracker-task" | sed 's/,$//')
                fi
                dirty=$(git -C "$tree" status --porcelain 2>/dev/null | grep -vc '^?? \.agent\.lock$' || true)
                state=ok
                abs_tree=$(cd "$tree" 2>/dev/null && pwd -P || echo "$tree")
                abs_repo=$(cd "$dir" && pwd -P)
                if [ "$abs_tree" = "$abs_repo" ]; then
                    [ "$branch" = main ] || state="primary-off-main"
                    if [ "$state" = ok ] && [ "$dirty" -ne 0 ]; then state="primary-dirty"; fi
                else
                    case "$abs_tree" in
                        "$WR_ROOT"/*) ;;
                        *) state="outside-host-mount" ;;
                    esac
                    if [ "$state" = ok ] && [ -z "$tasks" ]; then state="unbound"; fi
                    if [ "$state" = ok ]; then
                        merged=0
                        git -C "$tree" merge-base --is-ancestor HEAD origin/main 2>/dev/null && merged=1
                        if [ "$merged" -eq 1 ]; then
                            [ "$dirty" -eq 0 ] && state="removable" || state="merged-dirty"
                        fi
                    fi
                fi
                printf '%-46s %-34s %-16s %s\n' "$tree" "$branch" "${tasks:--}" "$state"
                case "$state" in
                    ok|removable) ;;
                    *) printf '%s\n' "$state" >> "$WT_ROWS" ;;
                esac
            done
    done

    WORKTREE_DEFECTS=$(wc -l < "$WT_ROWS" | tr -d ' ')
    disk=$(df -Pk "$ROOT" 2>/dev/null | awk 'NR==2 {print $5" used, "$4" KiB free"}')
    printf '\nworktrees: %s defect(s); %s\n' "$WORKTREE_DEFECTS" "${disk:-unknown}"
fi

if [ "$OTS_MISSING" -gt 0 ] && [ "$JSON" -ne 1 ]; then
    printf '\nrepo-audit: %s active repositories without .github/workflows/ots-cron.yml\n' \
        "$OTS_MISSING" >&2
fi

if [ "$CHECK" -eq 1 ] && { [ "$STALE_COUNT" -gt 0 ] || [ "$WORKTREE_DEFECTS" -gt 0 ]; }; then
    if [ "$JSON" -ne 1 ]; then
        [ "$STALE_COUNT" -eq 0 ] || printf '\nrepo-audit: %s repositories below ruleset %s and not frozen\n' \
            "$STALE_COUNT" "$CURRENT" >&2
        [ "$WORKTREE_DEFECTS" -eq 0 ] || printf 'repo-audit: %s worktree defect(s)\n' "$WORKTREE_DEFECTS" >&2
    fi
    exit 1
fi

exit 0