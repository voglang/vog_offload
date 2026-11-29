#!/bin/bash
# Called by an administrator-owned launcher with its pinned nono and profile.
set -eu
if [ "$#" -ne 3 ]; then
    echo "usage: lifecycle-nono /absolute/nono /absolute/profile /absolute/workspace" >&2
    exit 2
fi
for path do
    case "$path" in
        /*) ;;
        *) echo "absolute paths required" >&2; exit 2 ;;
    esac
done
nono=$1
profile=$2
workspace=$3
# Choose a concrete tool before isolation from the two installations admitted by
# the bundled profile. This fixed recipe needs no active Xcode selection.
make_tool=
for developer_dir in "/Library/Developer/CommandLineTools" "/Applications/Xcode.app/Contents/Developer"; do
    candidate=$developer_dir/usr/bin/make
    if [[ -f "$candidate" && -x "$candidate" && ! "$candidate" -ef /usr/bin/make ]]; then
        make_tool=$candidate
        break
    fi
done
if [[ -z "$make_tool" ]]; then
    echo 'lifecycle smoke requires a concrete make from Command Line Tools or /Applications/Xcode.app' >&2
    exit 1
fi
cd "$workspace"
exec "$nono" wrap --silent --no-diagnostics --profile "$profile" \
    --workdir "$workspace" --allow "$workspace" --block-net -- /bin/bash -ec '
        export LC_ALL=C TMPDIR="$PWD" DEVELOPER_DIR="$2"
        if [ "$(/bin/cat input.txt)" = beta ]; then
            remaining=120
            while [ ! -f release-beta ]; do
                [ "$remaining" -gt 0 ] || exit 75
                /bin/sleep 1
                remaining=$((remaining - 1))
            done
        fi
        /bin/cat > lifecycle.mk <<makefile
SHELL := /bin/bash
artifact.txt: input.txt
	/usr/bin/tr a-z A-Z < input.txt > artifact.txt
makefile
        # Apple make can discover MAKEFILEPATH by running xcode-select.
        exec "$1" -rR MAKEFILEPATH= -f lifecycle.mk artifact.txt
    ' lifecycle-nono "$make_tool" "$developer_dir"
