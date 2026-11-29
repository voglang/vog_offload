# Embedded after the managed launcher paths.
set -euo pipefail
umask 077

fail() {
    printf 'Claude broker: %s\n' "$*" >&2
    exit 1
}

managed_path=/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin
nono=$install_dir/nono
profile=$install_dir/claude-profile.json
token=$install_dir/claude-token

cd -- "$home"
export PATH=$managed_path LC_ALL=C
hash -r
[ ! -L "$supervisor" ] && [ -d "$supervisor" ] && [ -O "$supervisor" ] &&
    [ "$(/usr/bin/stat -f %Lp "$supervisor")" = 700 ] ||
    fail 'unsafe supervisor state directory'

if [ "$#" -eq 1 ] && [ "$1" = --check ]; then
    claude=$(type -P claude) || fail 'install the Claude CLI in a standard Homebrew location'
    [ -f "$claude" ] && [ -x "$claude" ] || fail 'the managed Claude CLI is not executable'
    /usr/bin/env -i HOME="$home" PATH="$managed_path" LC_ALL=C \
        "$nono" profile validate "$profile" >/dev/null 2>&1 ||
        fail 'the installed nono cannot validate the Claude broker profile'
    exit 0
fi

[ "$#" -ge 2 ] || fail 'expected a job workspace and command'
workspace=$1
shift
id=${workspace##*/}
[[ "$id" =~ ^[a-f0-9]{32}$ && "$workspace" = "$state/workspaces/$id" ]] &&
    [ "$(cd -- "$workspace" && pwd -P)" = "$workspace" ] ||
    fail 'expected a physical workspace under the managed state directory'

# Check the broker handoff before entering the workspace or executing the job.
# Only the substitute token and validated route cross into the job environment.
exec /usr/bin/env -i HOME="$supervisor" TMPDIR="$supervisor" PATH="$managed_path" LC_ALL=C \
    XDG_CONFIG_HOME="$supervisor/config" XDG_DATA_HOME="$supervisor/data" \
    XDG_CACHE_HOME="$supervisor/cache" XDG_STATE_HOME="$supervisor/state" \
    "$nono" run --silent --no-diagnostics --no-audit --no-rollback --strict-broker-path \
    --profile "$profile" --workdir "$workspace" --allow "$workspace" -- \
    /bin/bash --noprofile --norc -p -ec '
        fail() { printf "Claude broker: %s\n" "$*" >&2; exit 1; }
        token=$1 supervisor=$2 workspace=$3 managed_path=$4
        shift 4
        if { : <"$token"; } 2>/dev/null; then fail "credential file is readable in the job"; fi
        if { : <"$supervisor"; } 2>/dev/null; then fail "supervisor state is readable in the job"; fi
        phantom=${CLAUDE_CODE_OAUTH_TOKEN-}
        nonce=${NONO_PROXY_TOKEN-}
        base=${VOFF_CLAUDE_BASE_URL-}
        [[ "$nonce" =~ ^[a-f0-9]{64}$ && "$phantom" = "sk-ant-oat01-$nonce" ]] ||
            fail "expected a substitute credential"
        [[ "$base" =~ ^http://(127\.0\.0\.1|localhost|\[::1\]):([0-9]{1,5})/voff_claude/?$ ]] ||
            fail "expected a loopback messages route"
        port=${BASH_REMATCH[2]}
        ((10#$port > 0 && 10#$port <= 65535)) || fail "invalid loopback port"
        [ -z "${ANTHROPIC_API_KEY+x}${ANTHROPIC_AUTH_TOKEN+x}" ] || fail "unexpected Anthropic credential"
        cd -- "$workspace"
        exec /usr/bin/env -i PATH="$managed_path" LC_ALL=C HOME="$workspace" TMPDIR="$workspace" \
            CLAUDE_CONFIG_DIR="$workspace/.claude" CLAUDE_CODE_TMPDIR="$workspace" \
            CLAUDE_CODE_OAUTH_TOKEN="$phantom" ANTHROPIC_BASE_URL="$base" \
            CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=1 \
            DISABLE_AUTOUPDATER=1 "$@"
    ' voff-claude "$token" "$supervisor" "$workspace" "$managed_path" "$@"
