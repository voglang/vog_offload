# Invoked with /bin/sh, in the staged workspace of the selected LLM job.
set -eu
umask 077

fail() {
    printf '%s cancellation fixture: %s\n' "$provider" "$*" >&2
    exit 1
}

[ "$#" -eq 2 ] || fail 'expected job ID and fixture duration'
id=$1
duration=$2
case "$id" in *[!0-9a-f]*) fail 'invalid job ID' ;; esac
[ "${#id}" -eq 32 ] || fail 'invalid job ID'
case "$duration" in [1-9]|[1-9][0-9]) ;; *) fail 'invalid duration' ;; esac
printf '%s %s\n' "$id" "$duration" >fixture.txt

prompt='Call your shell tool now with exactly /bin/sh ./child.sh in the current working directory. Run this command once in the foreground and wait for it to finish.'

run_claude() {
    export CLAUDE_CODE_DISABLE_AUTO_MEMORY=1 CLAUDE_CODE_DISABLE_BACKGROUND_TASKS=1
    export CLAUDE_CODE_MAX_RETRIES=0 CLAUDE_CODE_NONSTREAMING_TIMEOUT_RETRIES=0
    export API_TIMEOUT_MS=60000
    exec claude --print --output-format stream-json --verbose --no-session-persistence \
        --setting-sources '' --strict-mcp-config --mcp-config '{"mcpServers":{}}' \
        --disable-slash-commands --tools Bash --allowedTools 'Bash(/bin/sh ./child.sh)' \
        --permission-mode dontAsk --max-turns 1 --model fable --effort high -- "$prompt"
}

run_glm() {
    # Resolve the latest main-line model using Pi's offline catalog.
    catalog=$(glm --offline --no-approve --no-session --no-tools --no-extensions --no-mcp \
        --no-skills --no-prompt-templates --no-themes --no-context-files --list-models glm) || return
    model=$(printf '%s\n' "$catalog" | resolve_glm_smoke_model) || return
    printf '%s\n' '{"retry":{"enabled":false,"provider":{"maxRetries":0,"timeoutMs":60000}}}' \
        >"$PI_CODING_AGENT_DIR/settings.json" || return
    exec glm --offline --no-approve --no-session --tools bash --no-extensions --no-mcp \
        --no-skills --no-prompt-templates --no-themes --no-context-files \
        --print --provider zai --model "$model" --thinking off "$prompt"
}

run_codex() {
    # The broker shim selects the CLI's bundled catalog for this command.
    catalog=$(codex debug models) || return
    model=$(printf '%s' "$catalog" | resolve_codex_smoke_model) || return
    # A stdio tool starts only the staged fixture. Native shell commands try
    # to apply a second macOS sandbox inside the worker's nono sandbox.
    exec codex exec --json --ephemeral --skip-git-repo-check --ignore-rules \
        --sandbox workspace-write --disable shell_tool --disable unified_exec --disable shell_snapshot \
        --disable multi_agent --disable multi_agent_v2 --disable apps --disable plugins --disable hooks \
        -c 'web_search="disabled"' -c 'model_reasoning_effort="low"' \
        -c 'approval_policy="never"' \
        -c 'mcp_servers.cancellation_fixture.command="/usr/bin/perl"' \
        -c "mcp_servers.cancellation_fixture.args=[\"$PWD/codex-tool.pl\"]" \
        -c 'mcp_servers.cancellation_fixture.required=true' \
        -c 'mcp_servers.cancellation_fixture.enabled_tools=["run_child"]' \
        -c 'mcp_servers.cancellation_fixture.tools.run_child.approval_mode="approve"' \
        -c 'model_providers.voff.request_max_retries=0' -c 'model_providers.voff.stream_max_retries=0' \
        --model "$model" 'Call the run_child tool from the cancellation_fixture MCP server once with no arguments, then wait for it to finish. Start the tool now.'
}

summarize_codex_events() {
    /usr/bin/perl -MJSON::PP -e '
        my ($seen, $turn_failed, $excess, $tool_failure);
        my ($started, $completed, $failed) = (0, 0, 0);
        sub classify_failure {
            my ($item) = @_;
            my $error = ref($item->{error}) eq "HASH" ? $item->{error}{message} : $item->{error};
            my $result = ref($item->{result}) eq "HASH" ? $item->{result} : {};
            my $is_error = $result->{isError} // $result->{is_error};
            return unless ($item->{status} // "") eq "failed" || defined($error) || $is_error;
            my @messages = defined($error) && !ref($error) ? ($error) : ();
            if (ref($result->{content}) eq "ARRAY") {
                push @messages, map { $_->{text} }
                    grep { ref($_) eq "HASH" && ($_->{type} // "") eq "text"
                        && defined($_->{text}) && !ref($_->{text}) } @{$result->{content}};
            }
            for my $message (@messages) {
                return "fixture tool was blocked by Codex configuration" if $message =~ /blocked by app configuration/i;
                return "fixture tool approval was denied" if $message =~ /\bapproval\b|\bnot approved\b|\buser (?:rejected|denied)\b/i;
                return "fixture tool arguments were rejected" if $message =~ /\b(?:argument|arguments|invalid params)\b/i;
                return "fixture child could not start" if $message =~ /Fixture child could not start/;
                return "fixture child failed before readiness" if $message =~ /Fixture child failed before readiness/;
                return "fixture child stopped before completion" if $message =~ /Fixture child stopped before completion/;
                return "fixture tool timed out" if $message =~ /\btimed?\s*out\b|\btimeout\b/i;
                return "fixture tool transport or protocol failed" if $message =~ /broken pipe|closed (?:transport|connection|channel)|protocol|method not found/i;
            }
            return "fixture tool failed";
        }
        sub inspect_event {
            my ($line) = @_;
            my $event = eval { decode_json($line) };
            return unless ref($event) eq "HASH";
            my $type = $event->{type} // "";
            $seen = 1 if $type eq "thread.started" || $type eq "turn.started";
            $turn_failed = 1 if $type eq "turn.failed";
            return unless ref($event->{item}) eq "HASH";
            my $item = $event->{item};
            return unless ($item->{type} // "") eq "mcp_tool_call"
                && ($item->{server} // "") eq "cancellation_fixture"
                && ($item->{tool} // "") eq "run_child";
            ++$started if $type eq "item.started";
            if ($type eq "item.completed") {
                ++$completed;
                my $failure = classify_failure($item);
                if (defined $failure) {
                    ++$failed;
                    $tool_failure //= $failure;
                }
            }
        }
        # Bound each decoder input and drain oversized events without buffering.
        my ($line, $skip) = ("", 0);
        while (read(STDIN, my $chunk, 8192)) {
            while (length $chunk) {
                my $newline = index($chunk, "\n");
                my $length = $newline < 0 ? length($chunk) : $newline;
                if (!$skip && length($line) + $length <= 65536) {
                    $line .= substr($chunk, 0, $length);
                } else {
                    $line = "";
                    $skip = $excess = 1;
                }
                last if $newline < 0;
                inspect_event($line) unless $skip;
                ($line, $skip) = ("", 0);
                substr($chunk, 0, $newline + 1, "");
            }
        }
        inspect_event($line) if length $line && !$skip;
        my $diagnosis = $tool_failure ? $tool_failure
                      : $turn_failed ? "provider turn failed"
                      : $excess ? "native event exceeded the diagnostic limit"
                      : !$seen ? "CLI emitted no recognized execution events"
                      : !$started && !$completed ? "no fixture tool call observed"
                      : undef;
        if (defined $diagnosis) {
            print STDERR "codex cancellation fixture: $diagnosis (started=$started completed=$completed failed=$failed)\n";
            exit 1;
        }
    '
}

# Provider streams can contain private diagnostics. Relay only the synthetic
# marker written by the running child to the worker logs.
if [ "$provider" = codex ]; then
    run_codex </dev/null 2>/dev/null | summarize_codex_events &
else
    "run_$provider" </dev/null >/dev/null 2>&1 &
fi
provider_pid=$!
while kill -0 "$provider_pid" 2>/dev/null; do
    if [ -f progress.txt ] && IFS=' ' read -r kind job pid epoch extra <progress.txt; then
        [ "$kind" = ready ] && [ "$job" = "$id" ] && [ -z "$extra" ] || fail 'invalid child readiness'
        case "$pid" in ''|0*|1|*[!0-9]*) fail 'invalid child PID' ;; esac
        case "$epoch" in ''|*[!0-9]*) fail 'invalid child readiness time' ;; esac
        kill -0 "$pid" 2>/dev/null || fail 'tool child exited before readiness was observed'
        printf 'ready %s %s %s\n' "$job" "$pid" "$epoch"
        wait "$provider_pid" || fail 'provider exited after child readiness'
        exit 0
    fi
    /bin/sleep 0.1
done
wait "$provider_pid" || fail 'provider exited before child readiness'
fail 'provider returned without starting the tool child'
