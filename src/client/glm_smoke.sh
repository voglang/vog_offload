#!/bin/sh
exec 2>/dev/null
set -eu
umask 077

# Attempt to open the managed credential without reading or printing it.
/usr/bin/perl -MErrno=EACCES,EPERM -e '
    my $home = $ENV{HOME} // "";
    my $agent_dir = $ENV{PI_CODING_AGENT_DIR} // "";
    exit 20 unless $home ne "" && $home eq ($ENV{PWD} // "")
        && index($agent_dir, "$home/") == 0 && -d $agent_dir
        && ($ENV{ZAI_API_KEY} // "") =~ /\Avoff-glm-[0-9a-f]{64}\z/
        && ($ENV{VOFF_GLM_BASE_URL} // "") =~ m{\Ahttp://(?:127\.0\.0\.1|localhost|\[::1\]):[0-9]+/voff_glm/?\z}
        && ($ENV{PI_OFFLINE} // "") eq "1"
        && !exists $ENV{ZAI_CODING_CN_API_KEY};
    exit 21 if open(my $credential, "<", $ARGV[0]);
    exit 22 unless $! == EACCES || $! == EPERM;
' "$1"

command -v glm >/dev/null || exit 23
run_pi() {
    glm --offline --no-approve --no-session --no-tools --no-extensions --no-mcp \
        --no-skills --no-prompt-templates --no-themes --no-context-files "$@" </dev/null
}

# Resolve the current main line from the installed catalog without contacting Z.AI.
catalog="$(run_pi --list-models glm)" || exit 26
model="$(printf '%s\n' "$catalog" | /usr/bin/perl -ane '
    next unless @F >= 2 && $F[0] eq "zai" && $F[1] =~ /\Aglm-([0-9]{1,8})\.([0-9]{1,8})\z/;
    my ($major, $minor) = ($1, $2);
    if (!defined $model || $major > $max_major || ($major == $max_major && $minor > $max_minor)) {
        ($model, $max_major, $max_minor) = ($F[1], $major, $minor);
    }
    END { exit 1 unless defined $model; print $model }
')" || exit 26

printf '%s\n' '{"retry":{"enabled":false,"provider":{"maxRetries":0,"timeoutMs":60000}}}' \
    >"$PI_CODING_AGENT_DIR/settings.json" || exit 24
smoke_provider=glm
capture_provider_reply run_pi --mode json --print --provider zai --model "$model" --thinking off \
    --system-prompt 'Return the requested text exactly.' 'Reply with exactly PONG'

# Keep Pi events private and emit only the validated result. Pi can exit
# successfully after a provider error, so verify the terminal message itself.
result="$(printf '%s\n' "$reply" | /usr/bin/perl -MJSON::PP -e '
    my $expected = shift;
    my ($assistant, $ended);
    while (<STDIN>) {
        my $event = eval { decode_json($_) };
        exit 25 unless ref($event) eq "HASH";
        my $type = $event->{type} // "";
        if ($type eq "message_end") {
            my $message = $event->{message};
            exit 25 unless ref($message) eq "HASH";
            next if !$assistant && !$ended && ($message->{role} // "") =~ /\A(?:system|user)\z/;
            exit 25 if defined $assistant || $ended;
            exit 25 unless ($message->{role} // "") eq "assistant"
                && ($message->{provider} // "") eq "zai"
                && ($message->{model} // "") eq $expected
                && ($message->{stopReason} // "") eq "stop"
                && ref($message->{content}) eq "ARRAY";
            my $text = "";
            for my $part (@{$message->{content}}) {
                exit 25 unless ref($part) eq "HASH";
                next if ($part->{type} // "") eq "thinking";
                exit 25 unless ($part->{type} // "") eq "text" && defined $part->{text};
                $text .= $part->{text};
            }
            exit 25 unless $text eq "PONG";
            $assistant = $message;
        } elsif ($type eq "agent_end") {
            exit 25 unless defined $assistant && !$ended;
            $ended = 1;
        }
    }
    exit 25 unless $ended;
    print encode_json({ model => $expected, output => "PONG" });
' "$model")" || exit 25
printf '%s\n' "$result" >result.json
