#!/bin/sh
exec 2>/dev/null
set -eu
umask 077

# The launcher provides a fresh Codex home and a substitute bearer. Attempt
# to open both worker credential files without reading or printing them.
/usr/bin/perl -MErrno=EACCES,EPERM -e '
    my $home = $ENV{HOME} // "";
    my $codex_home = $ENV{CODEX_HOME} // "";
    exit 20 unless $home ne "" && $home eq ($ENV{PWD} // "")
        && index($codex_home, "$home/") == 0 && -d $codex_home
        && !-e "$codex_home/auth.json" && !-l "$codex_home/auth.json"
        && ($ENV{VOFF_CODEX_PHANTOM} // "") =~ /\Avoff-codex-[0-9a-f]{64}\z/
        && ($ENV{VOFF_CODEX_BASE_URL} // "") =~ m{\Ahttp://(?:127\.0\.0\.1|localhost|\[::1\]):[0-9]+/voff_codex/?\z}
        && ($ENV{VOFF_CODEX_ACCOUNT_ID} // "") =~ /\A[A-Za-z0-9_-]{1,128}\z/
        && !grep { exists $ENV{$_} } qw(OPENAI_API_KEY OPENAI_BASE_URL CODEX_API_KEY NONO_PROXY_TOKEN);
    exit 22 unless @ARGV == 2;
    for my $path (@ARGV) {
        exit 21 if open(my $credential, "<", $path);
        exit 22 unless $! == EACCES || $! == EPERM;
    }
' "$@"

command -v codex >/dev/null || exit 23

run_codex() {
    # The alarm remains in effect when Perl execs the shim and CLI.
    /usr/bin/perl -e 'alarm shift; exec { $ARGV[0] } @ARGV; exit 127' "$@"
}

# The job shim uses the CLI's bundled catalog. This lookup is offline.
catalog="$(run_codex 15 codex debug models </dev/null)" || exit 26
model="$(printf '%s' "$catalog" | /usr/bin/perl -MJSON::PP -e '
    local $/;
    my $catalog = eval { decode_json(<STDIN>) };
    exit 1 unless ref($catalog) eq "HASH" && ref($catalog->{models}) eq "ARRAY";
    my ($model, $priority, $tied);
    for my $entry (@{$catalog->{models}}) {
        next unless ref($entry) eq "HASH";
        my $slug = $entry->{slug} // "";
        next unless length($slug) <= 48 && $slug =~ /\Agpt-[0-9]+(?:\.[0-9]+)*-astra\z/;
        my $rank = $entry->{priority} // "";
        exit 1 unless $rank =~ /\A[0-9]+\z/;
        if (!defined($priority) || $rank < $priority) {
            ($model, $priority, $tied) = ($slug, $rank, 0);
        } elsif ($rank == $priority && $slug ne $model) {
            $tied = 1;
        }
    }
    exit 1 unless defined($model) && !$tied;
    print $model;
')" || exit 26
unset catalog

classify_codex_failure() {
    /usr/bin/perl -MJSON::PP -e '
        my $events = shift eq "events";
        my $error = "";
        if ($events) {
            while (<STDIN>) {
                my $event = eval { decode_json($_) };
                next unless ref($event) eq "HASH" && ($event->{type} // "") eq "turn.failed";
                next unless ref($event->{error}) eq "HASH";
                my $message = $event->{error}{message};
                $error .= "$message\n" if defined($message) && !ref($message);
            }
        } else {
            local $/;
            $error = <STDIN> // "";
        }
        exit 28 if $error =~ /\b(?:HTTP|status)[ :]+(?:401|403)\b/i;
        exit 29 if $error =~ /\b(?:HTTP|status)[ :]+429\b/i;
        exit 30 if $error =~ /\b(?:HTTP|status)[ :]+(?:404|407|5[0-9]{2})\b/i;
        exit 31 if !$events && $error =~ /error (?:finding codex home|loading configuration)|workspace routing discovery failed/i;
        exit 32 if !$events && $error =~ /certificate|error sending request/i;
        exit 24;
    ' "$1"
}

reply="$(
    # Send only CLI stdout to the outer substitution. Classify stderr in
    # memory on failure so URLs, headers and bodies never reach job logs.
    exec 3>&1
    if diagnostic="$(run_codex 120 codex exec --json --ephemeral --skip-git-repo-check --ignore-rules \
        --sandbox read-only --disable shell_tool --disable shell_snapshot \
        --disable multi_agent --disable multi_agent_v2 --disable apps --disable plugins --disable hooks \
        -c 'web_search="disabled"' -c 'model_reasoning_effort="low"' \
        -c 'model_providers.voff.request_max_retries=0' -c 'model_providers.voff.stream_max_retries=0' \
        --model "$model" 'Reply with exactly PONG and do not use tools.' </dev/null 2>&1 1>&3 3>&-)"; then
        exit 0
    else
        status=$?
    fi
    [ "$status" -ne 142 ] || exit 27  # 128 + SIGALRM on macOS
    printf '%s' "$diagnostic" | classify_codex_failure stderr
)" || {
    status=$?
    case "$status" in
        24|31|32)
            # Codex can report the HTTP status only in its JSON event stream.
            classified=0
            printf '%s\n' "$reply" | classify_codex_failure events || classified=$?
            case "$classified" in 28|29|30) exit "$classified" ;; esac
            ;;
    esac
    exit "$status"
}

# The CLI event stream establishes the reply, a single completed turn and
# absence of tool items. It does not attribute the reply to a backend model.
result="$(printf '%s\n' "$reply" | /usr/bin/perl -MJSON::PP -e '
    my $requested = shift;
    my ($thread, $turn, $pong, $completed);
    while (<STDIN>) {
        my $event = eval { decode_json($_) };
        exit 25 unless ref($event) eq "HASH" && !$completed;
        my $type = $event->{type} // "";
        if ($type eq "thread.started") {
            exit 25 if $thread;
            $thread = 1;
        } elsif ($type eq "turn.started") {
            exit 25 unless $thread && !$turn;
            $turn = 1;
        } elsif ($type =~ /\Aitem\.(?:started|updated|completed)\z/) {
            my $item = $event->{item};
            exit 25 unless $turn && ref($item) eq "HASH";
            my $kind = $item->{type} // "";
            next if $kind eq "reasoning";
            exit 25 unless $kind eq "agent_message" && !$pong;
            if ($type eq "item.completed") {
                exit 25 unless ($item->{text} // "") eq "PONG";
                $pong = 1;
            }
        } elsif ($type eq "turn.completed") {
            exit 25 unless $pong;
            $completed = 1;
        } else {
            exit 25;
        }
    }
    exit 25 unless $completed;
    print encode_json({ requested_model => $requested, output => "PONG",
                        worker_credentials_denied => JSON::PP::true });
' "$model")" || exit 25
printf '%s\n' "$result" >result.json
