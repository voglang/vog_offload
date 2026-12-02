#!/bin/sh

classify_provider_error() {
    /usr/bin/perl -MJSON::PP -MEncode=decode -e '
        my ($provider, $source, $model) = @ARGV;

        sub api_error {
            my ($envelope) = @_;
            return unless ref($envelope) eq "HASH" && ref($envelope->{error}) eq "HASH";
            my $error = $envelope->{error};
            if ($provider eq "claude") {
                my $type = $error->{type} // "";
                my $details = $error->{details};
                my $code = ref($details) eq "HASH" ? ($details->{error_code} // "") : "";
                exit 33 if $code =~ /\A(?:enforced|contract)_spend_limit_reached\z/;
                exit 27 if $type eq "timeout_error";
                exit 28 if $type =~ /\A(?:authentication|permission)_error\z/;
                exit 29 if $type eq "rate_limit_error";
                exit 30 if $type eq "overloaded_error";
            } else {
                my $code = $error->{code} // "";
                exit 28 if $code =~ /\A(?:100[0135]|1220|131[145])\z/;
                exit 29 if $code =~ /\A(?:1302|1313)\z/;
                exit 30 if $code eq "1305";
                exit 33 if $code =~ /\A(?:1113|130[89]|1310|131[6-9]|132[01])\z/;
            }
        }

        sub diagnostic {
            my ($message) = @_;
            return unless defined($message) && !ref($message);
            # SDKs often prefix the provider error JSON with an HTTP status.
            if ($message =~ /(?:\A\s*|(?:\A|\n)[^\n{]*\b[45][0-9]{2}\s+)(\{.*)/s) {
                my $json = $1;
                api_error(eval { (JSON::PP->new->decode_prefix($json))[0] });
            }
            exit 33 if $provider eq "claude" && $message =~ /\A(?:API Error:\s*)?You(?:\x27|\x{2019})ve hit your (?:[\w-]+ )*limit\s*\x{b7}\s*resets\b/i;
            my $http = qr/(?:\A\s*|(?:\bHTTP(?:\/\d+(?:\.\d+)?)?|\bstatus(?: code)?|\b(?:API )?Error:)\s*:?\s*)/i;
            exit 27 if $message =~ /${http}(?:408|504)\b|\b(?:APITimeoutError|ETIMEDOUT|(?:request|connection) timed out)\b/i;
            exit 28 if $message =~ /${http}(?:401|403)\b/i;
            exit 30 if $message =~ /${http}529\b/i;
            exit 29 if $message =~ /${http}429\b/i;
        }

        if ($source eq "stderr") {
            local $/;
            my $text = <STDIN> // "";
            diagnostic(decode("UTF-8", $text));
            exit 24;
        }
        if ($provider eq "claude") {
            local $/;
            my $reply = eval { decode_json(<STDIN>) };
            exit 0 unless ref($reply) eq "HASH";
            api_error($reply) if ($reply->{type} // "") eq "error";
            if (($reply->{type} // "") eq "result"
                && JSON::PP::is_bool($reply->{is_error}) && $reply->{is_error}) {
                diagnostic($reply->{result});
                if (ref($reply->{errors}) eq "ARRAY") {
                    diagnostic($_) for @{$reply->{errors}};
                }
            }
        } else {
            while (<STDIN>) {
                my $event = eval { decode_json($_) };
                next unless ref($event) eq "HASH";
                api_error($event) if !exists $event->{type};
                next unless ($event->{type} // "") eq "message_end";
                my $message = $event->{message};
                next unless ref($message) eq "HASH" && ($message->{role} // "") eq "assistant"
                    && ($message->{provider} // "") eq "zai" && ($message->{model} // "") eq $model
                    && ($message->{stopReason} // "") =~ /\A(?:error|aborted)\z/;
                diagnostic($message->{errorMessage});
            }
        }
    ' "$smoke_provider" "$1" "${model:-}"
}

capture_provider_reply() {
    provider_exit=0
    reply="$(
        # Keep both CLI streams in memory. Classifiers return only fixed exit codes.
        exec 3>&1
        if diagnostic="$("$@" 2>&1 1>&3 3>&-)"; then
            exit 0
        fi
        printf '%s' "$diagnostic" | classify_provider_error stderr
    )" || provider_exit=$?
    printf '%s\n' "$reply" | classify_provider_error stdout || exit "$?"
    [ "$provider_exit" -eq 0 ] || exit "$provider_exit"
}
