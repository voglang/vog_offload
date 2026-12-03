#!/bin/sh
# Invoked by the provider's tool. The process that writes readiness remains
# alive until cancellation or until it writes the late marker itself.
exec /usr/bin/perl -MFcntl=O_CREAT,O_EXCL,O_WRONLY -MTime::HiRes=clock_gettime,CLOCK_MONOTONIC,time,sleep -e '
    open(my $input, "<", "fixture.txt") or die "open fixture metadata";
    my $metadata = <$input> // "";
    my ($id, $duration) = $metadata =~ /\A([0-9a-f]{32}) ([1-9][0-9]?)\n\z/;
    die "invalid fixture metadata" unless defined $duration && !defined <$input>;
    close($input) or die "close fixture metadata";
    umask(0077);
    sysopen(my $progress, "progress.txt", O_CREAT | O_EXCL | O_WRONLY, 0600)
        or die "open fixture progress";
    sub mark {
        my ($kind, $epoch_ms) = @_;
        my $line = join(" ", $kind, $id, $$, $epoch_ms) . "\n";
        my $written = syswrite($progress, $line);
        die "write fixture progress" unless defined $written && $written == length $line;
    }
    my $ready_ms = int(time() * 1000);
    my $deadline = clock_gettime(CLOCK_MONOTONIC) + $duration;
    mark("ready", $ready_ms);
    while ((my $remaining = $deadline - clock_gettime(CLOCK_MONOTONIC)) > 0) {
        sleep($remaining);
    }
    mark("late", int(time() * 1000));
    close($progress) or die "close fixture progress";
'
