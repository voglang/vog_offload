# Select the newest workspace-bound model line from the installed catalogs.
resolve_glm_smoke_model() {
    /usr/bin/perl -ane '
        next unless @F >= 2 && $F[0] eq "zai" && $F[1] =~ /\Aglm-([0-9]{1,8})\.([0-9]{1,8})\z/;
        my ($major, $minor) = ($1, $2);
        if (!defined $model || $major > $max_major || ($major == $max_major && $minor > $max_minor)) {
            ($model, $max_major, $max_minor) = ($F[1], $major, $minor);
        }
        END { exit 1 unless defined $model; print $model }
    '
}

resolve_codex_smoke_model() {
    /usr/bin/perl -MJSON::PP -e '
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
    '
}
