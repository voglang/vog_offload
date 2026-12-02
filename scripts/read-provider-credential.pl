use strict;
use warnings;
use Fcntl qw(:DEFAULT :mode);
use POSIX qw(ECHO ECHONL TCSAFLUSH);

my ($provider, $action, $path, $expected) = @ARGV;
my ($source_name, $credential_name, $pattern);
if ($provider eq 'claude') {
    ($source_name, $credential_name, $pattern) = (
        'Claude token source', 'Claude OAuth setup token',
        qr/\A(sk-ant-oat01-[A-Za-z0-9._~-]+)\n?\z/,
    );
} elsif ($provider eq 'glm') {
    ($source_name, $credential_name, $pattern) = (
        'Z.ai key source', 'Z.ai API key', qr/\A([A-Za-z0-9._~-]+)\n?\z/,
    );
} else {
    die "unknown worker credential provider\n";
}
sub fail { die "$source_name: $_[0]\n"; }

sub credential {
    my ($content) = @_;
    return $1 if length($content) <= 8192 && $content =~ $pattern;
    return undef;
}

my ($terminal, $saved_flags);
END {
    if (defined($saved_flags)) {
        $terminal->setlflag($saved_flags);
        unless ($terminal->setattr(fileno(STDIN), TCSAFLUSH)) {
            warn "$source_name: cannot restore terminal echo\n";
            $? ||= 1;
        }
    }
}

if ($action eq 'paste') {
    -t STDIN or fail('first-time setup requires an interactive terminal');
    my $fd = fileno(STDIN);
    $terminal = POSIX::Termios->new();
    $terminal->getattr($fd) or fail('cannot read terminal settings');
    $SIG{$_} = sub { fail('setup cancelled while reading the token'); } for qw(HUP INT TERM);
    $saved_flags = $terminal->getlflag();
    $terminal->setlflag($saved_flags & ~(ECHO | ECHONL));
    $terminal->setattr($fd, TCSAFLUSH) or fail('cannot disable terminal echo');

    if ($provider eq 'glm') {
        while (1) {
            print STDERR "Paste the Z.ai API key (input hidden), then press Return:\n";
            my $count = sysread(STDIN, my $line, 8193);
            defined($count) && $count && $line =~ /\n\z/
                or fail('setup cancelled while reading the key');
            my $key = credential($line);
            if (defined($key)) {
                print "$key\n" or fail('cannot stage the key');
                exit 0;
            }
            print STDERR "Expected one Z.ai API key. Try again or press Ctrl-C to cancel.\n";
        }
    }

    while (1) {
        print STDERR "Paste the Claude setup token (input hidden). Finish with Return on an empty line:\n";
        my $content = '';
        while (1) {
            my $count = sysread(STDIN, my $line, 8193);
            defined($count) && $count && $line =~ /\n\z/ or fail('setup cancelled while reading the token');
            last if $line =~ /\A[ \t\r\n]*\z/;
            $content .= $line if length($content) <= 8192;
        }
        my $token;
        if (length($content) <= 8192) {
            $content =~ s/[ \t]*\r?\n[ \t]*//g;
            $content =~ s/\A[ \t]+|[ \t]+\z//g;
            $content =~ s/\A(?:export[ \t]+)?CLAUDE_CODE_OAUTH_TOKEN=//;
            $content =~ s/\A(['"])(.*)\1\z/$2/;
            $token = credential($content);
        }
        if (defined($token) && index($token, 'sk-ant-oat01-', 1) == -1) {
            print "$token\n" or fail('cannot stage the token');
            exit 0;
        }
        print STDERR "Expected one Claude OAuth setup token. Try again or press Ctrl-C to cancel.\n";
    }
}

my @parts = defined($path) && $path =~ m{\A/([^\x00-\x1f\x7f]+)\z}
    ? split(m{/}, $1, -1) : ();
@parts && !grep { $_ eq '' || $_ eq '.' || $_ eq '..' } @parts
    or fail('use an absolute path without symlinks or dot components');
my $leaf = pop @parts;

sub check_acl {
    my ($name, $allow_deny) = @_;
    open(my $listing, '-|', '/bin/ls', '-lde', $name)
        or fail('cannot inspect ACL');
    my @lines = <$listing>;
    close($listing) && @lines or fail('cannot inspect ACL');
    shift @lines;
    for my $entry (@lines) {
        $allow_deny && $entry =~ /^\s*\d+:.*\bdeny\b/ && $entry !~ /\ballow\b/
            or fail('unexpected ACL');
    }
}

# Advance relative to the verified current directory. Check the traversed
# directory after chdir as well, before inspecting the next entry.
chdir('/') or fail('cannot inspect root directory');
for my $part ('.', @parts) {
    my @before = lstat("./$part");
    @before && S_ISDIR($before[2]) && ($before[4] == 0 || $before[4] == $>)
        && (!($before[2] & 0022) || ($before[4] == 0 && $before[2] & 01000))
        or fail('unsafe parent directory');
    chdir("./$part") or fail('cannot inspect a parent directory');
    my @after = stat('.');
    @after && join(':', @before[0..5]) eq join(':', @after[0..5])
        or fail('parent directory changed');
    check_acl('.', 1);
}

my $file = "./$leaf";
sysopen(my $source, $file, O_RDONLY | O_NOFOLLOW | O_NONBLOCK)
    or fail('cannot open a regular file owned by the invoking user');
my @metadata = stat($source);
@metadata && S_ISREG($metadata[2]) && $metadata[3] == 1 && $metadata[4] == $>
    && (($metadata[2] & 07777) == 0600 || ($metadata[2] & 07777) == 0400)
    && $metadata[7] > 0 && $metadata[7] <= 8192
    or fail('expected a private 0600 or 0400 regular file with one link');

sub identity { return join(':', @_[0..7, 9, 10]); }
my $identity = identity(@metadata);
check_acl($file, 0);
identity(lstat($file)) eq $identity or fail('source file changed');
if ($action eq 'inspect') {
    print "$identity\n" or fail('cannot report file metadata');
    exit 0;
}
$action eq 'read' && $identity eq $expected or fail('source file changed after preview');

my $content = '';
while (length($content) <= 8192) {
    my $count = sysread($source, my $part, 8193 - length($content));
    defined $count or fail('cannot read the token');
    last if $count == 0;
    $content .= $part;
}
identity(stat($source)) eq $identity && identity(lstat($file)) eq $identity
    or fail('source file changed while being read');
my $value = credential($content) // fail("expected one $credential_name");
print "$value\n" or fail('cannot stage the credential');
