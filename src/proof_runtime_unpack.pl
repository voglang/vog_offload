# The supervisor runs this parser with system Perl in an offline sandbox.
use strict;
use warnings;
use Errno qw(ENOENT);
use Fcntl qw(O_CREAT O_EXCL O_NOFOLLOW O_WRONLY S_ISDIR);
use IO::Uncompress::Gunzip ();

use constant {
    BLOCK => 512,
    CHUNK => 128 * 1024,
    ARCHIVE_LIMIT => 3 * 1024 * 1024 * 1024,
    ENTRY_LIMIT => 32_768,
    PADDING_LIMIT => 64 * 1024,
    PAX_LIMIT => 64 * 1024,
    PATH_LIMIT => 1023,
};

umask 0077;
reject('invalid archive configuration') unless @ARGV == 1 && $ARGV[0] =~ m{^/};
opendir(my $directory, '.') or reject('cannot inspect extraction directory');
reject('extraction directory is not empty') if grep { $_ ne '.' && $_ ne '..' } readdir $directory;
closedir $directory;

my $gzip = IO::Uncompress::Gunzip->new(
    $ARGV[0], Transparent => 0, MultiStream => 1, Strict => 1, BlockSize => CHUNK,
) or reject('cannot open gzip stream');
my $total = 0;
my $headers = 0;
my %directories = ('.' => 1);
my %seen;
my $pax;

sub reject {
    die "proof-room runtime archive: $_[0]\n";
}

sub bytes {
    my ($length, $short_ok) = @_;
    my $buffer = '';
    while (length($buffer) < $length) {
        my $count = $gzip->read(my $chunk, $length - length($buffer));
        reject('invalid gzip stream') if !defined($count) || $count < 0;
        last if !$count;
        $total += $count;
        reject('uncompressed archive exceeds 3 GiB') if $total > ARCHIVE_LIMIT;
        $buffer .= $chunk;
    }
    reject('truncated tar archive') unless $short_ok || length($buffer) == $length;
    return $buffer;
}

sub octal {
    my ($field) = @_;
    reject('invalid numeric field in tar header') unless $field =~ /\A *([0-7]+)[ \0]*\z/;
    return oct($1);
}

sub tar_field {
    my ($field) = @_;
    reject('invalid padding in tar name field') unless $field =~ /\A([^\0]*)\0*\z/;
    return $1;
}

sub discard_padding {
    my ($size) = @_;
    my $padding = (BLOCK - $size % BLOCK) % BLOCK;
    reject('nonzero tar payload padding') if bytes($padding) =~ /[^\0]/;
}

sub pax_path {
    my ($payload) = @_;
    my %metadata;
    while (length($payload)) {
        reject('invalid PAX record length') unless $payload =~ /\A([1-9][0-9]{0,4}) /;
        my $record_length = 0 + $1;
        my $prefix_length = length($1) + 1;
        reject('invalid PAX record length')
            if $record_length <= $prefix_length || $record_length > length($payload);
        my $record = substr($payload, 0, $record_length, '');
        $record = substr($record, $prefix_length);
        reject('invalid PAX record') unless $record =~ /\A([^=\n]+)=(.*)\n\z/s;
        my ($key, $value) = ($1, $2);
        reject('duplicate PAX key') if exists $metadata{$key};
        if ($key eq 'path') {
            $metadata{$key} = $value;
        } elsif ($key eq 'atime' || $key eq 'ctime' || $key eq 'mtime') {
            reject('invalid PAX time') unless $value =~ /\A-?[0-9]+(?:\.[0-9]+)?\z/;
            $metadata{$key} = $value;
        } else {
            reject('unsupported PAX key');
        }
    }
    return $metadata{path};
}

sub path_parts {
    my ($path, $type) = @_;
    $path =~ s{/\z}{} if $type eq '5';
    reject('invalid archive path') if !length($path) || length($path) > PATH_LIMIT
        || $path =~ /[\x00-\x1f\x7f\\]/;
    my @parts = split m{/}, $path, -1;
    reject('invalid archive path') if @parts > 128
        || grep { !length($_) || length($_) > 255 || $_ eq '.' || $_ eq '..' } @parts;
    return @parts;
}

sub make_directory {
    my ($path) = @_;
    return if exists $directories{$path};
    reject('too many runtime directories') if keys(%directories) >= ENTRY_LIMIT;
    my @stat = lstat $path;
    if (@stat) {
        reject('directory collides with another archive entry') unless S_ISDIR($stat[2]);
    } else {
        reject('cannot inspect runtime directory') unless $! == ENOENT;
        mkdir($path, 0700) or reject('cannot create runtime directory');
    }
    $directories{$path} = 1;
}

sub extract {
    my ($type, $name, $mode, $size) = @_;
    my @parts = path_parts($name, $type);
    my $path = join '/', @parts;
    reject('duplicate archive entry') if $seen{$path}++;
    pop @parts if $type ne '5';
    my $parent = '.';
    for my $part (@parts) {
        $parent .= "/$part";
        make_directory($parent);
    }
    return if $type eq '5';
    reject('file exceeds uncompressed archive limit') if $size > ARCHIVE_LIMIT - $total;
    my $permissions = $mode & 0100 ? 0700 : 0600;
    sysopen(my $file, "./$path", O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, $permissions)
        or reject('cannot create runtime file');
    binmode $file, ':raw';
    my $remaining = $size;
    while ($remaining > 0) {
        my $length = $remaining < CHUNK ? $remaining : CHUNK;
        print {$file} bytes($length) or reject('cannot write runtime file');
        $remaining -= $length;
    }
    close($file) or reject('cannot close runtime file');
    discard_padding($size);
}

while (1) {
    my $header = bytes(BLOCK);
    if ($header !~ /[^\0]/) {
        reject('PAX header without a following entry') if $pax;
        reject('invalid tar end marker') if bytes(BLOCK) =~ /[^\0]/;
        my $padding = bytes(PADDING_LIMIT + 1, 1);
        reject('invalid tar trailer') if length($padding) > PADDING_LIMIT || $padding =~ /[^\0]/;
        last;
    }
    reject('too many tar headers') if ++$headers > 2 * ENTRY_LIMIT;
    reject('expected a POSIX tar header') unless substr($header, 257, 8) eq "ustar\00000";
    my $sum = octal(substr($header, 148, 8, ' ' x 8));
    reject('bad tar header checksum') unless $sum == unpack('%32C*', $header);
    my $type = substr($header, 156, 1);
    my $size = octal(substr($header, 124, 12));
    if ($type eq 'x') {
        reject('invalid local PAX header') if $pax || !$size || $size > PAX_LIMIT;
        $pax = [pax_path(bytes($size))];
        discard_padding($size);
        next;
    }
    reject('unsupported tar entry type') unless $type eq '0' || $type eq "\0" || $type eq '5';
    reject('invalid directory payload') if $type eq '5' && $size;
    reject('unexpected tar link target') if length(tar_field(substr($header, 157, 100)));
    my $name = tar_field(substr($header, 0, 100));
    my $prefix = tar_field(substr($header, 345, 155));
    $name = "$prefix/$name" if length $prefix;
    $name = $pax->[0] if $pax && defined($pax->[0]);
    $pax = undef;
    reject('too many runtime entries') if keys(%seen) >= ENTRY_LIMIT;
    extract($type, $name, octal(substr($header, 100, 8)), $size);
}
reject('cannot close gzip stream') unless $gzip->close;
