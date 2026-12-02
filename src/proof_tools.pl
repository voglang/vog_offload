# The worker runs this code with system Perl inside the offline proof sandbox.
use strict;
use warnings;
use B qw(svref_2object SVf_POK SVf_IOK SVf_NOK);
use Cwd qw(realpath);
use Encode qw(decode encode FB_CROAK LEAVE_SRC);
use Errno qw(EACCES EAGAIN EINTR ENOENT ENOTDIR EPERM EEXIST);
use Fcntl qw(O_RDONLY O_WRONLY O_CREAT O_EXCL O_NONBLOCK O_NOCTTY S_ISREG);
use File::Basename qw(dirname);
use IO::Select;
use JSON::PP ();
use POSIX qw(WNOHANG _exit);
use Time::HiRes qw(alarm clock_gettime CLOCK_MONOTONIC);

use constant {
    REQUEST_LIMIT => 512 * 1024,
    FILE_LIMIT => 128 * 1024,
    OUTPUT_LIMIT => 64 * 1024,
    COMMAND_LIMIT => 16 * 1024,
    PATH_LIMIT => 4096,
    MAX_NUMERIC_ID => 9_007_199_254_740_991,
    DEFAULT_TIMEOUT_MS => 30_000,
    MAX_TIMEOUT_MS => 60_000,
    LATEST_PROTOCOL => '2025-11-25',
};

my ($room, $runtime) = @ARGV;
my $cwd = realpath('.');
die "invalid proof tool configuration\n"
    unless @ARGV == 2 && $room =~ m{^/} && $runtime =~ m{^/}
    && defined($cwd) && $cwd eq $room;
$ENV{PATH} = "$runtime/bin:/usr/bin:/bin";
$ENV{VOFF_LEAN_RUNTIME} = $runtime;
delete @ENV{qw(BASH_ENV ENV CDPATH SHELLOPTS BASHOPTS)};
binmode STDIN, ':raw';
binmode STDOUT, ':raw';
$SIG{PIPE} = 'IGNORE';

my %supported = map { $_ => 1 } qw(2024-11-05 2025-03-26 2025-06-18 2025-11-25);
my $protocol;
my $initialized = 0;
my $temp_serial = 0;
# Keep out-of-range numbers distinct from strings and from infinities.
my $json = JSON::PP->new->utf8->allow_nonref->allow_bignum->max_depth(24)->max_size(REQUEST_LIMIT);
my $path_schema = { type => 'string', minLength => 1, maxLength => PATH_LIMIT };
my $text_schema = { type => 'string', maxLength => FILE_LIMIT };
my @tools = (
    define_tool('read', 'Read a UTF-8 file. Relative paths start in the proof room.',
        { path => $path_schema }, [qw(path)], \&read_tool),
    define_tool('write', 'Create or replace a UTF-8 file. Its parent directory must exist.',
        { path => $path_schema, content => $text_schema }, [qw(path content)], \&write_tool),
    define_tool('edit', 'Replace one exact occurrence of old_string in a UTF-8 file.',
        { path => $path_schema, old_string => { %$text_schema, minLength => 1 },
          new_string => $text_schema }, [qw(path old_string new_string)], \&edit_tool),
    define_tool('bash', 'Run Bash in the offline proof room. The pinned Lean bin is on PATH.',
        { command => { type => 'string', minLength => 1, maxLength => COMMAND_LIMIT },
          timeout_ms => { type => 'integer', minimum => 1, maximum => MAX_TIMEOUT_MS,
                          default => DEFAULT_TIMEOUT_MS } }, [qw(command)], \&bash_tool),
);
my %tool_by_name = map { $_->[0]{name} => $_ } @tools;

sub define_tool {
    my ($name, $description, $properties, $required, $handler) = @_;
    return [{
        name => $name,
        description => $description,
        inputSchema => {
            type => 'object', properties => $properties,
            required => $required, additionalProperties => JSON::PP::false,
        },
    }, $handler];
}

sub is_string {
    return defined($_[0]) && !ref($_[0]) && svref_2object(\$_[0])->FLAGS & SVf_POK;
}

sub is_integer {
    return $_[0]->is_int if ref($_[0]) eq 'Math::BigFloat' || ref($_[0]) eq 'Math::BigInt';
    return defined($_[0]) && !ref($_[0])
        && svref_2object(\$_[0])->FLAGS & (SVf_IOK | SVf_NOK)
        && int($_[0]) == $_[0];
}

sub reply {
    my ($id, $field, $value) = @_;
    my $frame = $json->encode({ jsonrpc => '2.0', id => $id, $field => $value }) . "\n";
    my $offset = 0;
    local $SIG{ALRM} = sub { exit 1 };
    alarm(5);
    while ($offset < length($frame)) {
        my $written = syswrite STDOUT, $frame, length($frame) - $offset, $offset;
        next if !defined($written) && $! == EINTR;
        exit 1 unless $written;
        $offset += $written;
    }
    alarm(0);
}

sub rpc_error {
    my ($id, $code, $message) = @_;
    reply($id, 'error', { code => $code, message => $message });
}

sub clean_text {
    my ($text) = @_;
    # Keep the formatting found in source and compiler diagnostics.
    $text =~ s/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/\x{fffd}/g;
    return $text;
}

sub tool_result {
    my ($ok, $code, $text, $details) = @_;
    my $result = {
        isError => $ok ? JSON::PP::false : JSON::PP::true,
        content => [{ type => 'text', text => clean_text($text) }],
    };
    if ($protocol ge '2025-06-18') {
        $result->{structuredContent} = { code => $code, %{$details // {}} };
    }
    return $result;
}

sub fs_error {
    my ($operation, $errno) = @_;
    my $code = 'filesystem_error';
    $code = 'permission_denied' if $errno == EACCES || $errno == EPERM;
    $code = 'not_found' if $errno == ENOENT || $errno == ENOTDIR;
    local $! = $errno;
    return tool_result(0, $code, "$operation failed: $!", { errno => $errno });
}

sub read_file {
    my ($path) = @_;
    sysopen(my $file, $path, O_RDONLY | O_NONBLOCK | O_NOCTTY)
        or return (undef, fs_error('Open file', 0 + $!));
    my @stat = stat($file);
    return (undef, fs_error('Inspect file', 0 + $!)) unless @stat;
    return (undef, tool_result(0, 'not_regular', 'Expected a regular file.'))
        unless S_ISREG($stat[2]);

    my $bytes = '';
    while (length($bytes) <= FILE_LIMIT) {
        my $count = sysread $file, my $chunk, 8192;
        next if !defined($count) && $! == EINTR;
        return (undef, fs_error('Read file', 0 + $!)) unless defined $count;
        return ($bytes, undef) if $count == 0;
        $bytes .= $chunk;
    }
    return (undef, tool_result(0, 'file_too_large', 'File exceeds the 128 KiB limit.'));
}

sub read_tool {
    my ($args) = @_;
    my ($bytes, $failure) = read_file($args->{path});
    return $failure if $failure;
    my $text = eval { decode('UTF-8', $bytes, FB_CROAK | LEAVE_SRC) };
    return tool_result(0, 'invalid_utf8', 'File is not valid UTF-8.') if $@;
    return tool_result(1, 'ok', $text, { bytes => length($bytes) });
}

sub replace_file {
    my ($path, $bytes) = @_;
    return tool_result(0, 'file_too_large', 'Resulting file exceeds the 128 KiB limit.')
        if length($bytes) > FILE_LIMIT;

    my @stat = lstat($path);
    return fs_error('Inspect destination', 0 + $!) if !@stat && $! != ENOENT;
    return tool_result(0, 'not_regular', 'Destination must be a regular file.')
        if @stat && !S_ISREG($stat[2]);
    my $directory = dirname($path);
    my ($temporary, $file);
    for (1 .. 8) {
        $temporary = "$directory/.proof-write-$$-" . ++$temp_serial;
        last if sysopen($file, $temporary, O_WRONLY | O_CREAT | O_EXCL, 0600);
        return fs_error('Create replacement file', 0 + $!) if $! != EEXIST;
    }
    return fs_error('Create replacement file', EEXIST) unless defined($file) && defined(fileno($file));

    my $failure;
    my $offset = 0;
    while ($offset < length($bytes)) {
        my $count = syswrite $file, $bytes, length($bytes) - $offset, $offset;
        next if !defined($count) && $! == EINTR;
        if (!$count) {
            $failure = defined($count) ? tool_result(0, 'filesystem_error', 'Short write.')
                : fs_error('Write replacement file', 0 + $!);
            last;
        }
        $offset += $count;
    }
    if (!$failure && @stat && !chmod($stat[2] & 0777, $file)) {
        $failure = fs_error('Set replacement file permissions', 0 + $!);
    }
    if (!close($file) && !$failure) {
        $failure = fs_error('Close replacement file', 0 + $!);
    }
    if (!$failure && !rename($temporary, $path)) {
        $failure = fs_error('Replace destination', 0 + $!);
    }
    unlink($temporary) if $failure;
    return $failure // tool_result(1, 'ok', "Wrote $offset bytes.", { bytes => $offset });
}

sub write_tool {
    my ($args) = @_;
    return replace_file($args->{path}, $args->{content});
}

sub edit_tool {
    my ($args) = @_;
    my ($bytes, $failure) = read_file($args->{path});
    return $failure if $failure;
    eval { decode('UTF-8', $bytes, FB_CROAK | LEAVE_SRC) };
    return tool_result(0, 'invalid_utf8', 'File is not valid UTF-8.') if $@;
    my $old = $args->{old_string};
    my $start = index($bytes, $old);
    return tool_result(0, 'no_match', 'old_string does not occur in the file.') if $start < 0;
    return tool_result(0, 'multiple_matches', 'old_string occurs more than once in the file.')
        if index($bytes, $old, $start + 1) >= 0;
    substr($bytes, $start, length($old), $args->{new_string});
    return replace_file($args->{path}, $bytes);
}

sub bash_tool {
    my ($args) = @_;
    my $timeout_ms = $args->{timeout_ms} // DEFAULT_TIMEOUT_MS;
    my $deadline = clock_gettime(CLOCK_MONOTONIC) + $timeout_ms / 1000;
    pipe(my $capture_read, my $capture_write)
        or return fs_error('Create command output pipe', 0 + $!);
    pipe(my $empty_read, my $empty_write)
        or return fs_error('Create command input pipe', 0 + $!);
    close $empty_write;
    my $pid = fork();
    return fs_error('Start Bash', 0 + $!) unless defined $pid;
    if ($pid == 0) {
        # Preserve the worker's process group. No MCP descriptors reach Bash.
        close $capture_read;
        open(STDIN, '<&', $empty_read) && open(STDOUT, '>&', $capture_write)
            && open(STDERR, '>&', $capture_write) or _exit(126);
        close $empty_read;
        close $capture_write;
        $SIG{PIPE} = 'DEFAULT';
        { no warnings 'exec'; exec '/bin/bash', '--noprofile', '--norc', '-c', $args->{command}; }
        print STDERR "Could not execute /bin/bash\n";
        _exit(126);
    }
    close $capture_write;
    close $empty_read;

    my $ready = IO::Select->new($capture_read);
    my ($status, $failure);
    my $output = '';
    my $truncated = 0;
    while (1) {
        if (!defined $status) {
            my $reaped = waitpid($pid, WNOHANG);
            $status = $? if $reaped == $pid;
            if ($reaped < 0 && $! != EINTR) {
                return fs_error('Wait for Bash', 0 + $!);
            }
        }
        last if defined($status) && !$ready->count;
        my $remaining = $deadline - clock_gettime(CLOCK_MONOTONIC);
        if ($remaining <= 0) {
            $failure = ['timeout', "Command exceeded its ${timeout_ms} ms deadline."];
            last;
        }
        my $interval = $remaining < 0.02 ? $remaining : 0.02;
        if (!$ready->count) {
            select(undef, undef, undef, $interval);
            next;
        }
        next unless $ready->can_read($interval);
        my $count = sysread $capture_read, my $chunk, 8192;
        next if !defined($count) && ($! == EINTR || $! == EAGAIN);
        if (!defined $count) {
            $failure = ['capture_error', 'Could not read command output.'];
            last;
        }
        if (!$count) {
            $ready->remove($capture_read);
            next;
        }
        my $room_left = OUTPUT_LIMIT - length($output);
        $truncated = 1 if $count > $room_left;
        $output .= substr($chunk, 0, $room_left);
    }
    close $capture_read;
    my $shell_stopped = 1;
    if (!defined $status) {
        $shell_stopped = stop_bash($pid);
    }
    my $signal = defined($status) && ($status & 127) ? $status & 127 : undef;
    my $exit = defined($status) && !defined($signal) ? $status >> 8 : undef;
    my %details = (exit_code => $exit, signal => $signal,
                   truncated => $truncated ? JSON::PP::true : JSON::PP::false);
    my $text = decode('UTF-8', $output);
    $text =~ s/\r\n/\n/g;
    $text =~ s/\r/\x{fffd}/g;
    $text .= "\n[Output truncated after 64 KiB.]" if $truncated;
    unless ($shell_stopped) {
        $details{shell_cleanup_pending} = JSON::PP::true;
        $text .= "\n[Shell cleanup is pending.]";
    }
    $failure //= ['command_signalled', "Command terminated by signal $signal."] if defined $signal;
    $failure //= ['command_failed', "Command exited with status $exit."] if defined($exit) && $exit != 0;
    return tool_result(0, $failure->[0], "$failure->[1]\n$text", \%details) if $failure;
    return tool_result(1, 'ok', $text, \%details);
}

sub stop_bash {
    my ($pid) = @_;
    # The PID is still ours until waitpid reaps it. The worker owns the
    # inherited group, including any descendants left by the command.
    kill 'KILL', $pid;
    my $deadline = clock_gettime(CLOCK_MONOTONIC) + 0.25;
    while (clock_gettime(CLOCK_MONOTONIC) < $deadline) {
        my $reaped = waitpid($pid, WNOHANG);
        return 1 if $reaped == $pid;
        return 0 if $reaped < 0 && $! != EINTR;
        select(undef, undef, undef, 0.01);
    }
    return 0;
}

sub call_tool {
    my ($id, $params) = @_;
    my $name = $params->{name};
    my $tool = is_string($name) ? $tool_by_name{$name} : undef;
    return rpc_error($id, -32602, 'Unknown proof tool') unless $tool;
    my $args = $params->{arguments};
    return rpc_error($id, -32602, 'Tool arguments must be an object') unless ref($args) eq 'HASH';
    my $schema = $tool->[0]{inputSchema};
    for my $key (@{$schema->{required}}) {
        return rpc_error($id, -32602, "Missing argument $key") unless exists $args->{$key};
    }
    for my $key (keys %$args) {
        my $value = $args->{$key};
        my $property = $schema->{properties}{$key};
        return rpc_error($id, -32602, 'Unexpected tool argument') unless $property;
        if ($property->{type} eq 'integer') {
            return rpc_error($id, -32602, "Invalid $key")
                unless is_integer($value) && $value >= $property->{minimum}
                && $value <= $property->{maximum};
            $args->{$key} = ref($value) ? $value->numify() : $value;
        } else {
            return rpc_error($id, -32602, "Invalid $key") unless is_string($value);
            my $bytes = encode('UTF-8', $value);
            return rpc_error($id, -32602, "Invalid $key length")
                if length($bytes) < ($property->{minLength} // 0)
                || length($bytes) > $property->{maxLength};
            return rpc_error($id, -32602, "Invalid $key")
                if ($key eq 'path' || $key eq 'command') && index($bytes, "\0") >= 0;
            $args->{$key} = $bytes;
        }
    }
    my $result;
    if ($name eq 'bash') {
        $result = $tool->[1]->($args);
    } else {
        my $expired = 0;
        local $SIG{ALRM} = sub { $expired = 1; die "tool timeout\n" };
        $result = eval {
            alarm(5);
            my $value = $tool->[1]->($args);
            alarm(0);
            $value;
        };
        alarm(0);
        $result //= $expired ? tool_result(0, 'timeout', 'File operation exceeded five seconds.')
            : tool_result(0, 'internal_error', 'File operation failed.');
    }
    return reply($id, 'result', $result);
}

sub request {
    my ($line) = @_;
    my $message = eval { $json->decode($line) };
    return rpc_error(undef, -32700, 'Invalid JSON') if $@;
    return rpc_error(undef, -32600, 'Invalid request')
        unless ref($message) eq 'HASH' && is_string($message->{jsonrpc})
        && $message->{jsonrpc} eq '2.0' && is_string($message->{method});
    my $method = $message->{method};
    if (!exists $message->{id}) {
        $initialized = 1 if defined($protocol) && $method eq 'notifications/initialized';
        return;
    }
    my $id = $message->{id};
    return rpc_error(undef, -32600, 'Invalid request ID')
        unless (is_string($id) && length(encode('UTF-8', $id)) <= 128)
        || (is_integer($id) && $id >= -MAX_NUMERIC_ID && $id <= MAX_NUMERIC_ID);
    $id = $id->numify() if ref($id);
    return rpc_error($id, -32602, 'Parameters must be an object')
        if exists($message->{params}) && ref($message->{params}) ne 'HASH';
    my $params = $message->{params} // {};
    if ($method eq 'ping') {
        return reply($id, 'result', {});
    }
    if ($method eq 'initialize') {
        return rpc_error($id, -32600, 'Already initialized') if defined $protocol;
        my $version = $params->{protocolVersion};
        return rpc_error($id, -32602, 'Missing protocol version') unless is_string($version);
        $protocol = $supported{$version} ? $version : LATEST_PROTOCOL;
        return reply($id, 'result', {
            protocolVersion => $protocol,
            capabilities => { tools => {} },
            serverInfo => { name => 'voff-proof-tools', version => '1.0.0' },
        });
    }
    return rpc_error($id, -32601, 'Unknown method')
        unless $method eq 'tools/list' || $method eq 'tools/call';
    return rpc_error($id, -32002, 'Tools require initialization') unless $initialized;
    if ($method eq 'tools/list') {
        return rpc_error($id, -32602, 'Unknown page cursor') if exists $params->{cursor};
        return reply($id, 'result', { tools => [map { $_->[0] } @tools] });
    }
    return call_tool($id, $params);
}

# An overlong frame closes the connection. The server never buffers an
# unbounded line or tries to interpret its tail as another request.
my $buffer = '';
while (1) {
    my $count = sysread STDIN, my $chunk, 8192;
    next if !defined($count) && $! == EINTR;
    exit 1 unless defined $count;
    if (!$count) {
        rpc_error(undef, -32700, 'Missing request newline') if length $buffer;
        last;
    }
    $buffer .= $chunk;
    while ((my $newline = index($buffer, "\n")) >= 0) {
        if ($newline > REQUEST_LIMIT) {
            rpc_error(undef, -32600, 'Request exceeds 512 KiB');
            exit 1;
        }
        my $line = substr($buffer, 0, $newline + 1, '');
        chop $line;
        request($line);
    }
    if (length($buffer) > REQUEST_LIMIT) {
        rpc_error(undef, -32600, 'Request exceeds 512 KiB');
        exit 1;
    }
}
