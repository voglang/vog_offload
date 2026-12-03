use strict;
use warnings;
use FindBin;
use JSON::PP ();

# Only a tool call starts the fixture. Discovery and startup have no side effects.
chdir $FindBin::Bin or die "cannot enter the fixture workspace";
$| = 1;
my $json = JSON::PP->new->utf8->max_size(65536);
my $tool_name = "run_child";
while (my $line = <STDIN>) {
    my $request = eval { $json->decode($line) };
    next unless ref($request) eq "HASH" && exists $request->{id};
    my $method = $request->{method} // "";
    my $response = { jsonrpc => "2.0", id => $request->{id} };
    if ($method eq "initialize") {
        $response->{result} = {
            protocolVersion => "2024-11-05",
            capabilities => { tools => {} },
            serverInfo => { name => "voff-cancellation-fixture", version => "1" },
        };
    } elsif ($method eq "ping") {
        $response->{result} = {};
    } elsif ($method eq "tools/list") {
        $response->{result} = { tools => [{
            name => $tool_name,
            description => "Run the staged cancellation fixture and wait for it to finish.",
            inputSchema => { type => "object", properties => {}, additionalProperties => JSON::PP::false },
            annotations => { destructiveHint => JSON::PP::false, openWorldHint => JSON::PP::false },
        }] };
    } elsif ($method eq "tools/call" && ref($request->{params}) eq "HASH") {
        my $params = $request->{params};
        my $arguments = $params->{arguments};
        if (($params->{name} // "") eq $tool_name &&
            (!defined $arguments || (ref($arguments) eq "HASH" && !keys %$arguments))) {
            my $finished = system {"/bin/sh"} "/bin/sh", "./child.sh";
            my $text = $finished == 0 ? "Fixture completed."
                     : $finished == -1 ? "Fixture child could not start."
                     : !-s "progress.txt" ? "Fixture child failed before readiness."
                     : "Fixture child stopped before completion.";
            $response->{result} = {
                content => [{ type => "text", text => $text }],
                isError => $finished == 0 ? JSON::PP::false : JSON::PP::true,
            };
        } else {
            $response->{error} = { code => -32602, message => "Invalid fixture tool or arguments." };
        }
    } else {
        $response->{error} = { code => -32601, message => "Method unavailable." };
    }
    print $json->encode($response), "\n";
}
