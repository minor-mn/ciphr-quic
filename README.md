# ciphr-quic

QUIC and HTTP/3 in pure Crystal, on top of [ciphr](https://github.com/minor-mn/ciphr)
and [ciphr-tls](https://github.com/minor-mn/ciphr-tls). It has what a tunnel over
HTTP/3 needs, like SSH3, and not more.

- QUIC version 1 (RFC 9000, 9001, 9002) with CUBIC (RFC 9438), for clients and servers
- HTTP/3 (RFC 9114) with CONNECT and a protocol (RFC 9220)
- QPACK (RFC 9204) without the dynamic table

A connection goes on when the address of the client changes, as from one network to
another.

Not supported: 0-RTT, Retry, pushes and priorities of HTTP/3. The CPU must have AES.

## Installation

```yaml
dependencies:
  ciphr-quic:
    github: minor-mn/ciphr-quic
```

## QUIC

A server takes all its clients on one UDP socket. The block returns the certificates
as DER, its own first, and the key of that one, for each new client.

```crystal
require "ciphr-quic"

socket = UDPSocket.new
socket.bind("0.0.0.0", 4433)
server = Ciphr::QUIC::Server.new(socket, ["echo"]) { {[certificate], key} }

loop do
  connection = server.accept
  spawn do
    stream = connection.accept_stream
    IO.copy(stream, stream)
    stream.close_write
  end
end
```

```crystal
connection = Ciphr::QUIC::Client.connect("example.com", 4433, ["echo"])
stream = connection.open_stream
stream << "hello"
stream.close_write # the end of what this side sends
puts stream.gets_to_end
connection.close
```

A stream is an `IO`. `close_write` ends only its own direction, `close` both.
`Connection#export` returns the bytes of the TLS exporter.

## HTTP/3

```crystal
# Server
http = Ciphr::QUIC::HTTP3::Connection.new(server.accept)
request = http.accept
if request.method == "CONNECT" && request.protocol == "ssh3"
  request.respond(200)
  # request.stream is the tunnel
else
  request.respond(404)
  request.stream.close
end

# Client
quic = Ciphr::QUIC::Client.connect("example.com", 443, [Ciphr::QUIC::HTTP3::PROTOCOL])
http = Ciphr::QUIC::HTTP3::Connection.new(quic)
response = http.connect("example.com", "/ssh3-term?user=me", "ssh3",
  HTTP::Headers{"user-agent" => "example"})
response.status # => 200
```

Streams that do not start as a request, like the channels of SSH3, are opened with
`http.open_stream(type)` and arrive at `http.accept_stream` with their type.

## Development

```sh
crystal spec
```

## License

MIT
