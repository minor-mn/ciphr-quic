require "./ciphr-quic/*"

# QUIC version 1 (RFC 9000, RFC 9001 and RFC 9002).
module Ciphr::QUIC
  # Read from shard.yml at compile time.
  VERSION = {{ read_file("#{__DIR__}/../shard.yml").lines.find(&.starts_with?("version:")).split(":")[1].strip }}
end
