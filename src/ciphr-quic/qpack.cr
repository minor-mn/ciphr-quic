require "./huffman"
require "./wire"

module Ciphr::QUIC
  # The fields of HTTP messages as HTTP/3 has them (RFC 9204), without the
  # dynamic table: its size is 0 on both sides, so there is nothing to keep
  # between messages.
  #
  # :nodoc:
  module QPACK
    # RFC 9204, section 6
    DECOMPRESSION_FAILED = 0x200_u64

    MAX_FIELDS = 128
    MAX_STRING = 64 * 1024

    # RFC 9204, appendix A
    STATIC = [
      {":authority", ""},
      {":path", "/"},
      {"age", "0"},
      {"content-disposition", ""},
      {"content-length", "0"},
      {"cookie", ""},
      {"date", ""},
      {"etag", ""},
      {"if-modified-since", ""},
      {"if-none-match", ""},
      {"last-modified", ""},
      {"link", ""},
      {"location", ""},
      {"referer", ""},
      {"set-cookie", ""},
      {":method", "CONNECT"},
      {":method", "DELETE"},
      {":method", "GET"},
      {":method", "HEAD"},
      {":method", "OPTIONS"},
      {":method", "POST"},
      {":method", "PUT"},
      {":scheme", "http"},
      {":scheme", "https"},
      {":status", "103"},
      {":status", "200"},
      {":status", "304"},
      {":status", "404"},
      {":status", "503"},
      {"accept", "*/*"},
      {"accept", "application/dns-message"},
      {"accept-encoding", "gzip, deflate, br"},
      {"accept-ranges", "bytes"},
      {"access-control-allow-headers", "cache-control"},
      {"access-control-allow-headers", "content-type"},
      {"access-control-allow-origin", "*"},
      {"cache-control", "max-age=0"},
      {"cache-control", "max-age=2592000"},
      {"cache-control", "max-age=604800"},
      {"cache-control", "no-cache"},
      {"cache-control", "no-store"},
      {"cache-control", "public, max-age=31536000"},
      {"content-encoding", "br"},
      {"content-encoding", "gzip"},
      {"content-type", "application/dns-message"},
      {"content-type", "application/javascript"},
      {"content-type", "application/json"},
      {"content-type", "application/x-www-form-urlencoded"},
      {"content-type", "image/gif"},
      {"content-type", "image/jpeg"},
      {"content-type", "image/png"},
      {"content-type", "text/css"},
      {"content-type", "text/html; charset=utf-8"},
      {"content-type", "text/plain"},
      {"content-type", "text/plain;charset=utf-8"},
      {"range", "bytes=0-"},
      {"strict-transport-security", "max-age=31536000"},
      {"strict-transport-security", "max-age=31536000; includesubdomains"},
      {"strict-transport-security", "max-age=31536000; includesubdomains; preload"},
      {"vary", "accept-encoding"},
      {"vary", "origin"},
      {"x-content-type-options", "nosniff"},
      {"x-xss-protection", "1; mode=block"},
      {":status", "100"},
      {":status", "204"},
      {":status", "206"},
      {":status", "302"},
      {":status", "400"},
      {":status", "403"},
      {":status", "421"},
      {":status", "425"},
      {":status", "500"},
      {"accept-language", ""},
      {"access-control-allow-credentials", "FALSE"},
      {"access-control-allow-credentials", "TRUE"},
      {"access-control-allow-headers", "*"},
      {"access-control-allow-methods", "get"},
      {"access-control-allow-methods", "get, post, options"},
      {"access-control-allow-methods", "options"},
      {"access-control-expose-headers", "content-length"},
      {"access-control-request-headers", "content-type"},
      {"access-control-request-method", "get"},
      {"access-control-request-method", "post"},
      {"alt-svc", "clear"},
      {"authorization", ""},
      {"content-security-policy", "script-src 'none'; object-src 'none'; base-uri 'none'"},
      {"early-data", "1"},
      {"expect-ct", ""},
      {"forwarded", ""},
      {"if-range", ""},
      {"origin", ""},
      {"purpose", "prefetch"},
      {"server", ""},
      {"timing-allow-origin", "*"},
      {"upgrade-insecure-requests", "1"},
      {"user-agent", ""},
      {"x-forwarded-for", ""},
      {"x-frame-options", "deny"},
      {"x-frame-options", "sameorigin"},
    ]

    private EXACT = begin
      table = {} of {String, String} => Int32
      STATIC.each_with_index { |field, index| table[field] ||= index }
      table
    end

    private NAMES = begin
      table = {} of String => Int32
      STATIC.each_with_index { |field, index| table[field[0]] ||= index }
      table
    end

    def self.encode(fields : Array({String, String})) : Bytes
      io = IO::Memory.new
      # No entries of the dynamic table are needed, and the base is 0.
      io.write_byte(0_u8)
      io.write_byte(0_u8)
      fields.each do |name, value|
        if index = EXACT[{name, value}]?
          integer(io, 0xc0_u8, 6, index)
        elsif index = NAMES[name]?
          integer(io, 0x50_u8, 4, index)
          string(io, 7, value)
        else
          string(io, 3, name, 0x20_u8)
          string(io, 7, value)
        end
      end
      io.to_slice
    end

    # Raises `Error` with the code `DECOMPRESSION_FAILED` if *bytes* are not
    # fields that can be read without a dynamic table.
    def self.decode(bytes : Bytes) : Array({String, String})
      reader = Reader.new(bytes)
      fail("fields that need the dynamic table") unless integer(reader, 8) == 0
      integer(reader, 7)
      fields = [] of {String, String}
      until reader.empty?
        fail("too many fields") if fields.size == MAX_FIELDS
        first = reader.peek
        if first & 0x80 != 0
          fail("a field of the dynamic table") if first & 0x40 == 0
          fields << entry(integer(reader, 6))
        elsif first & 0x40 != 0
          fail("a name of the dynamic table") if first & 0x10 == 0
          name = entry(integer(reader, 4))[0]
          fields << {name, string(reader, 7)}
        elsif first & 0x20 != 0
          name = string(reader, 3)
          fields << {name, string(reader, 7)}
        else
          fail("a field of the dynamic table")
        end
      end
      fields
    rescue error : Error
      raise error if error.code == DECOMPRESSION_FAILED
      fail("fields that end too early")
    end

    private def self.fail(message : String) : NoReturn
      raise Error.new(message, DECOMPRESSION_FAILED, application: true)
    end

    private def self.entry(index : UInt64) : {String, String}
      fail("no such field in the static table") unless index < STATIC.size
      STATIC[index.to_i]
    end

    # RFC 7541, section 5.1
    private def self.integer(io : IO, flags : UInt8, prefix : Int32, value : Int) : Nil
      max = (1 << prefix) - 1
      if value < max
        io.write_byte(flags | value.to_u8)
        return
      end
      io.write_byte(flags | max.to_u8)
      value -= max
      while value >= 128
        io.write_byte((value & 0x7f | 0x80).to_u8)
        value >>= 7
      end
      io.write_byte(value.to_u8)
    end

    private def self.integer(reader : Reader, prefix : Int32) : UInt64
      max = (1_u64 << prefix) - 1
      value = reader.uint8.to_u64 & max
      return value if value < max
      shift = 0
      loop do
        byte = reader.uint8
        value += (byte & 0x7f).to_u64 << shift
        return value if byte & 0x80 == 0
        shift += 7
        fail("a number that is too large") if shift > 28
      end
    end

    # The flag for the Huffman code is the bit above the size, and is not
    # set: the strings are short, and the peer reads them either way.
    private def self.string(io : IO, prefix : Int32, value : String, flags : UInt8 = 0_u8) : Nil
      integer(io, flags, prefix, value.bytesize)
      io.write(value.to_slice)
    end

    private def self.string(reader : Reader, prefix : Int32) : String
      huffman = reader.peek & (1_u8 << prefix) != 0
      size = integer(reader, prefix)
      fail("a string that is too long") if size > MAX_STRING
      bytes = reader.bytes(size.to_i)
      bytes = Huffman.decode(bytes) if huffman
      String.new(bytes)
    rescue ArgumentError
      fail("a string that is not a Huffman code")
    end
  end
end
