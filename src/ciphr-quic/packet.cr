require "ciphr-tls/key_schedule"
require "./wire"

module Ciphr::QUIC
  # The only version of QUIC that is spoken here.
  VERSION_1 = 1_u32

  # :nodoc:
  enum PacketType
    Initial
    ZeroRTT
    Handshake
    Retry
    OneRTT

    def long? : Bool
      !one_rtt?
    end
  end

  # The keys of one direction for the packets of one kind (RFC 9001, section 5).
  #
  # :nodoc:
  class Keys
    private INITIAL_SALT = "38762cf7f55934b34d179ae6a4c80cadccbb7f0a".hexbytes

    TAG_SIZE    = 16
    SAMPLE_SIZE = 16

    getter suite : TLS::CipherSuite
    getter secret : Bytes

    @cipher : AESGCM | ChaCha20Poly1305
    @iv : Bytes
    @header_key : Bytes
    # Absent for ChaCha20, which needs the key only.
    @header_cipher : AESGCM | Bytes

    # The keys of the Initial packets that the client sends, or else of those
    # that the server sends. *destination* is the first destination connection
    # ID of the client.
    def self.initial(destination : Bytes, client : Bool) : Keys
      algorithm = Algorithm::SHA256
      initial = HKDF.extract(algorithm, INITIAL_SALT, destination)
      secret = TLS::KeySchedule.expand_label(algorithm, initial, client ? "client in" : "server in", Bytes.empty, 32)
      new(TLS::CipherSuite::TLS_AES_128_GCM_SHA256, secret)
    end

    # Raises `NotImplementedError` for a suite with AES on a CPU without the
    # instructions for it, which is so for the Initial packets.
    def initialize(@suite : TLS::CipherSuite, @secret : Bytes, header_key : Bytes = Bytes.empty)
      algorithm = @suite.algorithm
      @cipher = @suite.cipher(TLS::KeySchedule.expand_label(algorithm, @secret, "quic key", Bytes.empty, @suite.key_size))
      @iv = TLS::KeySchedule.expand_label(algorithm, @secret, "quic iv", Bytes.empty, 12)
      if header_key.empty?
        header_key = TLS::KeySchedule.expand_label(algorithm, @secret, "quic hp", Bytes.empty, @suite.key_size)
      end
      @header_key = header_key
      cipher = @suite.cipher(header_key)
      @header_cipher = cipher.is_a?(AESGCM) ? cipher : header_key
    end

    # The keys after these (RFC 9001, section 6). Those for headers stay.
    def next : Keys
      algorithm = @suite.algorithm
      secret = TLS::KeySchedule.expand_label(algorithm, @secret, "quic ku", Bytes.empty, @secret.size)
      Keys.new(@suite, secret, @header_key)
    end

    # Returns the ciphertext with its tag.
    def seal(number : UInt64, header : Bytes, payload : Bytes) : Bytes
      ciphertext, tag = @cipher.encrypt(nonce(number), payload, header)
      Slice.join({ciphertext, tag})
    end

    # Raises `AuthenticationError`.
    def open(number : UInt64, header : Bytes, ciphertext : Bytes) : Bytes
      raise AuthenticationError.new if ciphertext.size < TAG_SIZE
      size = ciphertext.size - TAG_SIZE
      @cipher.decrypt(nonce(number), ciphertext[0, size], ciphertext[size, TAG_SIZE], header)
    end

    # The 5 bytes that protect a header, from 16 bytes of the ciphertext.
    def mask(sample : Bytes) : Bytes
      case cipher = @header_cipher
      in AESGCM
        cipher.encrypt_block(sample)[0, 5]
      in Bytes
        counter = IO::ByteFormat::LittleEndian.decode(UInt32, sample[0, 4])
        ChaCha20Poly1305.key_stream(cipher, sample[4, 12], counter, 5)
      end
    end

    private def nonce(number : UInt64) : Bytes
      nonce = @iv.dup
      8.times { |i| nonce[11 - i] ^= (number >> (8 * i)).to_u8! }
      nonce
    end

    def inspect(io : IO) : Nil
      io << "#<" << self.class << ' ' << @suite << '>'
    end
  end

  # Packets as they are in datagrams (RFC 9000, section 17).
  #
  # :nodoc:
  module Packet
    # What can be read of a packet without its keys. *size* is that of the
    # whole packet, and *number_offset* where its packet number is.
    record Header,
      type : PacketType,
      version : UInt32,
      destination : Bytes,
      source : Bytes,
      token : Bytes,
      number_offset : Int32,
      size : Int32

    MAX_CONNECTION_ID_SIZE = 20

    # The bytes that a packet takes besides its payload: for the long header
    # of *type*, or for the short one.
    def self.overhead(type : PacketType, destination : Bytes, source : Bytes, token : Bytes, number_size : Int32 = 4) : Int32
      size = 1 + destination.size + number_size + Keys::TAG_SIZE
      return size unless type.long?
      size += 4 + 1 + 1 + source.size + 2
      size += Writer.varint_size(token.size.to_u64) + token.size if type.initial?
      size
    end

    # The bytes that the packet number *number* needs, so that the peer can
    # tell it from the others that it may expect (RFC 9000, appendix A.2).
    # *acknowledged* is the largest that the peer has acknowledged, or -1.
    def self.number_size(number : UInt64, acknowledged : Int64) : Int32
      range = acknowledged < 0 ? number + 1 : number - acknowledged.to_u64
      range < 0x80 ? 1 : range < 0x8000 ? 2 : range < 0x80_0000 ? 3 : 4
    end

    # Returns a protected packet. *payload* is made of frames.
    def self.encode(type : PacketType, destination : Bytes, source : Bytes, token : Bytes, number : UInt64,
                    payload : Bytes, keys : Keys, key_phase : Bool = false, number_size : Int32 = 4) : Bytes
      # The header protection needs 4 bytes after the start of the number.
      if payload.size + number_size < 4
        padded = Bytes.new(4 - number_size)
        payload.copy_to(padded)
        payload = padded
      end

      header = Writer.build do |writer|
        if type.long?
          writer.uint8(0xc0 | type.value << 4 | (number_size - 1))
          writer.uint32(VERSION_1)
          writer.uint8(destination.size)
          writer.bytes(destination)
          writer.uint8(source.size)
          writer.bytes(source)
          writer.vector(token) if type.initial?
          writer.varint((number_size + payload.size + Keys::TAG_SIZE).to_u64, 2)
        else
          writer.uint8(0x40 | (key_phase ? 0x04 : 0) | (number_size - 1))
          writer.bytes(destination)
        end
        number_size.times { |i| writer.uint8((number >> (8 * (number_size - 1 - i))).to_u8!) }
      end

      packet = Slice.join({header, keys.seal(number, header, payload)})
      number_offset = header.size - number_size
      mask = keys.mask(packet[number_offset + 4, Keys::SAMPLE_SIZE])
      packet[0] ^= mask[0] & (type.long? ? 0x0f : 0x1f)
      number_size.times { |i| packet[number_offset + i] ^= mask[1 + i] }
      packet
    end

    # Reads the header of the first packet in *datagram*. Short headers have
    # destinations of *id_size* bytes. Raises `Error` if it is malformed.
    def self.header(datagram : Bytes, id_size : Int32) : Header
      reader = Reader.new(datagram)
      first = reader.uint8
      if first & 0x80 == 0
        raise Error.new("not a packet of QUIC") if first & 0x40 == 0
        destination = reader.bytes(id_size)
        return Header.new(PacketType::OneRTT, VERSION_1, destination, Bytes.empty, Bytes.empty, 1 + id_size, datagram.size)
      end

      version = reader.uint32
      destination = connection_id(reader, version)
      source = connection_id(reader, version)
      type = PacketType.new((first.to_i >> 4) & 3)
      # The rest depends on the version. A packet of version 0 has the
      # versions of the server.
      if version != VERSION_1 || type.retry?
        return Header.new(type, version, destination, source, Bytes.empty, datagram.size - reader.bytes.size, datagram.size)
      end
      raise Error.new("not a packet of QUIC") if first & 0x40 == 0

      token = type.initial? ? reader.vector : Bytes.empty
      length = reader.varint
      offset = datagram.size - reader.bytes.size
      raise Error.new("truncated packet") if length > reader.bytes.size
      Header.new(type, version, destination, source, token, offset, offset + length.to_i)
    end

    private def self.connection_id(reader : Reader, version : UInt32) : Bytes
      size = reader.uint8
      raise Error.new("invalid connection ID") if size > MAX_CONNECTION_ID_SIZE && version == VERSION_1
      reader.bytes(size)
    end

    # Removes the protection of the header of *packet*, in place. Returns the
    # packet number and the size of the header, or 0 and 0 if the packet is too
    # short. *largest* is the largest number that was received, or -1.
    def self.unmask(packet : Bytes, header : Header, keys : Keys, largest : Int64) : {UInt64, Int32}
      offset = header.number_offset
      return {0_u64, 0} if packet.size < offset + 4 + Keys::SAMPLE_SIZE
      mask = keys.mask(packet[offset + 4, Keys::SAMPLE_SIZE])
      packet[0] ^= mask[0] & (header.type.long? ? 0x0f : 0x1f)
      size = (packet[0] & 3).to_i + 1
      truncated = 0_u64
      size.times do |i|
        packet[offset + i] ^= mask[1 + i]
        truncated = truncated << 8 | packet[offset + i]
      end
      {number(truncated, size, largest), offset + size}
    end

    # The whole packet number for its last bytes (RFC 9000, appendix A.3).
    def self.number(truncated : UInt64, size : Int32, largest : Int64) : UInt64
      expected = (largest + 1).to_u64
      window = 1_u64 << (8 * size)
      half = window // 2
      candidate = (expected & ~(window - 1)) | truncated
      if candidate + half <= expected && candidate < (1_u64 << 62) - window
        candidate + window
      elsif candidate > expected + half && candidate >= window
        candidate - window
      else
        candidate
      end
    end
  end
end
