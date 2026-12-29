module Ciphr::QUIC
  # Error codes of the transport (RFC 9000, section 20.1).
  enum TransportError : UInt64
    NoError                 =    0
    InternalError           =    1
    ConnectionRefused       =    2
    FlowControlError        =    3
    StreamLimitError        =    4
    StreamStateError        =    5
    FinalSizeError          =    6
    FrameEncodingError      =    7
    TransportParameterError =    8
    ConnectionIDLimitError  =    9
    ProtocolViolation       = 0x0a
    InvalidToken            = 0x0b
    ApplicationError        = 0x0c
    CryptoBufferExceeded    = 0x0d
    KeyUpdateError          = 0x0e
    AEADLimitReached        = 0x0f
    NoViablePath            = 0x10

    # The first of the codes for the alerts of TLS (RFC 9001, section 4.8)
    CryptoError = 0x100
  end

  # Raised when a connection fails or has ended.
  class Error < IO::Error
    # The code that the peer is or was told: one of `TransportError`, or
    # `TransportError::CryptoError` plus an alert of TLS, or a code of the
    # application.
    getter code : UInt64

    # Whether *code* is one of the application, like those of HTTP/3.
    getter? application : Bool

    # Whether the peer has ended the connection, and not this side.
    getter? remote : Bool

    def initialize(message : String, code : TransportError | UInt64 = TransportError::ProtocolViolation,
                   @application : Bool = false, @remote : Bool = false)
      super(message)
      @code = code.to_u64
    end
  end

  # The largest number of 62 bits (RFC 9000, section 16).
  MAX_VARINT = (1_u64 << 62) - 1

  # Decodes what packets and frames are made of. Raises `Error` at the end of
  # the data.
  #
  # :nodoc:
  class Reader
    getter bytes : Bytes

    def initialize(@bytes : Bytes)
    end

    def empty? : Bool
      @bytes.empty?
    end

    def bytes(size : Int) : Bytes
      raise Error.new("truncated data", TransportError::FrameEncodingError) if size < 0 || size > @bytes.size
      result = @bytes[0, size]
      @bytes += size
      result
    end

    # The next byte, which stays to be read.
    def peek : UInt8
      raise Error.new("truncated data", TransportError::FrameEncodingError) if @bytes.empty?
      @bytes[0]
    end

    def uint8 : UInt8
      bytes(1)[0]
    end

    def uint16 : UInt16
      IO::ByteFormat::BigEndian.decode(UInt16, bytes(2))
    end

    def uint32 : UInt32
      IO::ByteFormat::BigEndian.decode(UInt32, bytes(4))
    end

    # A number of 1, 2, 4 or 8 bytes, as its first two bits tell.
    def varint : UInt64
      first = uint8
      value = (first & 0x3f).to_u64
      ((1 << (first >> 6)) - 1).times { value = value << 8 | uint8 }
      value
    end

    # Bytes after their size.
    def vector : Bytes
      size = varint
      raise Error.new("truncated data", TransportError::FrameEncodingError) if size > @bytes.size
      bytes(size.to_i)
    end
  end

  # :nodoc:
  class Writer
    def self.build(&) : Bytes
      writer = new
      yield writer
      writer.to_slice
    end

    # The bytes that *value* takes as a number of variable size.
    def self.varint_size(value : UInt64) : Int32
      value < 0x40 ? 1 : value < 0x4000 ? 2 : value < 0x4000_0000 ? 4 : 8
    end

    def initialize
      @io = IO::Memory.new
    end

    def size : Int32
      @io.size
    end

    def bytes(value : Bytes) : Nil
      @io.write(value)
    end

    def uint8(value : Int) : Nil
      @io.write_byte(value.to_u8)
    end

    def uint16(value : Int) : Nil
      @io.write_bytes(value.to_u16, IO::ByteFormat::BigEndian)
    end

    def uint32(value : Int) : Nil
      @io.write_bytes(value.to_u32, IO::ByteFormat::BigEndian)
    end

    # In as few bytes as possible, or in *size* bytes.
    def varint(value : UInt64, size : Int32 = Writer.varint_size(value)) : Nil
      raise ArgumentError.new("number too large") if value > MAX_VARINT || size < Writer.varint_size(value)
      prefix = {1 => 0_u64, 2 => 1_u64, 4 => 2_u64, 8 => 3_u64}[size]
      value |= prefix << (8 * size - 2)
      size.times { |i| @io.write_byte((value >> (8 * (size - 1 - i))).to_u8!) }
    end

    def varint(value : Int) : Nil
      varint(value.to_u64)
    end

    def vector(value : Bytes) : Nil
      varint(value.size.to_u64)
      bytes(value)
    end

    def to_slice : Bytes
      @io.to_slice
    end
  end
end
