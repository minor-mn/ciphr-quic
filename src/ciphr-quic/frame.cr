require "./wire"

module Ciphr::QUIC
  # The frames of packets (RFC 9000, section 19).
  #
  # :nodoc:
  module Frame
    # *count* bytes of zeros
    record Padding, count : Int32
    record Ping

    # *ranges* are the first and the last number of each run of packets that
    # were received, the largest first. *delay* is as it is on the wire.
    record Ack, ranges : Array({UInt64, UInt64}), delay : UInt64 do
      def largest : UInt64
        ranges.first[1]
      end
    end

    record ResetStream, stream : UInt64, code : UInt64, final_size : UInt64
    record StopSending, stream : UInt64, code : UInt64
    record Crypto, offset : UInt64, data : Bytes
    record NewToken, token : Bytes
    record Stream, stream : UInt64, offset : UInt64, data : Bytes, fin : Bool
    record MaxData, limit : UInt64
    record MaxStreamData, stream : UInt64, limit : UInt64
    record MaxStreams, bidirectional : Bool, limit : UInt64
    record DataBlocked, limit : UInt64
    record StreamDataBlocked, stream : UInt64, limit : UInt64
    record StreamsBlocked, bidirectional : Bool, limit : UInt64
    record NewConnectionID, sequence : UInt64, retire_prior_to : UInt64, id : Bytes, reset_token : Bytes
    record RetireConnectionID, sequence : UInt64
    record PathChallenge, data : Bytes
    record PathResponse, data : Bytes

    # *frame_type* is the type of the frame that was wrong, unless the code is
    # of the *application*.
    record ConnectionClose, code : UInt64, frame_type : UInt64, reason : String, application : Bool
    record HandshakeDone

    alias Any = Padding | Ping | Ack | ResetStream | StopSending | Crypto | NewToken | Stream | MaxData |
                MaxStreamData | MaxStreams | DataBlocked | StreamDataBlocked | StreamsBlocked | NewConnectionID |
                RetireConnectionID | PathChallenge | PathResponse | ConnectionClose | HandshakeDone

    # The most ranges of an ACK that are read. A peer could otherwise have
    # very many handled.
    MAX_ACK_RANGES = 256

    # Whether the peer has to acknowledge a packet with *frame* (RFC 9002,
    # section 2).
    def self.ack_eliciting?(frame : Any) : Bool
      !(frame.is_a?(Ack) || frame.is_a?(Padding) || frame.is_a?(ConnectionClose))
    end

    # The bytes that a STREAM frame takes besides its data.
    def self.stream_overhead(stream : UInt64, offset : UInt64, size : Int32) : Int32
      1 + Writer.varint_size(stream) + (offset == 0 ? 0 : Writer.varint_size(offset)) + Writer.varint_size(size.to_u64)
    end

    def self.crypto_overhead(offset : UInt64, size : Int32) : Int32
      1 + Writer.varint_size(offset) + Writer.varint_size(size.to_u64)
    end

    # Reads all frames of the payload of a packet.
    def self.parse(payload : Bytes) : Array(Any)
      raise Error.new("a packet without frames") if payload.empty?
      frames = [] of Any
      reader = Reader.new(payload)
      until reader.empty?
        frames << read(reader)
      end
      frames
    end

    def self.read(reader : Reader) : Any
      type = reader.varint
      case type
      when 0x00
        count = 1
        while !reader.empty? && reader.bytes[0] == 0
          reader.uint8
          count += 1
        end
        Padding.new(count)
      when 0x01       then Ping.new
      when 0x02, 0x03 then read_ack(reader, type == 0x03)
      when 0x04       then ResetStream.new(reader.varint, reader.varint, reader.varint)
      when 0x05       then StopSending.new(reader.varint, reader.varint)
      when 0x06       then Crypto.new(reader.varint, reader.vector)
      when 0x07       then NewToken.new(reader.vector)
      when 0x08..0x0f
        stream = reader.varint
        offset = type & 0x04 != 0 ? reader.varint : 0_u64
        data = type & 0x02 != 0 ? reader.vector : reader.bytes(reader.bytes.size)
        raise Error.new("data past the largest offset", TransportError::FrameEncodingError) if offset + data.size > MAX_VARINT
        Stream.new(stream, offset, data, type & 0x01 != 0)
      when 0x10       then MaxData.new(reader.varint)
      when 0x11       then MaxStreamData.new(reader.varint, reader.varint)
      when 0x12, 0x13 then MaxStreams.new(type == 0x12, stream_count(reader))
      when 0x14       then DataBlocked.new(reader.varint)
      when 0x15       then StreamDataBlocked.new(reader.varint, reader.varint)
      when 0x16, 0x17 then StreamsBlocked.new(type == 0x16, stream_count(reader))
      when 0x18
        sequence, retire = reader.varint, reader.varint
        size = reader.uint8
        unless 1 <= size <= 20 && retire <= sequence
          raise Error.new("invalid NEW_CONNECTION_ID", TransportError::FrameEncodingError)
        end
        NewConnectionID.new(sequence, retire, reader.bytes(size), reader.bytes(16))
      when 0x19 then RetireConnectionID.new(reader.varint)
      when 0x1a then PathChallenge.new(reader.bytes(8))
      when 0x1b then PathResponse.new(reader.bytes(8))
      when 0x1c then ConnectionClose.new(reader.varint, reader.varint, String.new(reader.vector).scrub, false)
      when 0x1d then ConnectionClose.new(reader.varint, 0_u64, String.new(reader.vector).scrub, true)
      when 0x1e then HandshakeDone.new
      else           raise Error.new("unknown frame type #{type}", TransportError::FrameEncodingError)
      end
    end

    private def self.stream_count(reader : Reader) : UInt64
      count = reader.varint
      raise Error.new("too many streams", TransportError::FrameEncodingError) if count > (1_u64 << 60)
      count
    end

    private def self.read_ack(reader : Reader, ecn : Bool) : Ack
      largest = reader.varint
      delay = reader.varint
      count = reader.varint
      first = reader.varint
      raise Error.new("invalid ACK", TransportError::FrameEncodingError) if first > largest
      smallest = largest - first
      ranges = [{smallest, largest}]
      count.times do
        gap, size = reader.varint, reader.varint
        raise Error.new("invalid ACK", TransportError::FrameEncodingError) if gap + 2 > smallest
        largest = smallest - gap - 2
        raise Error.new("invalid ACK", TransportError::FrameEncodingError) if size > largest
        smallest = largest - size
        ranges << {smallest, largest} if ranges.size < MAX_ACK_RANGES
      end
      3.times { reader.varint } if ecn
      Ack.new(ranges, delay)
    end

    def self.write(writer : Writer, frame : Any) : Nil
      case frame
      in Padding
        frame.count.times { writer.uint8(0) }
      in Ping
        writer.uint8(0x01)
      in Ack
        writer.uint8(0x02)
        writer.varint(frame.largest)
        writer.varint(frame.delay)
        writer.varint(frame.ranges.size - 1)
        writer.varint(frame.ranges.first[1] - frame.ranges.first[0])
        frame.ranges.each_cons_pair do |above, below|
          writer.varint(above[0] - below[1] - 2)
          writer.varint(below[1] - below[0])
        end
      in ResetStream
        writer.uint8(0x04)
        writer.varint(frame.stream)
        writer.varint(frame.code)
        writer.varint(frame.final_size)
      in StopSending
        writer.uint8(0x05)
        writer.varint(frame.stream)
        writer.varint(frame.code)
      in Crypto
        writer.uint8(0x06)
        writer.varint(frame.offset)
        writer.vector(frame.data)
      in NewToken
        writer.uint8(0x07)
        writer.vector(frame.token)
      in Stream
        writer.uint8(0x0a | (frame.offset == 0 ? 0 : 0x04) | (frame.fin ? 0x01 : 0))
        writer.varint(frame.stream)
        writer.varint(frame.offset) unless frame.offset == 0
        writer.vector(frame.data)
      in MaxData
        writer.uint8(0x10)
        writer.varint(frame.limit)
      in MaxStreamData
        writer.uint8(0x11)
        writer.varint(frame.stream)
        writer.varint(frame.limit)
      in MaxStreams
        writer.uint8(frame.bidirectional ? 0x12 : 0x13)
        writer.varint(frame.limit)
      in DataBlocked
        writer.uint8(0x14)
        writer.varint(frame.limit)
      in StreamDataBlocked
        writer.uint8(0x15)
        writer.varint(frame.stream)
        writer.varint(frame.limit)
      in StreamsBlocked
        writer.uint8(frame.bidirectional ? 0x16 : 0x17)
        writer.varint(frame.limit)
      in NewConnectionID
        writer.uint8(0x18)
        writer.varint(frame.sequence)
        writer.varint(frame.retire_prior_to)
        writer.uint8(frame.id.size)
        writer.bytes(frame.id)
        writer.bytes(frame.reset_token)
      in RetireConnectionID
        writer.uint8(0x19)
        writer.varint(frame.sequence)
      in PathChallenge
        writer.uint8(0x1a)
        writer.bytes(frame.data)
      in PathResponse
        writer.uint8(0x1b)
        writer.bytes(frame.data)
      in ConnectionClose
        writer.uint8(frame.application ? 0x1d : 0x1c)
        writer.varint(frame.code)
        writer.varint(frame.frame_type) unless frame.application
        writer.vector(frame.reason.to_slice)
      in HandshakeDone
        writer.uint8(0x1e)
      end
    end
  end
end
