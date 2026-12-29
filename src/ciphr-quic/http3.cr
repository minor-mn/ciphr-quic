require "http/headers"
require "./connection"
require "./qpack"

module Ciphr::QUIC
  # HTTP/3 (RFC 9114) as far as a tunnel needs it: requests with the method
  # CONNECT and a protocol (RFC 9220), their answers, and streams of other
  # kinds that the protocol in the tunnel opens beside them.
  #
  # There are no pushes and no priorities, and the fields are sent and read
  # without a dynamic table (RFC 9204).
  module HTTP3
    # The name of HTTP/3 for TLS (ALPN).
    PROTOCOL = "h3"

    # RFC 9114, section 8.1
    enum ErrorCode : UInt64
      NoError              = 0x100
      GeneralProtocolError = 0x101
      InternalError        = 0x102
      StreamCreationError  = 0x103
      ClosedCriticalStream = 0x104
      FrameUnexpected      = 0x105
      FrameError           = 0x106
      ExcessiveLoad        = 0x107
      IDError              = 0x108
      SettingsError        = 0x109
      MissingSettings      = 0x10a
      RequestRejected      = 0x10b
      RequestCancelled     = 0x10c
      RequestIncomplete    = 0x10d
      MessageError         = 0x10e
      ConnectError         = 0x10f
      VersionFallback      = 0x110
    end

    # The types of frames and of streams in one direction (RFC 9114, sections
    # 7.2 and 6.2), and the settings (section 7.2.4.1, and RFC 9220).
    private FRAME_DATA               = 0x00_u64
    private FRAME_HEADERS            = 0x01_u64
    private FRAME_SETTINGS           = 0x04_u64
    private FRAME_GOAWAY             = 0x07_u64
    private STREAM_CONTROL           = 0x00_u64
    private STREAM_PUSH              = 0x01_u64
    private STREAM_ENCODER           = 0x02_u64
    private STREAM_DECODER           = 0x03_u64
    private SETTING_TABLE_CAPACITY   = 0x01_u64
    private SETTING_CONNECT_PROTOCOL = 0x08_u64
    private HTTP2_FRAMES             = {0x02_u64, 0x06_u64, 0x08_u64, 0x09_u64}
    private HTTP2_SETTINGS           = {0x02_u64, 0x03_u64, 0x04_u64, 0x05_u64}

    # The largest frame with fields or settings that is read.
    MAX_FRAME_SIZE = 64 * 1024

    # A request of a client. `#respond` answers it, and after that `#stream`
    # is the tunnel if the answer was that there is one.
    class Request
      getter method : String

      # The value of `:protocol`, or nothing.
      getter protocol : String
      getter scheme : String
      getter authority : String

      # The path with the query.
      getter path : String
      getter headers : HTTP::Headers
      getter stream : Stream

      # :nodoc:
      def initialize(@stream : Stream, @method : String, @protocol : String, @scheme : String, @authority : String,
                     @path : String, @headers : HTTP::Headers)
      end

      # Sends the start of the answer. The stream stays open.
      def respond(status : Int32, headers : HTTP::Headers = HTTP::Headers.new) : Nil
        fields = [{":status", status.to_s}]
        HTTP3.add(fields, headers)
        HTTP3.write_frame(@stream, FRAME_HEADERS, QPACK.encode(fields))
      end
    end

    # The answer to a request. *stream* is the tunnel if the status says that
    # there is one.
    record Response, status : Int32, headers : HTTP::Headers, stream : Stream

    # The HTTP/3 of one connection of QUIC, of a client or of a server.
    class Connection
      getter quic : QUIC::Connection

      @requests = Channel(Request).new(16)
      @streams = Channel({UInt64, Stream}).new(128)
      @settings = Channel(Nil).new
      @settings_received = false
      @connect_protocol = false
      @control = false

      # Starts HTTP/3 on *quic*, whose handshake is complete.
      def initialize(@quic : QUIC::Connection)
        control = @quic.open_stream(bidirectional: false)
        settings = Writer.build do |writer|
          next if @quic.client?
          writer.varint(SETTING_CONNECT_PROTOCOL)
          writer.varint(1_u64)
        end
        control.write(Writer.build do |writer|
          writer.varint(STREAM_CONTROL)
          writer.varint(FRAME_SETTINGS)
          writer.varint(settings.size)
          writer.bytes(settings)
        end)
        @own_control = control
        spawn(name: "ciphr-http3") { accept_streams }
      end

      @own_control : Stream

      # Waits for the next request, for a server. Raises `IO::Error` when the
      # connection has ended.
      def accept : Request
        @requests.receive? || raise @quic.error
      end

      # Waits for the next stream in both directions that is not a request:
      # it has started with a number that is not a type of frame of HTTP/3,
      # which is returned with it. Raises `IO::Error` when the connection has
      # ended.
      def accept_stream : {UInt64, Stream}
        @streams.receive? || raise @quic.error
      end

      # Opens a stream in both directions that starts with *type*, which is
      # not a request.
      def open_stream(type : UInt64) : Stream
        stream = @quic.open_stream
        stream.write(Writer.build(&.varint(type)))
        stream
      end

      # Asks the server for a tunnel of *protocol* (RFC 9220), and waits for
      # the answer.
      #
      # Raises `Error` if the server does not have such tunnels.
      def connect(authority : String, path : String, protocol : String,
                  headers : HTTP::Headers = HTTP::Headers.new) : Response
        wait_settings
        unless @connect_protocol
          raise Error.new("the server has no tunnels over HTTP/3", ErrorCode::NoError.value, application: true)
        end
        fields = [{":method", "CONNECT"}, {":protocol", protocol}, {":scheme", "https"},
                  {":authority", authority}, {":path", path}]
        HTTP3.add(fields, headers)
        stream = @quic.open_stream
        HTTP3.write_frame(stream, FRAME_HEADERS, QPACK.encode(fields))

        fields = read_fields(stream)
        code = 0
        fields.each { |name, value| code = value.to_i? || 0 if name == ":status" }
        raise failure(ErrorCode::MessageError, "an answer without a status") unless 100 <= code <= 599
        Response.new(code, HTTP3.headers(fields), stream)
      rescue ArgumentError
        raise failure(ErrorCode::MessageError, "an answer with wrong fields")
      end

      # Waits until the settings of the peer have arrived. Raises `IO::Error`
      # if the connection ends before that.
      def wait_settings : Nil
        @settings.receive? unless @settings_received
        raise @quic.error unless @settings_received
      end

      # Whether the peer takes requests for tunnels (RFC 9220), once its
      # settings have arrived.
      def connect_protocol? : Bool
        @connect_protocol
      end

      # Ends the connection of QUIC.
      def close(code : ErrorCode = ErrorCode::NoError, reason : String = "") : Nil
        @quic.close(code.value, reason)
        @requests.close
        @streams.close
        @settings.close
      end

      def closed? : Bool
        @quic.closed?
      end

      private def failure(code : ErrorCode, message : String) : Error
        close(code, message)
        Error.new(message, code.value, application: true)
      end

      private def accept_streams : Nil
        loop do
          stream = @quic.accept_stream
          spawn(name: "ciphr-http3-stream") { start(stream) }
        end
      rescue IO::Error
        @requests.close
        @streams.close
        @settings.close
      end

      private def start(stream : Stream) : Nil
        stream.bidirectional? ? start_request(stream) : start_one_way(stream)
      rescue Channel::ClosedError
      rescue error : Error
        # Of the connection, or of this stream alone
        if error.code == QPACK::DECOMPRESSION_FAILED && !error.remote?
          close(ErrorCode::GeneralProtocolError, "fields that cannot be read")
        end
      rescue IO::Error
        # The peer has ended the stream too early.
        stream.reset(ErrorCode::RequestIncomplete.value) if stream.writable?
        stream.stop_reading(ErrorCode::RequestIncomplete.value)
      end

      private def start_request(stream : Stream) : Nil
        type = HTTP3.read_varint(stream)
        unless type == FRAME_HEADERS
          raise failure(ErrorCode::FrameUnexpected, "a frame before the fields") if type <= 0x0d
          @streams.send({type, stream})
          return
        end
        raise failure(ErrorCode::StreamCreationError, "a request from a server") if @quic.client?

        fields = QPACK.decode(read_payload(stream))
        values = {} of String => String
        fields.each do |name, value|
          next unless name.starts_with?(':')
          # No name twice, and none that is not of a request
          unless {":method", ":protocol", ":scheme", ":authority", ":path"}.includes?(name) && !values.has_key?(name)
            return reject(stream)
          end
          values[name] = value
        end
        method = values[":method"]? || ""
        return reject(stream) if method.empty?
        if method != "CONNECT" || values.has_key?(":protocol")
          return reject(stream) unless values.has_key?(":scheme") && !values.fetch(":path", "").empty?
        end
        headers = begin
          HTTP3.headers(fields)
        rescue ArgumentError
          return reject(stream)
        end
        @requests.send(Request.new(stream, method, values.fetch(":protocol", ""), values.fetch(":scheme", ""),
          values.fetch(":authority", ""), values.fetch(":path", ""), headers))
      end

      # RFC 9114, section 4.1.2
      private def reject(stream : Stream) : Nil
        stream.reset(ErrorCode::MessageError.value)
        stream.stop_reading(ErrorCode::MessageError.value)
      end

      # Reads frames up to one with fields, and returns those.
      private def read_fields(stream : Stream) : Array({String, String})
        loop do
          type = HTTP3.read_varint(stream)
          return QPACK.decode(read_payload(stream)) if type == FRAME_HEADERS
          if type == FRAME_DATA || type == FRAME_SETTINGS || type == FRAME_GOAWAY || HTTP2_FRAMES.includes?(type)
            raise failure(ErrorCode::FrameUnexpected, "a frame before the fields")
          end
          skip(stream, HTTP3.read_varint(stream))
        end
      end

      private def read_payload(stream : Stream) : Bytes
        size = HTTP3.read_varint(stream)
        raise failure(ErrorCode::ExcessiveLoad, "a frame that is too large") if size > MAX_FRAME_SIZE
        payload = Bytes.new(size.to_i)
        stream.read_fully(payload)
        payload
      end

      private def skip(stream : Stream, size : UInt64) : Nil
        buffer = uninitialized UInt8[1024]
        while size > 0
          part = buffer.to_slice[0, Math.min(size, 1024_u64).to_i]
          stream.read_fully(part)
          size -= part.size
        end
      end

      private def start_one_way(stream : Stream) : Nil
        case HTTP3.read_varint(stream)
        when STREAM_CONTROL
          raise failure(ErrorCode::StreamCreationError, "two control streams") if @control
          @control = true
          begin
            read_control(stream)
          rescue IO::EOFError
            raise failure(ErrorCode::ClosedCriticalStream, "the control stream has ended")
          end
        when STREAM_ENCODER, STREAM_DECODER
          # Without a dynamic table, there is nothing to tell.
          buffer = Bytes.new(256)
          while stream.read(buffer) > 0
          end
        when STREAM_PUSH
          raise failure(@quic.client? ? ErrorCode::IDError : ErrorCode::StreamCreationError, "a push that nobody asked for")
        else
          stream.stop_reading(ErrorCode::StreamCreationError.value)
        end
      end

      private def read_control(stream : Stream) : Nil
        unless HTTP3.read_varint(stream) == FRAME_SETTINGS
          raise failure(ErrorCode::MissingSettings, "no settings at the start")
        end
        reader = Reader.new(read_payload(stream))
        seen = Set(UInt64).new
        until reader.empty?
          name = reader.varint
          value = reader.varint
          raise failure(ErrorCode::SettingsError, "a setting twice or of HTTP/2") if HTTP2_SETTINGS.includes?(name) || !seen.add?(name)
          next unless name == SETTING_CONNECT_PROTOCOL
          raise failure(ErrorCode::SettingsError, "a wrong setting") if value > 1
          @connect_protocol = value == 1
        end
        @settings_received = true
        @settings.close

        loop do
          type = HTTP3.read_varint(stream)
          if type == FRAME_DATA || type == FRAME_HEADERS || type == FRAME_SETTINGS || HTTP2_FRAMES.includes?(type)
            raise failure(ErrorCode::FrameUnexpected, "a frame that is not for the control stream")
          end
          skip(stream, HTTP3.read_varint(stream))
        end
      rescue error : Error
        raise error if error.application?
        raise failure(ErrorCode::FrameError, "settings that cannot be read")
      end
    end

    # :nodoc:
    def self.read_varint(io : IO) : UInt64
      first = io.read_byte || raise IO::EOFError.new
      value = (first & 0x3f).to_u64
      ((1 << (first >> 6)) - 1).times do
        value = value << 8 | (io.read_byte || raise IO::EOFError.new)
      end
      value
    end

    # :nodoc:
    def self.write_frame(io : IO, type : UInt64, payload : Bytes) : Nil
      io.write(Writer.build do |writer|
        writer.varint(type)
        writer.varint(payload.size)
        writer.bytes(payload)
      end)
    end

    # Adds *headers* to *fields*, with their names in lower case.
    #
    # :nodoc:
    def self.add(fields : Array({String, String}), headers : HTTP::Headers) : Nil
      headers.each do |name, values|
        values.each { |value| fields << {name.downcase, value} }
      end
    end

    # The fields that are not about the message itself. Raises
    # `ArgumentError` for names and values that HTTP does not have.
    #
    # :nodoc:
    def self.headers(fields : Array({String, String})) : HTTP::Headers
      headers = HTTP::Headers.new
      fields.each do |name, value|
        next if name.starts_with?(':')
        raise ArgumentError.new("a name of a field with capital letters") if name.empty? || name.each_char.any?(&.ascii_uppercase?)
        headers.add(name, value)
      end
      headers
    end
  end
end
