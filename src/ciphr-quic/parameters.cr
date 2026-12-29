require "./wire"

module Ciphr::QUIC
  # The transport parameters of one side (RFC 9000, section 18), which go to
  # the other in the handshake of TLS.
  #
  # :nodoc:
  struct Parameters
    # Only from a server: the first destination of the client.
    property original_destination_connection_id = Bytes.empty
    property? has_original_destination_connection_id = false

    # Milliseconds without packets after which the connection ends, 0 for none.
    property max_idle_timeout = 0_u64

    # Only from a server
    property stateless_reset_token = Bytes.empty
    property max_udp_payload_size = 65527_u64
    property initial_max_data = 0_u64

    # For streams that the sender of the parameters has opened, that the
    # receiver has opened, and for those of one direction.
    property initial_max_stream_data_bidi_local = 0_u64
    property initial_max_stream_data_bidi_remote = 0_u64
    property initial_max_stream_data_uni = 0_u64

    # The streams that the receiver of the parameters may open.
    property initial_max_streams_bidi = 0_u64
    property initial_max_streams_uni = 0_u64

    property ack_delay_exponent = 3_u64

    # Milliseconds
    property max_ack_delay = 25_u64
    property? disable_active_migration = false
    property active_connection_id_limit = 2_u64

    # May be empty and present.
    property initial_source_connection_id = Bytes.empty
    property? has_initial_source_connection_id = false

    # Only from a server after a Retry
    property? retry_source_connection_id = false

    def self.decode(bytes : Bytes) : Parameters
      parameters = new
      seen = Set(UInt64).new
      reader = Reader.new(bytes)
      until reader.empty?
        id = reader.varint
        raise invalid("repeated transport parameter #{id}") unless seen.add?(id)
        value = reader.vector
        case id
        when 0x00
          parameters.original_destination_connection_id = connection_id(value)
          parameters.has_original_destination_connection_id = true
        when 0x01 then parameters.max_idle_timeout = number(value)
        when 0x02
          raise invalid("invalid stateless reset token") unless value.size == 16
          parameters.stateless_reset_token = value
        when 0x03
          parameters.max_udp_payload_size = number(value)
          raise invalid("invalid size of packets") if parameters.max_udp_payload_size < 1200
        when 0x04 then parameters.initial_max_data = number(value)
        when 0x05 then parameters.initial_max_stream_data_bidi_local = number(value)
        when 0x06 then parameters.initial_max_stream_data_bidi_remote = number(value)
        when 0x07 then parameters.initial_max_stream_data_uni = number(value)
        when 0x08 then parameters.initial_max_streams_bidi = streams(value)
        when 0x09 then parameters.initial_max_streams_uni = streams(value)
        when 0x0a
          parameters.ack_delay_exponent = number(value)
          raise invalid("invalid exponent of the ACK delay") if parameters.ack_delay_exponent > 20
        when 0x0b
          parameters.max_ack_delay = number(value)
          raise invalid("invalid ACK delay") if parameters.max_ack_delay >= 1 << 14
        when 0x0c
          raise invalid("invalid transport parameter 12") unless value.empty?
          parameters.disable_active_migration = true
        when 0x0e
          parameters.active_connection_id_limit = number(value)
          raise invalid("invalid limit of connection IDs") if parameters.active_connection_id_limit < 2
        when 0x0f
          parameters.initial_source_connection_id = connection_id(value)
          parameters.has_initial_source_connection_id = true
        when 0x10
          connection_id(value)
          parameters.retry_source_connection_id = true
        end
      end
      parameters
    rescue error : Error
      raise error if error.code == TransportError::TransportParameterError.value
      raise invalid("malformed transport parameters")
    end

    def encode : Bytes
      Writer.build do |writer|
        put(writer, 0x00, original_destination_connection_id) if has_original_destination_connection_id?
        put(writer, 0x01, max_idle_timeout) unless max_idle_timeout == 0
        put(writer, 0x02, stateless_reset_token) unless stateless_reset_token.empty?
        put(writer, 0x03, max_udp_payload_size) unless max_udp_payload_size == 65527
        put(writer, 0x04, initial_max_data)
        put(writer, 0x05, initial_max_stream_data_bidi_local)
        put(writer, 0x06, initial_max_stream_data_bidi_remote)
        put(writer, 0x07, initial_max_stream_data_uni)
        put(writer, 0x08, initial_max_streams_bidi)
        put(writer, 0x09, initial_max_streams_uni)
        put(writer, 0x0a, ack_delay_exponent) unless ack_delay_exponent == 3
        put(writer, 0x0b, max_ack_delay) unless max_ack_delay == 25
        put(writer, 0x0c, Bytes.empty) if disable_active_migration?
        put(writer, 0x0e, active_connection_id_limit) unless active_connection_id_limit == 2
        put(writer, 0x0f, initial_source_connection_id) if has_initial_source_connection_id?
      end
    end

    private def put(writer : Writer, id : Int32, value : Bytes) : Nil
      writer.varint(id)
      writer.vector(value)
    end

    private def put(writer : Writer, id : Int32, value : UInt64) : Nil
      writer.varint(id)
      writer.varint(Writer.varint_size(value))
      writer.varint(value)
    end

    private def self.number(value : Bytes) : UInt64
      reader = Reader.new(value)
      number = reader.varint
      raise invalid("malformed transport parameter") unless reader.empty?
      number
    end

    private def self.streams(value : Bytes) : UInt64
      count = number(value)
      raise invalid("too many streams") if count > (1_u64 << 60)
      count
    end

    private def self.connection_id(value : Bytes) : Bytes
      raise invalid("invalid connection ID") if value.size > 20
      value
    end

    private def self.invalid(message : String) : Error
      Error.new(message, TransportError::TransportParameterError)
    end
  end
end
