require "random/secure"
require "ciphr-tls/quic"
require "./frame"
require "./packet"
require "./parameters"
require "./stream"

module Ciphr::QUIC
  # A connection of QUIC version 1 (RFC 9000), from either side.
  #
  # It does not know of sockets: datagrams that arrive are given to
  # `#receive`, and those to send go to the block that it was made with. See
  # `Client` and `Server` for connections over UDP.
  #
  # There is no 0-RTT, no Retry, and no migration to another path. The
  # congestion control is NewReno (RFC 9002).
  class Connection
    # The size of the datagrams that are sent, which every path of QUIC takes.
    MAX_DATAGRAM = 1200

    # The size of the connection IDs of this side.
    ID_SIZE = 8

    # The bytes that the peer may send before they are read: per stream, and in
    # all.
    STREAM_WINDOW     =  4_u64 << 20
    CONNECTION_WINDOW = 16_u64 << 20

    # The streams that the peer may have open at a time.
    MAX_STREAMS_BIDI = 100_u64
    MAX_STREAMS_UNI  =  16_u64

    # Without packets from the peer, the connection ends after this time. A
    # PING keeps it open while both sides are there.
    IDLE_TIMEOUT      = 60.seconds
    HANDSHAKE_TIMEOUT = 10.seconds
    KEEPALIVE         = 15.seconds

    # RFC 9002, sections 6.1.1, 6.1.2, 6.2.2 and 7.2
    private PACKET_THRESHOLD = 3
    private GRANULARITY      = 1.millisecond
    private INITIAL_RTT      = 333.milliseconds
    private INITIAL_WINDOW   = 10 * MAX_DATAGRAM
    # After so many times without an answer in a row, a client may have lost
    # its address.
    private STALLED        = 3
    private MINIMUM_WINDOW = 2 * MAX_DATAGRAM

    # Packets that wait for their keys
    private MAX_UNDECRYPTED = 16

    # The packets of a key before the next takes its place: AES-GCM is safe for
    # 2^23 (RFC 9001, section 6.6).
    private KEY_LIFETIME = 1_u64 << 22

    # The ranges of packet numbers in an ACK, and those that are remembered.
    private MAX_ACK_RANGES      = 16
    private MAX_RECEIVED_RANGES = 64

    private NEVER = Time::Span::MAX

    # Bytes of a stream or of the handshake in a packet. *stream* is -1 for
    # the handshake.
    private record SentRange, stream : Int64, offset : UInt64, size : Int32, fin : Bool

    private record SentPacket,
      time : Time::Span,
      size : Int32,
      ack_eliciting : Bool,
      ranges : Array(SentRange),
      frames : Array(Frame::Any)

    # What there is for each kind of packets: Initial, Handshake and those for
    # application data.
    private class Space
      getter type : PacketType
      property read_keys : Keys?
      property write_keys : Keys?
      property? discarded = false

      property next_number = 0_u64
      property largest_acknowledged = -1_i64
      getter sent = {} of UInt64 => SentPacket
      property ack_eliciting_in_flight = 0
      property last_ack_eliciting = Time::Span.zero
      property loss_time : Time::Span = Time::Span::MAX

      # Packets from the peer
      getter received = RangeSet.new
      property largest_received = -1_i64
      property largest_received_time = Time::Span.zero
      property unacknowledged = 0
      property? ack_now = false
      property ack_deadline : Time::Span = Time::Span::MAX

      getter crypto_send = SendBuffer.new
      getter crypto_receive = ReceiveBuffer.new

      # Packets to send although nothing may be sent
      property probes = 0

      def initialize(@type : PacketType)
      end

      def level : TLS::Level
        case @type
        when .initial?   then TLS::Level::Initial
        when .handshake? then TLS::Level::Handshake
        else                  TLS::Level::Application
        end
      end
    end

    # :nodoc:
    getter mutex = Mutex.new

    # The connection ID of this side, which the packets of the peer have.
    getter source_id : Bytes

    @destination_id : Bytes
    @spaces : StaticArray(Space, 3)
    @tls : TLS::QUICHandshake
    @local : Parameters
    @peer = Parameters.new
    @peer_known = false
    @epoch : Time::Instant = Time.instant

    @closed = false
    @error = Error.new("the connection is closed", TransportError::NoError)
    @handshake_complete = false
    @handshake_confirmed = false
    @changed = Notifier.new
    @wake = Channel(Nil).new(1)
    @undecrypted = [] of {PacketType, Bytes}

    # Only for a client: the first packet of the server tells its connection
    # ID.
    @destination_known : Bool
    @original_destination : Bytes

    # Only for a server: what it may send to an address that may be forged.
    @validated : Bool
    @received_bytes = 0_i64
    @sent_bytes = 0_i64

    # Recovery (RFC 9002)
    @latest_rtt = Time::Span.zero
    @smoothed_rtt : Time::Span = INITIAL_RTT
    @rtt_variance : Time::Span = INITIAL_RTT / 2
    @minimum_rtt = Time::Span.zero
    @rtt_known = false
    @pto_count = 0
    @loss_timer : Time::Span = NEVER
    @window = INITIAL_WINDOW
    @threshold = Int32::MAX
    @in_flight = 0
    @recovery_start = Time::Span.zero - 1.second

    @idle_deadline : Time::Span = NEVER
    @keepalive_deadline : Time::Span = NEVER
    @handshake_deadline : Time::Span = NEVER
    @deadline : Time::Span = NEVER
    @sent_since_receive = false
    @ping = false

    # Only for a server: what the peer has to send back from an address that
    # is new, and until when (RFC 9000, section 8.2).
    @path_challenge = Bytes.empty
    @path_deadline : Time::Span = NEVER

    # Streams
    @streams = {} of UInt64 => Stream
    @sendable = Deque(UInt64).new
    @accepted = Channel(Stream).new(1024)
    @frames = Deque(Frame::Any).new
    # The next of each of the four kinds, as their number without the kind.
    @next_stream = StaticArray(UInt64, 4).new(0_u64)
    # How many the peer may open, and this side: bidirectional, then not.
    @local_stream_limit : StaticArray(UInt64, 2) = StaticArray[MAX_STREAMS_BIDI, MAX_STREAMS_UNI]
    @peer_stream_limit : StaticArray(UInt64, 2) = StaticArray[0_u64, 0_u64]
    @send_limit = 0_u64
    @sent_data = 0_u64
    @receive_limit : UInt64 = CONNECTION_WINDOW
    @received_data = 0_u64
    @consumed_data = 0_u64

    # Key updates (RFC 9001, section 6)
    @key_phase = false
    @other_read_keys : Keys?
    @other_is_next = true
    @key_rotated = Time::Span.zero
    @key_packets = 0_u64
    @key_first_number = 0_u64

    # The connection IDs of the peer that may be used, with their numbers.
    @peer_ids = {} of UInt64 => Bytes
    @peer_id_sequence = 0_u64

    # A connection of a client to *host*, which is the name or the IP address
    # that its certificate must be for. *protocols* are those to offer (ALPN).
    # *sender* is called with each datagram to send.
    #
    # *untrusted* decides about a certificate that *roots* do not vouch for.
    def self.client(host : String, protocols : Array(String), roots : TLS::TrustStore = TLS::TrustStore.system,
                    untrusted : Proc(TLS::Certificate, TLS::CertificateError, Bool) = ->(_certificate : TLS::Certificate, _error : TLS::CertificateError) { false },
                    &sender : Bytes -> Nil) : Connection
      source = Random::Secure.random_bytes(ID_SIZE)
      destination = Random::Secure.random_bytes(ID_SIZE)
      local = parameters(source)
      tls = TLS::QUICHandshake.client(host, protocols, local.encode, roots, untrusted)
      new(true, tls, local, source, destination, destination, sender)
    end

    # A connection of a server, for a client whose first packet had the
    # connection IDs *client_id* as its source and *original_destination* as
    # its destination. *source* is the ID that the server has chosen.
    def self.server(chain : Array(Bytes), key : P256::PrivateKey, protocols : Array(String),
                    source : Bytes, client_id : Bytes, original_destination : Bytes,
                    &sender : Bytes -> Nil) : Connection
      local = parameters(source)
      local.original_destination_connection_id = original_destination
      local.has_original_destination_connection_id = true
      tls = TLS::QUICHandshake.server(chain, key, protocols, local.encode)
      new(false, tls, local, source, client_id, original_destination, sender)
    end

    private def self.parameters(source : Bytes) : Parameters
      local = Parameters.new
      local.initial_source_connection_id = source
      local.has_initial_source_connection_id = true
      local.max_idle_timeout = IDLE_TIMEOUT.total_milliseconds.to_u64
      local.initial_max_data = CONNECTION_WINDOW
      local.initial_max_stream_data_bidi_local = STREAM_WINDOW
      local.initial_max_stream_data_bidi_remote = STREAM_WINDOW
      local.initial_max_stream_data_uni = STREAM_WINDOW
      local.initial_max_streams_bidi = MAX_STREAMS_BIDI
      local.initial_max_streams_uni = MAX_STREAMS_UNI
      local.active_connection_id_limit = 4_u64
      local
    end

    private def initialize(@client : Bool, @tls : TLS::QUICHandshake, @local : Parameters, @source_id : Bytes,
                           @destination_id : Bytes, @original_destination : Bytes, @sender : Bytes -> Nil)
      @spaces = StaticArray[Space.new(PacketType::Initial), Space.new(PacketType::Handshake), Space.new(PacketType::OneRTT)]
      @spaces[0].write_keys = Keys.initial(@original_destination, client: @client)
      @spaces[0].read_keys = Keys.initial(@original_destination, client: !@client)
      @destination_known = !@client
      @validated = @client
      @peer_ids[0_u64] = @destination_id
      @on_close = -> { }
      @on_path = ->(_valid : Bool) { }
      @on_stall = -> { }
    end

    # Sets a block to call when the peer has answered from its new address, or
    # has not: then the address before is the one to send to again.
    #
    # :nodoc:
    def on_path(&@on_path : Bool ->) : Nil
    end

    # Sets a block to call when a client gets no answers any more, which may
    # be because its own address has changed.
    #
    # :nodoc:
    def on_stall(&@on_stall : ->) : Nil
    end

    # Whether the handshake is complete and the connection is open.
    #
    # :nodoc:
    def established? : Bool
      synchronize { @handshake_complete && !@closed }
    end

    # Whether a client may go on from another address.
    #
    # :nodoc:
    def migrates? : Bool
      synchronize { @client && @handshake_complete && !@closed && !@peer.disable_active_migration? }
    end

    # For a server: the peer sends from a new address, from which *received*
    # bytes have arrived. Until it answers from there, it gets no more than
    # three times of what it sends. With *reset*, the way there is another
    # one, of which nothing is known.
    #
    # :nodoc:
    def validate_path(received : Int32, reset : Bool) : Nil
      synchronize do
        return if @closed || @client
        now = clock
        @path_challenge = Random::Secure.random_bytes(8)
        @frames.reject!(&.is_a?(Frame::PathChallenge))
        @frames.unshift(Frame::PathChallenge.new(@path_challenge))
        @validated = false
        @received_bytes = received.to_i64
        @sent_bytes = 0_i64
        reset_recovery if reset
        @path_deadline = now + Math.max(probe_timeout, INITIAL_RTT * 2) * 3
        flush(now)
      end
    end

    # For a server: the peer sends from the address again that it has
    # answered from before.
    #
    # :nodoc:
    def trust_path : Nil
      synchronize do
        return if @closed || @client
        @path_challenge = Bytes.empty
        @path_deadline = NEVER
        @frames.reject!(&.is_a?(Frame::PathChallenge))
        @validated = true
        flush(clock)
      end
    end

    # For a client: it sends from a new socket now. With *reset*, the way to
    # the server is another one, of which nothing is known.
    #
    # :nodoc:
    def path_renewed(reset : Bool) : Nil
      synchronize do
        return if @closed
        reset_recovery if reset
        @pto_count = 0
        # So that the server learns the address at once
        @ping = true
        flush(clock)
      end
    end

    # What is known about the way to the peer: the times of answers, and how
    # much it takes (RFC 9000, section 9.4).
    private def reset_recovery : Nil
      @latest_rtt = Time::Span.zero
      @smoothed_rtt = INITIAL_RTT
      @rtt_variance = INITIAL_RTT / 2
      @minimum_rtt = Time::Span.zero
      @rtt_known = false
      @pto_count = 0
      @window = INITIAL_WINDOW
      @threshold = Int32::MAX
    end

    # Sets a block to call once when the connection has ended.
    #
    # :nodoc:
    def on_close(&@on_close : ->) : Nil
    end

    # Starts the handshake. `#wait` returns when it is complete.
    def start : Nil
      @handshake_deadline = clock + HANDSHAKE_TIMEOUT
      @idle_deadline = clock + IDLE_TIMEOUT
      spawn(name: "ciphr-quic-tls") { run_tls }
      spawn(name: "ciphr-quic-timer") { run_timer }
      @tls.start
    end

    # Waits for the end of the handshake. Raises `Error` if it fails.
    def wait : Nil
      synchronize do
        until @handshake_complete
          check_open
          @changed.wait(@mutex)
        end
      end
    end

    def client? : Bool
      @client
    end

    def closed? : Bool
      @closed
    end

    # Why the connection has ended. Without an error, the code is 0.
    def error : Error
      @error
    end

    # The protocol that both sides have agreed on (ALPN), after the handshake.
    def protocol : String
      @tls.protocol
    end

    # The certificate of the server as DER, for a client after the handshake.
    def peer_certificate : Bytes
      @tls.peer_certificate
    end

    # Returns *size* bytes that only this connection has, and that are the same
    # on both sides (RFC 8446, section 7.5). Raises `ArgumentError` before the
    # handshake is complete.
    def export(label : String, context : Bytes = Bytes.empty, size : Int32 = 32) : Bytes
      @tls.export(label, context, size)
    end

    # Opens a stream. Waits while the peer does not allow another one. Raises
    # `Error` when the connection has ended.
    def open_stream(bidirectional : Bool = true) : Stream
      synchronize do
        kind = (@client ? 0 : 1) | (bidirectional ? 0 : 2)
        loop do
          check_open
          break if @handshake_complete && @next_stream[kind] < @peer_stream_limit[bidirectional ? 0 : 1]
          @changed.wait(@mutex)
        end
        id = @next_stream[kind] << 2 | kind
        @next_stream[kind] += 1
        send_limit = bidirectional ? @peer.initial_max_stream_data_bidi_remote : @peer.initial_max_stream_data_uni
        receive_limit = bidirectional ? @local.initial_max_stream_data_bidi_local : 0_u64
        @streams[id] = Stream.new(self, id, bidirectional, true, send_limit, receive_limit)
      end
    end

    # Waits for the next stream that the peer opens. Raises `Error` when the
    # connection has ended.
    def accept_stream : Stream
      @accepted.receive? || raise @error
    end

    # Ends the connection. The peer gets *code*, which is one of the
    # application, and *reason*.
    def close(code : UInt64 = 0_u64, reason : String = "") : Nil
      synchronize do
        next if @closed
        shut_down(Error.new(reason.empty? ? "the connection is closed" : reason, code, application: true), tell: true)
      end
    end

    # Goes on to the next keys (RFC 9001, section 6), as the connection does
    # by itself after many packets. Returns whether it has: not before the
    # handshake is confirmed, and not while the peer has not taken the last
    # ones.
    def update_keys : Bool
      synchronize do
        next false if @closed
        updated = start_key_update(clock)
        @ping = true if updated
        flush(clock)
        updated
      end
    end

    # Ends the connection without a word to the peer, which cannot be
    # reached.
    #
    # :nodoc:
    def abort(message : String) : Nil
      synchronize { shut_down(Error.new(message, TransportError::NoError), tell: false) }
    end

    # Takes a datagram from the peer. Its bytes are changed.
    #
    # Returns whether it had a packet of the peer that is newer than all
    # before: then it came from the address that the peer has now.
    def receive(datagram : Bytes) : Bool
      synchronize do
        return false if @closed
        now = clock
        @received_bytes += datagram.size
        newer = false
        rest = datagram
        until rest.empty?
          begin
            header = Packet.header(rest, ID_SIZE)
          rescue Error
            break
          end
          packet = rest[0, header.size]
          rest += header.size
          begin
            newer = true if receive_packet(packet, header, now)
          rescue error : Error
            shut_down(error, tell: true)
            return newer
          end
          break if @closed || header.type.one_rtt?
        end
        flush(now) unless @closed
        newer
      end
    end

    # :nodoc:
    def synchronize(&)
      @mutex.lock
      begin
        yield
      ensure
        @mutex.unlock
      end
    end

    # Raises the error of the connection if it has ended.
    #
    # :nodoc:
    def check_open : Nil
      raise @error if @closed
    end

    # Called by `Stream`, with the lock, when it has something to send.
    #
    # :nodoc:
    def send(stream : Stream) : Nil
      @sendable << stream.id unless @sendable.includes?(stream.id)
      flush(clock)
    end

    # Called by `Stream`, with the lock, when *count* bytes were read.
    #
    # :nodoc:
    def consumed(stream : Stream, count : Int32) : Nil
      @consumed_data += count
      stream.consumed += count
      buffer = stream.receive_buffer
      if stream.final_size < 0 && stream.receive_limit - buffer.offset < STREAM_WINDOW // 2
        stream.receive_limit = buffer.offset + STREAM_WINDOW
        @frames << Frame::MaxStreamData.new(stream.id, stream.receive_limit)
      end
      extend_window
      release(stream)
      flush(clock)
    end

    private def extend_window : Nil
      if @receive_limit - @consumed_data < CONNECTION_WINDOW // 2
        @receive_limit = @consumed_data + CONNECTION_WINDOW
        @frames << Frame::MaxData.new(@receive_limit)
      end
    end

    # :nodoc:
    def reset(stream : Stream, code : UInt64) : Nil
      stream.stopped(code)
      @frames << Frame::ResetStream.new(stream.id, code, stream.send_highest)
      release(stream)
      flush(clock)
    end

    # :nodoc:
    def stop_reading(stream : Stream, code : UInt64) : Nil
      # What was not read counts as read.
      discard(stream)
      if stream.final_size < 0 && !stream.reset_received?
        @frames << Frame::StopSending.new(stream.id, code)
      end
      release(stream)
      flush(clock)
    end

    private def discard(stream : Stream) : Nil
      @consumed_data += stream.counted - stream.consumed
      stream.consumed = stream.counted
      stream.receive_buffer.clear
      extend_window
    end

    # Forgets *stream* if nothing is left to do with it.
    #
    # :nodoc:
    def release(stream : Stream) : Nil
      return unless stream.finished? && @streams.delete(stream.id)
      return if stream.client_initiated? == @client
      # The peer may open another one.
      index = stream.bidirectional? ? 0 : 1
      @local_stream_limit[index] += 1
      @frames << Frame::MaxStreams.new(stream.bidirectional?, @local_stream_limit[index])
    end

    private def clock : Time::Span
      Time.instant - @epoch
    end

    # ----- The handshake

    private def run_tls : Nil
      while event = @tls.events.receive?
        synchronize do
          next if @closed
          begin
            handle(event)
          rescue error : Error
            shut_down(error, tell: true)
            next
          end
          flush(clock)
        end
      end
    end

    private def handle(event : TLS::QUICHandshake::Event) : Nil
      case event
      in TLS::QUICHandshake::Data
        space(event.level).crypto_send.write(event.bytes)
      in TLS::QUICHandshake::WriteSecret
        space(event.level).write_keys = Keys.new(event.suite, event.secret)
      in TLS::QUICHandshake::ReadSecret
        space = space(event.level)
        space.read_keys = Keys.new(event.suite, event.secret)
        retry_undecrypted(space) unless space.type.one_rtt?
      in TLS::QUICHandshake::Parameters
        apply(Parameters.decode(event.bytes))
      in TLS::QUICHandshake::Complete
        @handshake_complete = true
        @handshake_deadline = NEVER
        @keepalive_deadline = clock + keepalive
        unless @client
          # RFC 9001, section 4.1.2
          @handshake_confirmed = true
          @frames << Frame::HandshakeDone.new
          discard(@spaces[1])
        end
        retry_undecrypted(@spaces[2])
        @changed.notify
      in TLS::QUICHandshake::Failure
        alert = event.error.alert
        code = TransportError::CryptoError.value + (alert ? alert.value : TLS::Alert::InternalError.value)
        raise Error.new(event.error.message || "the handshake failed", code)
      end
    end

    private def space(level : TLS::Level) : Space
      @spaces[level.value]
    end

    private def apply(peer : Parameters) : Nil
      if @client
        unless peer.has_original_destination_connection_id? && peer.original_destination_connection_id == @original_destination
          raise Error.new("wrong original connection ID", TransportError::TransportParameterError)
        end
      elsif peer.has_original_destination_connection_id? || !peer.stateless_reset_token.empty? || peer.retry_source_connection_id?
        raise Error.new("transport parameters of a server from a client", TransportError::TransportParameterError)
      end
      unless peer.has_initial_source_connection_id? && peer.initial_source_connection_id == @peer_ids[0_u64]?
        raise Error.new("wrong source connection ID", TransportError::TransportParameterError)
      end

      @peer = peer
      @peer_known = true
      @send_limit = peer.initial_max_data
      @peer_stream_limit = StaticArray[peer.initial_max_streams_bidi, peer.initial_max_streams_uni]
      @changed.notify
    end

    # Forgets the keys of *space* and what was sent with them (RFC 9001,
    # section 4.9).
    private def discard(space : Space) : Nil
      return if space.discarded?
      space.discarded = true
      space.read_keys = nil
      space.write_keys = nil
      space.sent.each_value { |packet| @in_flight -= packet.size if packet.ack_eliciting }
      space.sent.clear
      space.ack_eliciting_in_flight = 0
      space.loss_time = NEVER
      space.probes = 0
      @pto_count = 0
      @undecrypted.reject! { |type, _| type == space.type }
    end

    # ----- Packets from the peer

    # Returns whether the packet is of the peer and newer than all before.
    private def receive_packet(packet : Bytes, header : Packet::Header, now : Time::Span) : Bool
      if header.version != VERSION_1
        # The versions of a server that does not have this one
        if @client && header.version == 0 && !@destination_known
          raise Error.new("the server does not have version 1 of QUIC", TransportError::InternalError)
        end
        return false
      end
      return false if header.type.retry? || header.type.zero_rtt?
      return false unless header.destination == @source_id || (!@client && header.destination == @original_destination)

      space = @spaces[header.type.initial? ? 0 : header.type.handshake? ? 1 : 2]
      return false if space.discarded?
      keys = space.read_keys
      unless keys && (!space.type.one_rtt? || @handshake_complete)
        @undecrypted << {header.type, packet} if @undecrypted.size < MAX_UNDECRYPTED
        return false
      end

      number, size = Packet.unmask(packet, header, keys, space.largest_received)
      return false if size == 0
      payload = open(space, keys, packet, number, size, now)
      return false if payload.empty?
      if packet[0] & (header.type.long? ? 0x0c : 0x18) != 0
        raise Error.new("reserved bits in a packet")
      end
      return false if space.received.includes?(number)

      frames = Frame.parse(payload)
      learn_destination(header) if space.type.initial?
      eliciting = false
      frames.each do |frame|
        check_allowed(frame, space)
        eliciting ||= Frame.ack_eliciting?(frame)
        process(frame, space, now)
        return false if @closed
      end

      newer = number.to_i64 > space.largest_received
      acknowledge(space, number, eliciting, newer, now)
      unless @client || @validated || !space.type.handshake?
        # Only the client at this address can have the keys.
        @validated = true
        discard(@spaces[0])
      end
      @idle_deadline = now + idle_timeout
      @keepalive_deadline = now + keepalive if @handshake_complete
      @sent_since_receive = false
      newer
    end

    # Returns the payload, or nothing if the packet is not from the peer.
    private def open(space : Space, keys : Keys, packet : Bytes, number : UInt64, size : Int32, now : Time::Span) : Bytes
      unless space.type.one_rtt?
        return keys.open(number, packet[0, size], packet + size)
      end

      phase = packet[0] & 0x04 != 0
      return keys.open(number, packet[0, size], packet + size) if phase == @key_phase

      # The keys before or after those of now
      other = @other_read_keys
      if other && !@other_is_next && now - @key_rotated > probe_timeout * 3
        other = nil
      end
      unless other
        other = @other_read_keys = keys.next
        @other_is_next = true
      end
      payload = other.open(number, packet[0, size], packet + size)
      rotate_keys(now) if @other_is_next && number.to_i64 > space.largest_received
      payload
    rescue AuthenticationError
      Bytes.empty
    end

    # Goes on to the next keys, as the peer has done or is to do.
    private def rotate_keys(now : Time::Span) : Nil
      space = @spaces[2]
      read, write = space.read_keys, space.write_keys
      return unless read && write
      space.read_keys = @other_is_next ? @other_read_keys : read.next
      space.write_keys = write.next
      @other_read_keys = read
      @other_is_next = false
      @key_rotated = now
      @key_phase = !@key_phase
      @key_packets = 0_u64
      @key_first_number = space.next_number
    end

    private def learn_destination(header : Packet::Header) : Nil
      return if @destination_known
      @destination_known = true
      @destination_id = header.source
      @peer_ids[0_u64] = header.source
    end

    private def retry_undecrypted(space : Space) : Nil
      packets = @undecrypted.select { |type, _| type == space.type }
      @undecrypted.reject! { |type, _| type == space.type }
      now = clock
      packets.each do |_, packet|
        break if @closed
        begin
          receive_packet(packet, Packet.header(packet, ID_SIZE), now)
        rescue error : Error
          shut_down(error, tell: true)
        end
      end
    end

    private def check_allowed(frame : Frame::Any, space : Space) : Nil
      return if space.type.one_rtt?
      case frame
      when Frame::Padding, Frame::Ping, Frame::Ack, Frame::Crypto
      when Frame::ConnectionClose
        raise Error.new("a frame in the wrong packet") if frame.application
      else
        raise Error.new("a frame in the wrong packet")
      end
    end

    # Remembers a packet, to acknowledge it.
    private def acknowledge(space : Space, number : UInt64, eliciting : Bool, newer : Bool, now : Time::Span) : Nil
      gap = number.to_i64 != space.largest_received + 1
      space.received.add(number, number + 1)
      space.received.limit(MAX_RECEIVED_RANGES)
      if newer
        space.largest_received = number.to_i64
        space.largest_received_time = now
      end
      return unless eliciting

      space.unacknowledged += 1
      if !space.type.one_rtt? || gap || space.unacknowledged >= 2
        space.ack_now = true
      elsif space.ack_deadline == NEVER
        space.ack_deadline = now + @local.max_ack_delay.milliseconds
      end
    end

    private def process(frame : Frame::Any, space : Space, now : Time::Span) : Nil
      case frame
      in Frame::Padding, Frame::Ping, Frame::DataBlocked, Frame::StreamDataBlocked, Frame::StreamsBlocked
      in Frame::PathResponse
        # Only who gets what is sent to the new address can know it.
        if !@path_challenge.empty? && frame.data == @path_challenge
          @path_challenge = Bytes.empty
          @path_deadline = NEVER
          @validated = true
          @on_path.call(true)
        end
      in Frame::Ack
        acknowledged(space, frame, now)
      in Frame::Crypto
        receive_crypto(space, frame)
      in Frame::Stream
        receive_stream(frame)
      in Frame::ResetStream
        stream = stream(frame.stream, receiving: true)
        return unless stream
        account(stream, frame.final_size, final: true)
        discard(stream)
        stream.receive_reset(frame.code)
        release(stream)
      in Frame::StopSending
        stream = stream(frame.stream, receiving: false)
        return unless stream && !stream.reset_sent?
        stream.stopped(frame.code)
        @frames << Frame::ResetStream.new(stream.id, frame.code, stream.send_highest)
        release(stream)
      in Frame::MaxData
        if frame.limit > @send_limit
          @send_limit = frame.limit
        end
      in Frame::MaxStreamData
        stream = stream(frame.stream, receiving: false)
        if stream && frame.limit > stream.send_limit
          stream.send_limit = frame.limit
          @sendable << stream.id unless @sendable.includes?(stream.id)
        end
      in Frame::MaxStreams
        index = frame.bidirectional ? 0 : 1
        if frame.limit > @peer_stream_limit[index]
          @peer_stream_limit[index] = frame.limit
          @changed.notify
        end
      in Frame::NewToken
        raise Error.new("a token from a client") unless @client
      in Frame::NewConnectionID
        new_connection_id(frame)
      in Frame::RetireConnectionID
        # There is only the first one, which is needed.
        raise Error.new("a connection ID that was never given") if frame.sequence > 0
      in Frame::PathChallenge
        @frames << Frame::PathResponse.new(frame.data)
      in Frame::HandshakeDone
        raise Error.new("HANDSHAKE_DONE from a client") unless @client
        unless @handshake_confirmed
          @handshake_confirmed = true
          discard(@spaces[1])
        end
      in Frame::ConnectionClose
        message = frame.reason.empty? ? "the peer has closed the connection" : "the peer has closed the connection: #{frame.reason}"
        shut_down(Error.new(message, frame.code, application: frame.application, remote: true), tell: false)
      end
    end

    private def receive_crypto(space : Space, frame : Frame::Crypto) : Nil
      buffer = space.crypto_receive
      if frame.offset + frame.data.size > buffer.offset + TLS::MessageBuffer::MAX_SIZE
        raise Error.new("too much of the handshake at once", TransportError::CryptoBufferExceeded)
      end
      buffer.insert(frame.offset, frame.data)
      while (size = buffer.available) > 0
        bytes = Bytes.new(Math.min(size, 16384_u64).to_i)
        buffer.read(bytes)
        @tls.receive(space.level, bytes)
      end
    end

    private def new_connection_id(frame : Frame::NewConnectionID) : Nil
      return if frame.sequence < @peer_id_sequence && !@peer_ids.has_key?(frame.sequence)
      @peer_ids[frame.sequence] = frame.id
      @peer_ids.keys.each do |sequence|
        next unless sequence < frame.retire_prior_to
        @peer_ids.delete(sequence)
        @frames << Frame::RetireConnectionID.new(sequence)
      end
      if @peer_ids.size > @local.active_connection_id_limit
        raise Error.new("too many connection IDs", TransportError::ConnectionIDLimitError)
      end
      unless @peer_ids.has_key?(@peer_id_sequence)
        @peer_id_sequence = @peer_ids.keys.min
        @destination_id = @peer_ids[@peer_id_sequence]
      end
    end

    # ----- Streams of the peer

    # Returns the stream *id*, which the peer may have opened with this frame,
    # or `nil` if it is over. *receiving* tells the direction that the frame is
    # about.
    private def stream(id : UInt64, receiving : Bool) : Stream?
      kind = (id & 3).to_i
      number = id >> 2
      ours = (id & 1 == 0) == @client
      bidirectional = id & 2 == 0
      unless bidirectional || ours != receiving
        raise Error.new("a frame for the wrong direction of a stream", TransportError::StreamStateError)
      end
      if ours
        raise Error.new("a stream that was never opened", TransportError::StreamStateError) if number >= @next_stream[kind]
        return @streams[id]?
      end
      return @streams[id]? if number < @next_stream[kind]

      index = bidirectional ? 0 : 1
      raise Error.new("too many streams", TransportError::StreamLimitError) if number >= @local_stream_limit[index]
      # Those with lower numbers are open with it.
      while @next_stream[kind] <= number
        opened = @next_stream[kind] << 2 | kind
        @next_stream[kind] += 1
        send_limit = bidirectional ? @peer.initial_max_stream_data_bidi_local : 0_u64
        receive_limit = bidirectional ? @local.initial_max_stream_data_bidi_remote : @local.initial_max_stream_data_uni
        stream = @streams[opened] = Stream.new(self, opened, true, bidirectional, send_limit, receive_limit)
        select
        when @accepted.send(stream)
        else
          raise Error.new("too many streams", TransportError::StreamLimitError)
        end
      end
      @streams[id]?
    end

    private def receive_stream(frame : Frame::Stream) : Nil
      stream = stream(frame.stream, receiving: true)
      return unless stream
      stop = frame.offset + frame.data.size
      account(stream, stop, final: frame.fin)
      return if stream.reset_received?
      if stream.read_closed?
        discard(stream)
      else
        stream.receive_buffer.insert(frame.offset, frame.data)
        stream.readers.notify
      end
      release(stream)
    end

    # Counts the data up to the offset *stop* of a stream against the limits.
    private def account(stream : Stream, stop : UInt64, final : Bool) : Nil
      highest = stream.counted
      known = stream.final_size
      if known >= 0 && (stop > known.to_u64 || (final && stop != known.to_u64))
        raise Error.new("a stream has changed its size", TransportError::FinalSizeError)
      end
      if final && known < 0
        raise Error.new("a stream has changed its size", TransportError::FinalSizeError) if stop < highest
        stream.final_size = stop.to_i64
      end
      return unless stop > highest
      raise Error.new("more data than a stream may have", TransportError::FlowControlError) if stop > stream.receive_limit
      @received_data += stop - highest
      stream.counted = stop
      raise Error.new("more data than the connection may have", TransportError::FlowControlError) if @received_data > @receive_limit
    end

    # ----- Acknowledgments and losses (RFC 9002, appendix A)

    private def acknowledged(space : Space, ack : Frame::Ack, now : Time::Span) : Nil
      raise Error.new("an acknowledgment of a packet that was not sent") if ack.largest >= space.next_number
      newly = [] of {UInt64, SentPacket}
      ack.ranges.each do |first, last|
        if last - first < space.sent.size
          (first..last).each do |number|
            packet = space.sent.delete(number)
            newly << {number, packet} if packet
          end
        else
          space.sent.select { |number, _| first <= number <= last }.each do |number, packet|
            space.sent.delete(number)
            newly << {number, packet}
          end
        end
      end
      return if newly.empty?

      largest = newly.max_of { |number, _| number }
      space.largest_acknowledged = Math.max(space.largest_acknowledged, largest.to_i64)
      if largest == ack.largest && newly.any? { |_, packet| packet.ack_eliciting }
        sent = newly.find! { |number, _| number == largest }[1]
        update_rtt(now - sent.time, ack.delay, space)
      end

      newly.each do |_, packet|
        packet.ranges.each { |range| range_acknowledged(space, range) }
        next unless packet.ack_eliciting
        @in_flight -= packet.size
        space.ack_eliciting_in_flight -= 1
        # RFC 9002, section 7.3
        next if packet.time <= @recovery_start
        @window += @window < @threshold ? packet.size : Math.max(MAX_DATAGRAM * packet.size // @window, 1)
      end
      detect_losses(space, now)
      @pto_count = 0
      # The peer has taken the new keys.
      @validated_keys = true if space.type.one_rtt? && largest >= @key_first_number
    end

    @validated_keys = true

    private def range_acknowledged(space : Space, range : SentRange) : Nil
      if range.stream < 0
        space.crypto_send.acknowledge(range.offset, range.size)
      elsif stream = @streams[range.stream.to_u64]?
        stream.send_buffer.acknowledge(range.offset, range.size)
        stream.fin_acknowledged = true if range.fin
        stream.writers.notify
        release(stream)
      end
    end

    private def update_rtt(latest : Time::Span, delay : UInt64, space : Space) : Nil
      @latest_rtt = latest
      unless @rtt_known
        @rtt_known = true
        @minimum_rtt = latest
        @smoothed_rtt = latest
        @rtt_variance = latest / 2
        return
      end
      @minimum_rtt = Math.min(@minimum_rtt, latest)
      ack_delay = space.type.one_rtt? ? Math.min(delay << @peer.ack_delay_exponent, 10_000_000_u64).microseconds : Time::Span.zero
      ack_delay = Math.min(ack_delay, @peer.max_ack_delay.milliseconds) if @handshake_confirmed
      adjusted = latest >= @minimum_rtt + ack_delay ? latest - ack_delay : latest
      @rtt_variance = (@rtt_variance * 3 + (@smoothed_rtt - adjusted).abs) / 4
      @smoothed_rtt = (@smoothed_rtt * 7 + adjusted) / 8
    end

    private def detect_losses(space : Space, now : Time::Span) : Nil
      space.loss_time = NEVER
      return if space.largest_acknowledged < 0
      delay = Math.max(Math.max(@latest_rtt, @smoothed_rtt) * 9 / 8, GRANULARITY)
      largest = space.largest_acknowledged.to_u64
      lost = [] of {UInt64, SentPacket}
      space.sent.each do |number, packet|
        break if number > largest
        if packet.time + delay <= now || largest >= number + PACKET_THRESHOLD
          lost << {number, packet}
        else
          space.loss_time = Math.min(space.loss_time, packet.time + delay)
        end
      end
      return if lost.empty?

      latest = Time::Span.zero
      lost.each do |number, packet|
        space.sent.delete(number)
        resend(space, packet)
        next unless packet.ack_eliciting
        @in_flight -= packet.size
        space.ack_eliciting_in_flight -= 1
        latest = Math.max(latest, packet.time)
      end
      # RFC 9002, section 7.3.2
      if latest > @recovery_start
        @recovery_start = now
        @threshold = Math.max(@window // 2, MINIMUM_WINDOW)
        @window = @threshold
      end
    end

    # Puts what a packet had back to what is to be sent.
    private def resend(space : Space, packet : SentPacket) : Nil
      packet.ranges.each do |range|
        if range.stream < 0
          space.crypto_send.lose(range.offset, range.size)
        elsif stream = @streams[range.stream.to_u64]?
          stream.send_buffer.lose(range.offset, range.size)
          stream.fin_pending = true if range.fin && !stream.fin_acknowledged?
          @sendable << stream.id unless @sendable.includes?(stream.id)
        end
      end
      packet.frames.each do |frame|
        next if frame.is_a?(Frame::PathResponse) || frame.is_a?(Frame::Ping)
        # Not for an address that the peer has left meanwhile
        next if frame.is_a?(Frame::PathChallenge) && frame.data != @path_challenge
        @frames << frame
      end
    end

    private def probe_timeout : Time::Span
      @smoothed_rtt + Math.max(@rtt_variance * 4, GRANULARITY) + @peer.max_ack_delay.milliseconds
    end

    private def idle_timeout : Time::Span
      timeout = IDLE_TIMEOUT
      if @peer_known && @peer.max_idle_timeout > 0
        timeout = Math.min(timeout, @peer.max_idle_timeout.milliseconds)
      end
      Math.max(timeout, probe_timeout * 3)
    end

    private def keepalive : Time::Span
      Math.min(KEEPALIVE, idle_timeout / 2)
    end

    # RFC 9002, appendix A.8
    private def set_loss_timer(now : Time::Span) : Nil
      @loss_timer = @spaces.min_of(&.loss_time)
      return unless @loss_timer == NEVER

      eliciting = @spaces.any? { |space| space.ack_eliciting_in_flight > 0 }
      # A server may wait for the client, which then has to go on.
      return if !eliciting && (!@client || @handshake_confirmed || @spaces[1].largest_acknowledged >= 0)
      # What the server may send depends on what arrives.
      return if amplification_limit < MAX_DATAGRAM

      backoff = 1 << Math.min(@pto_count, 16)
      unless eliciting
        @loss_timer = now + probe_timeout * backoff
        return
      end
      @spaces.each do |space|
        next if space.ack_eliciting_in_flight == 0 || (space.type.one_rtt? && !@handshake_complete)
        timeout = @smoothed_rtt + Math.max(@rtt_variance * 4, GRANULARITY)
        timeout += @peer.max_ack_delay.milliseconds if space.type.one_rtt?
        @loss_timer = Math.min(@loss_timer, space.last_ack_eliciting + timeout * backoff)
      end
    end

    private def loss_timeout(now : Time::Span) : Nil
      if space = @spaces.find { |candidate| candidate.loss_time <= now }
        detect_losses(space, now)
        return
      end

      @pto_count += 1
      @on_stall.call if @client && @handshake_complete && @pto_count >= STALLED
      spaces = @spaces.select { |candidate| candidate.ack_eliciting_in_flight > 0 && candidate.write_keys }
      if spaces.empty?
        # The client, which the server may be waiting for
        space = @spaces[1].write_keys ? @spaces[1] : @spaces[0]
        space.probes = 1 unless space.discarded?
        return
      end
      spaces.each do |candidate|
        next if candidate.type.one_rtt? && !@handshake_complete
        candidate.probes = 2
        # What may be lost is sent again, without calling it lost.
        candidate.sent.first(2).each { |_, packet| resend(candidate, packet) }
      end
    end

    # ----- Timers

    private def run_timer : Nil
      loop do
        delay = synchronize do
          return if @closed
          now = clock
          on_timeout(now) if now >= @deadline
          return if @closed
          @deadline - clock
        end
        select
        when @wake.receive
        when timeout(Math.max(Math.min(delay, 1.hour), GRANULARITY))
        end
      end
    end

    private def on_timeout(now : Time::Span) : Nil
      if now >= @idle_deadline
        return shut_down(Error.new("the peer does not answer any more", TransportError::NoError), tell: false)
      end
      if now >= @handshake_deadline && !@handshake_complete
        return shut_down(Error.new("the handshake takes too long", TransportError::NoError), tell: false)
      end
      if now >= @path_deadline
        # Nobody answers there: the address before is still good.
        @path_challenge = Bytes.empty
        @path_deadline = NEVER
        @frames.reject!(&.is_a?(Frame::PathChallenge))
        @validated = true
        @on_path.call(false)
      end
      loss_timeout(now) if now >= @loss_timer
      space = @spaces[2]
      if now >= space.ack_deadline
        space.ack_now = true
      end
      if now >= @keepalive_deadline
        @ping = true
        @keepalive_deadline = now + keepalive
      end
      flush(now)
    end

    private def set_timers(now : Time::Span) : Nil
      set_loss_timer(now)
      deadline = Math.min(Math.min(@loss_timer, @spaces[2].ack_deadline), Math.min(@idle_deadline, @keepalive_deadline))
      deadline = Math.min(Math.min(deadline, @handshake_deadline), @path_deadline)
      earlier = deadline < @deadline
      @deadline = deadline
      return unless earlier
      select
      when @wake.send(nil)
      else
      end
    end

    # ----- Packets to the peer

    # Sends what there is to send and may be sent.
    private def flush(now : Time::Span) : Nil
      return if @closed
      while send_datagram(now)
      end
      set_timers(now)
    end

    # What a server may still send to an address that may be forged (RFC
    # 9000, section 8.1).
    private def amplification_limit : Int64
      @validated ? Int64::MAX : @received_bytes * 3 - @sent_bytes
    end

    private def send_datagram(now : Time::Span) : Bool
      room = Math.min(MAX_DATAGRAM.to_i64, amplification_limit).to_i
      built = [] of {Space, Bytes, SentPacket}
      used = 0
      @spaces.each do |space|
        next unless space.write_keys
        next if space.type.one_rtt? && !@handshake_complete
        token = Bytes.empty
        overhead = Packet.overhead(space.type, @destination_id, @source_id, token)
        available = room - used - overhead
        next if available < 64
        payload, sent = build(space, available, now)
        next if payload.empty?
        built << {space, payload, sent}
        used += overhead + payload.size
      end
      return false if built.empty?

      # A datagram with an Initial packet is as large as every path takes
      # (RFC 9000, section 14.1).
      # So is one that asks or tells whether a path takes them (section
      # 8.2.1).
      full = built.any? do |space, _, sent|
        (space.type.initial? && (@client || sent.ack_eliciting)) ||
          sent.frames.any? { |frame| frame.is_a?(Frame::PathChallenge) || frame.is_a?(Frame::PathResponse) }
      end
      if full && used < MAX_DATAGRAM && room >= MAX_DATAGRAM
        space, payload, sent = built.last
        padded = Bytes.new(payload.size + MAX_DATAGRAM - used)
        payload.copy_to(padded)
        built[-1] = {space, padded, sent}
      end

      packets = built.map do |space, payload, sent|
        keys = space.write_keys.not_nil!
        number = space.next_number
        space.next_number += 1
        packet = Packet.encode(space.type, @destination_id, @source_id, Bytes.empty, number, payload, keys,
          key_phase: space.type.one_rtt? && @key_phase)
        if sent.ack_eliciting
          space.sent[number] = sent.copy_with(size: packet.size)
          space.ack_eliciting_in_flight += 1
          space.last_ack_eliciting = now
          @in_flight += packet.size
          unless @sent_since_receive
            @sent_since_receive = true
            @idle_deadline = now + idle_timeout
          end
        end
        count_key(now) if space.type.one_rtt?
        packet
      end
      datagram = packets.size == 1 ? packets[0] : Slice.join(packets)
      @sent_bytes += datagram.size
      # A client has the keys of the handshake when it sends with them.
      discard(@spaces[0]) if @client && built.any? { |space, _, _| space.type.handshake? }
      begin
        @sender.call(datagram)
      rescue IO::Error
        # As a datagram that is lost
      end
      true
    end

    # Goes on to the next keys before these have protected too many packets.
    private def count_key(now : Time::Span) : Nil
      @key_packets += 1
      start_key_update(now) if @key_packets >= KEY_LIFETIME
    end

    # Returns whether the next keys are there now: not before the peer has
    # taken the last ones (RFC 9001, section 6.1).
    private def start_key_update(now : Time::Span) : Bool
      return false unless @handshake_confirmed && @validated_keys
      @other_read_keys = nil
      @other_is_next = true
      read = @spaces[2].read_keys
      return false unless read
      @other_read_keys = read.next
      rotate_keys(now)
      @validated_keys = false
      true
    end

    # Returns the frames of the next packet of *space* in at most *room*
    # bytes, or nothing.
    private def build(space : Space, room : Int32, now : Time::Span) : {Bytes, SentPacket}
      writer = Writer.new
      ranges = [] of SentRange
      frames = [] of Frame::Any
      eliciting = false
      # Packets that do not elicit acknowledgments are not held back.
      allowed = space.probes > 0 || @in_flight + MAX_DATAGRAM <= @window

      wanted = space.ack_now? || (space.unacknowledged > 0 && allowed && pending?(space))
      if wanted && space.largest_received >= 0
        Frame.write(writer, ack(space, now))
        space.ack_now = false
        space.unacknowledged = 0
        space.ack_deadline = NEVER
      end

      if allowed
        buffer = space.crypto_send
        while buffer.pending? && room - writer.size > 32
          offset, data = buffer.next(room - writer.size - Frame.crypto_overhead(buffer.size, room))
          break if data.empty?
          Frame.write(writer, Frame::Crypto.new(offset, data))
          ranges << SentRange.new(-1_i64, offset, data.size, false)
          eliciting = true
        end

        if space.type.one_rtt? && @handshake_complete
          add_frames(writer, frames, room)
          add_streams(writer, ranges, room)
          eliciting ||= !frames.empty? || ranges.any? { |range| range.stream >= 0 }
        end

        if (space.probes > 0 || (@ping && space.type.one_rtt?)) && !eliciting && room - writer.size >= 1
          Frame.write(writer, Frame::Ping.new)
          frames << Frame::Ping.new
          eliciting = true
        end
      end
      if eliciting
        space.probes -= 1 if space.probes > 0
        @ping = false if space.type.one_rtt?
      end
      {writer.to_slice, SentPacket.new(now, 0, eliciting, ranges, frames)}
    end

    # Whether there is more than an acknowledgment to send in *space*.
    private def pending?(space : Space) : Bool
      return true if space.crypto_send.pending? || space.probes > 0
      return false unless space.type.one_rtt? && @handshake_complete
      @ping || !@frames.empty? || @sendable.any? { |id| (stream = @streams[id]?) && stream.sendable?(limit(stream)) }
    end

    private def ack(space : Space, now : Time::Span) : Frame::Ack
      ranges = space.received.ranges.last(MAX_ACK_RANGES).reverse!.map { |first, stop| {first, stop - 1} }
      delay = (now - space.largest_received_time).total_microseconds.to_u64 >> @local.ack_delay_exponent
      Frame::Ack.new(ranges, space.type.one_rtt? ? delay : 0_u64)
    end

    private def add_frames(writer : Writer, frames : Array(Frame::Any), room : Int32) : Nil
      while frame = @frames.first?
        encoded = Writer.build { |other| Frame.write(other, frame) }
        break if encoded.size > room - writer.size
        @frames.shift
        writer.bytes(encoded)
        frames << frame
      end
    end

    # The offset up to which *stream* may send now.
    private def limit(stream : Stream) : UInt64
      Math.min(stream.send_limit, stream.send_highest + (@send_limit - @sent_data))
    end

    private def add_streams(writer : Writer, ranges : Array(SentRange), room : Int32) : Nil
      @sendable.size.times do
        break if room - writer.size < 32
        id = @sendable.shift
        stream = @streams[id]?
        next unless stream && stream.sendable?(limit(stream))

        buffer = stream.send_buffer
        overhead = Frame.stream_overhead(id, buffer.size, room)
        offset, data = buffer.next(room - writer.size - overhead, limit(stream))
        offset = buffer.size if data.empty?
        fin = stream.fin_pending? && !buffer.pending? && offset + data.size == buffer.size
        if data.empty? && !fin
          @sendable << id
          next
        end
        Frame.write(writer, Frame::Stream.new(id, offset, data, fin))
        ranges << SentRange.new(id.to_i64, offset, data.size, fin)
        stream.fin_pending = false if fin
        stop = offset + data.size
        if stop > stream.send_highest
          @sent_data += stop - stream.send_highest
          stream.send_highest = stop
        end
        # The others have their turn before it has the next.
        @sendable << id if stream.sendable?(limit(stream))
      end
    end

    # ----- The end

    # Ends the connection with *error*, which the peer is told or has told.
    private def shut_down(error : Error, tell : Bool) : Nil
      return if @closed
      send_close(error) if tell
      @closed = true
      @error = error
      @tls.close
      @accepted.close
      @streams.each_value do |stream|
        stream.readers.notify
        stream.writers.notify
      end
      @changed.notify
      select
      when @wake.send(nil)
      else
      end
      @on_close.call
    end

    private def send_close(error : Error) : Nil
      packets = [] of Bytes
      @spaces.each do |space|
        keys = space.write_keys
        next unless keys
        # Before the handshake is complete, the peer may not have the keys
        # for the codes of the application (RFC 9000, section 10.2.3).
        application = error.application? && space.type.one_rtt?
        next if space.type.one_rtt? && !@handshake_complete
        code = error.application? && !application ? TransportError::ApplicationError.value : error.code
        reason = application || !error.application? ? (error.message || "") : ""
        frame = Frame::ConnectionClose.new(code, 0_u64, reason[0, Math.min(reason.size, 200)], application)
        payload = Writer.build { |writer| Frame.write(writer, frame) }
        packets << Packet.encode(space.type, @destination_id, @source_id, Bytes.empty, space.next_number, payload, keys,
          key_phase: space.type.one_rtt? && @key_phase)
        space.next_number += 1
      end
      return if packets.empty?
      datagram = Slice.join(packets)
      return if datagram.size > amplification_limit
      @sender.call(datagram)
    rescue IO::Error
    end
  end
end
