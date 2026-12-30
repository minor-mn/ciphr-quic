require "./buffers"

module Ciphr::QUIC
  # Lets fibers wait for a change of the state that a mutex protects.
  #
  # :nodoc:
  class Notifier
    @waiting = Deque(Channel(Nil)).new

    # Unlocks *mutex* until `#notify` is called.
    def wait(mutex : Mutex) : Nil
      channel = Channel(Nil).new(1)
      @waiting << channel
      mutex.unlock
      begin
        channel.receive
      ensure
        mutex.lock
      end
    end

    def notify : Nil
      while channel = @waiting.shift?
        channel.send(nil)
      end
    end
  end

  # A stream of a `Connection` (RFC 9000, section 2): bytes in order in one
  # direction or in both.
  #
  # Reading returns 0 at the end of what the peer sends, and raises `Error`
  # if the peer has given up the stream or the connection has ended.
  # `#close_write` ends what this side sends and leaves the other direction
  # open, `#close` ends both.
  class Stream < IO
    # The most bytes that wait to be sent or acknowledged before `#write`
    # waits.
    SEND_BUFFER = 4 * 1024 * 1024

    getter id : UInt64

    # :nodoc:
    getter send_buffer = SendBuffer.new
    # :nodoc:
    getter receive_buffer = ReceiveBuffer.new

    # The offset up to which the peer takes data, and the highest that was
    # sent.
    #
    # :nodoc:
    property send_limit : UInt64
    # :nodoc:
    property send_highest = 0_u64

    # The end was written, is still to be sent, and has arrived.
    #
    # :nodoc:
    property? fin_queued = false
    # :nodoc:
    property? fin_pending = false
    # :nodoc:
    property? fin_acknowledged = false

    # This side has given up sending.
    #
    # :nodoc:
    property? reset_sent = false

    # The offset up to which this side takes data.
    #
    # :nodoc:
    property receive_limit : UInt64

    # The bytes of the peer that count against the limits, and those that
    # were read or given up.
    #
    # :nodoc:
    property counted = 0_u64
    # :nodoc:
    property consumed = 0_u64

    # The size of all that the peer sends, or -1 while it is not known.
    #
    # :nodoc:
    property final_size = -1_i64

    # :nodoc:
    property? reset_received = false

    # The code that the peer gave when it gave up the stream.
    getter reset_code = 0_u64

    # This side does not read any more.
    #
    # :nodoc:
    property? read_closed = false

    # :nodoc:
    getter readers = Notifier.new
    # :nodoc:
    getter writers = Notifier.new

    # :nodoc:
    def initialize(@connection : Connection, @id : UInt64, @readable : Bool, @writable : Bool,
                   @send_limit : UInt64, @receive_limit : UInt64)
    end

    # Whether both sides can send, and not only the one that opened it.
    def bidirectional? : Bool
      @id & 2 == 0
    end

    # Whether the client has opened it.
    def client_initiated? : Bool
      @id & 1 == 0
    end

    def readable? : Bool
      @readable
    end

    def writable? : Bool
      @writable
    end

    def read(slice : Bytes) : Int32
      return 0 if slice.empty?
      @connection.synchronize do
        loop do
          raise IO::Error.new("stream not opened for reading") unless @readable
          return 0 if @read_closed
          count = @receive_buffer.read(slice)
          if count > 0
            @connection.consumed(self, count)
            return count
          end
          raise QUIC::Error.new("the peer has given up the stream with code #{@reset_code}", @reset_code, application: true, remote: true) if @reset_received
          if @final_size >= 0 && @receive_buffer.offset == @final_size.to_u64
            @connection.release(self)
            return 0
          end
          @connection.check_open
          @readers.wait(@connection.mutex)
        end
      end
    end

    def write(slice : Bytes) : Nil
      @connection.synchronize do
        until slice.empty?
          raise IO::Error.new("stream not opened for writing") unless @writable
          @connection.check_open
          raise IO::Error.new("stream closed for writing") if @fin_queued
          raise QUIC::Error.new("the peer does not read the stream any more", @reset_code, application: true, remote: true) if @reset_sent
          room = SEND_BUFFER - @send_buffer.buffered.to_i
          if room <= 0
            @writers.wait(@connection.mutex)
            next
          end
          part = slice[0, Math.min(room, slice.size)]
          @send_buffer.write(part)
          slice += part.size
          @connection.send(self)
        end
      end
    end

    # Ends what this side sends. The peer reads the end after all that was
    # written. The other direction stays open.
    def close_write : Nil
      @connection.synchronize do
        return if !@writable || @fin_queued || @reset_sent || @connection.closed?
        @fin_queued = true
        @fin_pending = true
        @connection.send(self)
      end
    end

    # Ends both directions: as `#close_write`, and what the peer still sends
    # is not read.
    def close : Nil
      return if @closed
      @closed = true
      close_write
      @connection.synchronize do
        next if !@readable || @read_closed || @connection.closed?
        @read_closed = true
        @connection.stop_reading(self, 0_u64)
        @readers.notify
      end
    end

    @closed = false

    def closed? : Bool
      @closed
    end

    # Gives up what this side sends: the peer gets *code* in place of the
    # rest.
    def reset(code : UInt64) : Nil
      @connection.synchronize do
        return if !@writable || @reset_sent || @connection.closed?
        @connection.reset(self, code)
      end
    end

    # Tells the peer with *code* that this side does not read any more.
    def stop_reading(code : UInt64) : Nil
      @connection.synchronize do
        return if !@readable || @read_closed || @connection.closed?
        @read_closed = true
        @connection.stop_reading(self, code)
        @readers.notify
      end
    end

    # :nodoc:
    def receive_reset(code : UInt64) : Nil
      @reset_received = true
      @reset_code = code
      @readers.notify
    end

    # The peer does not read any more.
    #
    # :nodoc:
    def stopped(code : UInt64) : Nil
      @reset_sent = true
      @reset_code = code
      @writers.notify
    end

    # Whether nothing is left to do in either direction.
    #
    # :nodoc:
    def finished? : Bool
      sent = !@writable || @reset_sent || (@fin_queued && @fin_acknowledged && @send_buffer.acknowledged?)
      received = !@readable || @reset_received ||
                 (@final_size >= 0 && (@read_closed || @receive_buffer.offset == @final_size.to_u64))
      sent && received
    end

    # Whether there is something to send below *limit*, or the end.
    #
    # :nodoc:
    def sendable?(limit : UInt64) : Bool
      return false if @reset_sent
      @send_buffer.pending?(limit) || (@fin_pending && !@send_buffer.pending?)
    end
  end
end
