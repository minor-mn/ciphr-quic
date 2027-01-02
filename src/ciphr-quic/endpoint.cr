require "socket"
require "./connection"

module Ciphr::QUIC
  # Asks the system for room in *socket* for bursts of a fast connection,
  # up to what it allows.
  #
  # :nodoc:
  def self.enlarge(socket : UDPSocket) : Nil
    {2 * 1024 * 1024, 1024 * 1024, 512 * 1024}.each do |size|
      begin
        socket.recv_buffer_size = size if socket.recv_buffer_size < size
        break
      rescue IO::Error
      end
    end
    {2 * 1024 * 1024, 1024 * 1024, 512 * 1024}.each do |size|
      begin
        socket.send_buffer_size = size if socket.send_buffer_size < size
        break
      rescue IO::Error
      end
    end
  end

  # Opens a connection to a server over UDP.
  module Client
    # Connects to *host* at *port* and waits for the end of the handshake.
    # *protocols* are those to offer (ALPN). *untrusted* decides about a
    # certificate that *roots* do not vouch for.
    #
    # Raises `IO::Error` if there is no answer or the handshake fails.
    def self.connect(host : String, port : Int32, protocols : Array(String),
                     roots : TLS::TrustStore = TLS::TrustStore.system,
                     untrusted : Proc(TLS::Certificate, TLS::CertificateError, Bool) = ->(_certificate : TLS::Certificate, _error : TLS::CertificateError) { false }) : Connection
      raise Error.new("HTTP/3 needs a CPU with AES", TransportError::InternalError) unless AES128GCM.supported?
      address = Socket::Addrinfo.udp(host, port).first.ip_address
      link = Link.new(address)
      connection = uninitialized Connection
      connection = Connection.client(host, protocols, roots, untrusted) do |datagram|
        # As a datagram that is lost, if the address of this side is gone
        spawn { link.renew(connection) } unless link.send(datagram)
        nil
      end
      connection.on_close { link.close }
      connection.on_stall { spawn { link.renew(connection) } }
      link.listen(connection)
      connection.start
      connection.wait
      connection
    end

    # The socket of a client. When the address of this side changes, as from
    # one network to another, there is a new one, and the connection goes on
    # (RFC 9000, section 9).
    private class Link
      # Between two new sockets
      PAUSE = 500.milliseconds

      @socket : UDPSocket
      @renewed : Time::Instant = Time.instant
      @renewing = false
      @closed = false

      def initialize(@address : Socket::IPAddress)
        @socket = open
      end

      private def open : UDPSocket
        socket = UDPSocket.new(@address.family)
        begin
          QUIC.enlarge(socket)
          socket.connect(@address)
        rescue error
          socket.close
          raise error
        end
        socket
      end

      # Returns whether the socket is still usable after sending *datagram*.
      def send(datagram : Bytes) : Bool
        @socket.send(datagram)
        true
      rescue error : IO::Error
        # A full buffer drops the packet, without a new socket.
        error.os_error.in?(Errno::ENOBUFS, Errno::EAGAIN)
      end

      def close : Nil
        @closed = true
        @socket.close rescue nil
      end

      # Gives what arrives to *connection*, in a fiber.
      def listen(connection : Connection) : Nil
        socket = @socket
        spawn(name: "ciphr-quic-client") { receive(socket, connection) }
      end

      # Goes on with a new socket, if there can be one now.
      def renew(connection : Connection) : Nil
        return if @renewing || @closed || Time.instant - @renewed < PAUSE
        return unless connection.migrates?
        @renewing = true
        begin
          socket = begin
            open
          rescue IO::Error
            # There is no network now.
            return
          end
          old = @socket
          moved = begin
            old.local_address.address != socket.local_address.address
          rescue IO::Error
            true
          end
          @socket = socket
          @renewed = Time.instant
          old.close rescue nil
          if @closed
            socket.close rescue nil
            return
          end
          listen(connection)
          connection.path_renewed(moved)
        ensure
          @renewing = false
        end
      end

      private def receive(socket : UDPSocket, connection : Connection) : Nil
        buffer = Bytes.new(2048)
        until connection.closed?
          size, _ = socket.receive(buffer)
          connection.receive(buffer[0, size].dup)
        end
      rescue error : IO::Error
        # Another socket has taken over.
        return unless @socket.same?(socket)
        # What the network tells about a port where nobody listens ends the
        # connection. Anything else may be about the address of this side.
        refused = error.os_error == Errno::ECONNREFUSED
        return connection.abort(error.message || "the socket is closed") if refused || !connection.migrates?
        until connection.closed? || !@socket.same?(socket)
          renew(connection)
          sleep PAUSE
        end
      end
    end
  end

  # Takes the connections of clients on one UDP socket.
  #
  # Nothing that a client sends ends the server: what cannot be read is
  # dropped, and a connection that fails is forgotten.
  class Server
    # The connections that there are at a time, with those whose handshake is
    # not complete. Further clients get no answer.
    getter max_connections : Int32

    @connections = {} of Bytes => Connection
    @addresses = {} of Connection => Socket::IPAddress
    # The last address of each that its peer has answered from
    @trusted = {} of Connection => Socket::IPAddress
    @accepted = Channel(Connection).new(64)
    @mutex = Mutex.new
    @closed = false

    # *identity* is called for each new client, and returns the certificates
    # of the server as DER, its own first, and the key of that one, P-256 or
    # P-384. If it
    # raises, the client gets no answer.
    def initialize(@socket : UDPSocket, @protocols : Array(String), @max_connections : Int32 = 256,
                   &identity : -> {Array(Bytes), K}) forall K
      # The key is P-256 or P-384: a block for one kind only is taken as well.
      @identity = -> : {Array(Bytes), TLS::PrivateKey} do
        chain, key = identity.call
        {chain, key.as(TLS::PrivateKey)}
      end
      raise Error.new("HTTP/3 needs a CPU with AES", TransportError::InternalError) unless AES128GCM.supported?
      QUIC.enlarge(@socket)
      spawn(name: "ciphr-quic-server") { receive }
    end

    # Waits for the next connection whose handshake is complete. Raises
    # `IO::Error` when the server is closed.
    def accept : Connection
      @accepted.receive? || raise IO::Error.new("the server is closed")
    end

    # The address that the packets of *connection* come from now.
    def address(connection : Connection) : Socket::IPAddress
      @mutex.synchronize { @addresses[connection]? } || raise IO::Error.new("the connection is closed")
    end

    # The connections that there are now.
    def size : Int32
      @mutex.synchronize { @addresses.size }
    end

    # Ends all connections, and closes the socket.
    def close : Nil
      return if @closed
      @closed = true
      @mutex.synchronize { @addresses.keys }.each(&.close)
      @accepted.close
      @socket.close rescue nil
    end

    def closed? : Bool
      @closed
    end

    private def receive : Nil
      buffer = Bytes.new(2048)
      until @closed
        begin
          size, address = @socket.receive(buffer)
        rescue IO::Error
          break if @closed || @socket.closed?
          next
        end
        begin
          dispatch(buffer[0, size].dup, address)
        rescue IO::Error | ArgumentError
          # Not a packet for this server
        end
      end
    ensure
      close
    end

    private def dispatch(datagram : Bytes, address : Socket::IPAddress) : Nil
      return if datagram.empty?
      header = Packet.header(datagram, Connection::ID_SIZE)
      if connection = @mutex.synchronize { @connections[header.destination]? }
        move(connection, address, datagram.size) if connection.receive(datagram)
        return
      end

      return unless header.type.long? && datagram.size >= Connection::MAX_DATAGRAM
      return negotiate(header, address) unless header.version == VERSION_1
      return unless header.type.initial? && header.destination.size >= 8
      return if size >= @max_connections
      open(header, datagram, address)
    end

    # The peer may have a new address, as behind a NAT or in another network.
    # What it gets there is limited until it has answered from there, as the
    # address may be forged (RFC 9000, section 9.3).
    private def move(connection : Connection, address : Socket::IPAddress, size : Int32) : Nil
      # Not during the handshake
      return unless connection.established?
      known = false
      reset = false
      @mutex.synchronize do
        current = @addresses[connection]?
        return if current.nil? || current == address
        @addresses[connection] = address
        known = @trusted[connection]? == address
        reset = current.address != address.address
      end
      known ? connection.trust_path : connection.validate_path(size, reset)
    end

    private def open(header : Packet::Header, datagram : Bytes, address : Socket::IPAddress) : Nil
      chain, key = begin
        @identity.call
      rescue
        return
      end
      source = Random::Secure.random_bytes(Connection::ID_SIZE)
      original = header.destination.dup
      connection = uninitialized Connection
      connection = Connection.server(chain, key, @protocols, source, header.source.dup, original) do |packet|
        if target = @mutex.synchronize { @addresses[connection]? }
          @socket.send(packet, target)
        end
        nil
      end
      @mutex.synchronize do
        @connections[source] = connection
        @connections[original] = connection
        @addresses[connection] = address
        @trusted[connection] = address
      end
      connection.on_close do
        @mutex.synchronize do
          @connections.delete(source)
          @connections.delete(original)
          @addresses.delete(connection)
          @trusted.delete(connection)
        end
      end
      connection.on_path do |valid|
        @mutex.synchronize do
          current, trusted = @addresses[connection]?, @trusted[connection]?
          next unless current && trusted
          if valid
            @trusted[connection] = current
          else
            @addresses[connection] = trusted
          end
        end
      end
      connection.start
      connection.receive(datagram)
      spawn(name: "ciphr-quic-accept") do
        connection.wait
        select
        when @accepted.send(connection)
        else
          connection.close
        end
      rescue IO::Error | Channel::ClosedError
        connection.close
      end
    end

    # Tells a client with another version which one there is (RFC 9000,
    # section 6).
    private def negotiate(header : Packet::Header, address : Socket::IPAddress) : Nil
      return if header.version == 0
      packet = Writer.build do |writer|
        writer.uint8(0x80 | Random::Secure.rand(0x80))
        writer.uint32(0)
        writer.uint8(header.source.size)
        writer.bytes(header.source)
        writer.uint8(header.destination.size)
        writer.bytes(header.destination)
        writer.uint32(VERSION_1)
      end
      @socket.send(packet, address)
    end
  end
end
