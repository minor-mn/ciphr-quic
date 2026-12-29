require "socket"
require "./connection"

module Ciphr::QUIC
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
      socket = UDPSocket.new(address.family)
      begin
        socket.connect(address)
      rescue error
        socket.close
        raise error
      end
      connection = Connection.client(host, protocols, roots, untrusted) { |datagram| socket.send(datagram); nil }
      connection.on_close { socket.close rescue nil }
      spawn(name: "ciphr-quic-client") { receive(socket, connection) }
      connection.start
      connection.wait
      connection
    end

    private def self.receive(socket : UDPSocket, connection : Connection) : Nil
      buffer = Bytes.new(2048)
      until connection.closed?
        size, _ = socket.receive(buffer)
        connection.receive(buffer[0, size].dup)
      end
    rescue error : IO::Error
      # Also what the network tells about a port where nobody listens
      connection.abort(error.message || "the socket is closed")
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
    @accepted = Channel(Connection).new(64)
    @mutex = Mutex.new
    @closed = false

    # *identity* is called for each new client, and returns the certificates
    # of the server as DER, its own first, and the key of that one. If it
    # raises, the client gets no answer.
    def initialize(@socket : UDPSocket, @protocols : Array(String), @max_connections : Int32 = 256,
                   &@identity : -> {Array(Bytes), P256::PrivateKey})
      raise Error.new("HTTP/3 needs a CPU with AES", TransportError::InternalError) unless AES128GCM.supported?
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
        # The peer may have a new address, as behind a NAT.
        if connection.receive(datagram)
          @mutex.synchronize { @addresses[connection] = address if @addresses.has_key?(connection) }
        end
        return
      end

      return unless header.type.long? && datagram.size >= Connection::MAX_DATAGRAM
      return negotiate(header, address) unless header.version == VERSION_1
      return unless header.type.initial? && header.destination.size >= 8
      return if size >= @max_connections
      open(header, datagram, address)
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
      end
      connection.on_close do
        @mutex.synchronize do
          @connections.delete(source)
          @connections.delete(original)
          @addresses.delete(connection)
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
