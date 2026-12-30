require "./spec_helper"

private alias QUIC = Ciphr::QUIC
private alias TLS = Ciphr::TLS

private KEY         = Ciphr::P256::PrivateKey.generate
private CERTIFICATE = TLS::Certificate.self_signed(KEY, ["127.0.0.1"])
private ROOTS       = TLS::TrustStore.new([TLS::Certificate.new(CERTIFICATE)])
private BIG         = 200_000

# A server that sends lines back, and much for the line "big". Returns it,
# its port, and its connections.
private def echo_server : {QUIC::Server, Int32, Channel(QUIC::Connection)}
  socket = UDPSocket.new
  socket.bind("127.0.0.1", 0)
  server = QUIC::Server.new(socket, ["echo"]) { {[CERTIFICATE], KEY} }
  connections = Channel(QUIC::Connection).new(8)
  spawn do
    loop do
      connection = server.accept
      connections.send(connection)
      spawn do
        stream = connection.accept_stream
        while line = stream.gets
          stream << (line == "big" ? "y" * BIG : line) << '\n'
          stream.flush
        end
      rescue IO::Error
      end
    end
  rescue IO::Error
  end
  {server, socket.local_address.port, connections}
end

private def within(span = 10.seconds, &block : -> T) : T forall T
  result = Channel({T} | Exception).new(1)
  spawn do
    result.send({block.call})
  rescue error
    result.send(error)
  end
  select
  when value = result.receive
    raise value if value.is_a?(Exception)
    value[0]
  when timeout(span)
    fail "nothing after #{span}"
  end
end

private def ask(stream : IO, line : String) : String
  stream << line << '\n'
  stream.flush
  stream.gets || raise IO::EOFError.new
end

private def feed(socket : UDPSocket, connection : QUIC::Connection) : Nil
  spawn do
    buffer = Bytes.new(2048)
    loop do
      size, _ = socket.receive(buffer)
      connection.receive(buffer[0, size].dup)
    end
  rescue IO::Error
  end
end

private def eventually(span = 5.seconds, & : -> Bool) : Nil
  deadline = Time.instant + span
  until yield
    fail "not after #{span}" if Time.instant > deadline
    sleep 20.milliseconds
  end
end

describe "the address of a client" do
  it "may change: the server goes on there, after an answer from there" do
    next unless Ciphr::AES128GCM.supported?
    server, port, connections = echo_server
    first, second = UDPSocket.new, UDPSocket.new
    first.connect("127.0.0.1", port)
    second.connect("127.0.0.1", port)
    current = first
    client = QUIC::Connection.client("127.0.0.1", ["echo"], ROOTS) { |datagram| current.send(datagram); nil }
    feed(first, client)
    feed(second, client)
    within do
      client.start
      client.wait
      connection = connections.receive
      stream = client.open_stream
      ask(stream, "one").should eq("one")
      server.address(connection).should eq(first.local_address)

      current = second
      ask(stream, "two").should eq("two")
      server.address(connection).should eq(second.local_address)
      # More than a server sends to an address that has not answered
      ask(stream, "big").bytesize.should eq(BIG)
      server.address(connection).should eq(second.local_address)

      # And back, without a question
      current = first
      ask(stream, "three").should eq("three")
      ask(stream, "big").bytesize.should eq(BIG)
      server.address(connection).should eq(first.local_address)
    end
    client.close
    server.close
    first.close
    second.close
  end

  it "may be forged: who does not answer there gets little, and the server goes back" do
    next unless Ciphr::AES128GCM.supported?
    server, port, connections = echo_server
    target = Socket::IPAddress.new("127.0.0.1", port)
    socket = UDPSocket.new
    socket.connect(target)
    # Somebody who has not asked for anything
    victim = UDPSocket.new
    victim.bind("127.0.0.1", 0)
    arrived = 0
    spawn do
      buffer = Bytes.new(2048)
      loop { arrived += victim.receive(buffer)[0] }
    rescue IO::Error
    end

    forge = false
    mute = false
    forged = 0
    client = QUIC::Connection.client("127.0.0.1", ["echo"], ROOTS) do |datagram|
      if forge
        # As if somebody had taken the packet and sent it from elsewhere
        forge = false
        mute = true
        forged = datagram.size
        victim.send(datagram, target)
      elsif !mute
        socket.send(datagram)
      end
      nil
    end
    feed(socket, client)
    within(15.seconds) do
      client.start
      client.wait
      connection = connections.receive
      stream = client.open_stream
      ask(stream, "one").should eq("one")

      forge = true
      stream << "big\n"
      stream.flush
      eventually { server.address(connection) == victim.local_address }
      # Nobody answers there.
      eventually { server.address(connection) == socket.local_address }
      forged.should be > 0
      arrived.should be <= 3 * forged

      mute = false
      stream.gets.try(&.bytesize).should eq(BIG)
      ask(stream, "two").should eq("two")
      arrived.should be <= 3 * forged
    end
    client.close
    server.close
    socket.close
    victim.close
  end

  it "changes when the client gets no answers: it goes on from a new socket" do
    next unless Ciphr::AES128GCM.supported?
    server, port, connections = echo_server
    # Between the client and the server, as a network that can go away
    relay = UDPSocket.new
    relay.bind("127.0.0.1", 0)
    upstreams = {} of Socket::IPAddress => UDPSocket
    gone = Set(Socket::IPAddress).new
    spawn do
      buffer = Bytes.new(2048)
      loop do
        size, from = relay.receive(buffer)
        next if gone.includes?(from)
        upstream = upstreams[from] ||= begin
          created = UDPSocket.new
          created.connect("127.0.0.1", port)
          spawn do
            answer = Bytes.new(2048)
            loop do
              count, _ = created.receive(answer)
              relay.send(answer[0, count], from) unless gone.includes?(from)
            end
          rescue IO::Error
          end
          created
        end
        upstream.send(buffer[0, size])
      end
    rescue IO::Error
    end

    within(20.seconds) do
      client = QUIC::Client.connect("127.0.0.1", relay.local_address.port, ["echo"], ROOTS)
      connection = connections.receive
      stream = client.open_stream
      ask(stream, "one").should eq("one")
      upstreams.size.should eq(1)
      server.address(connection).should eq(upstreams.values[0].local_address)

      gone << upstreams.keys[0]
      ask(stream, "two").should eq("two")
      upstreams.size.should eq(2)
      server.address(connection).should eq(upstreams.values[1].local_address)
      ask(stream, "big").bytesize.should eq(BIG)

      # Once more
      gone << upstreams.keys[1]
      ask(stream, "three").should eq("three")
      upstreams.size.should eq(3)
      ask(stream, "big").bytesize.should eq(BIG)
      client.close
    end
    server.close
    relay.close
    upstreams.each_value(&.close)
  end
end
