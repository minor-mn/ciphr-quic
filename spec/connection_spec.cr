require "./spec_helper"

private alias QUIC = Ciphr::QUIC
private alias TLS = Ciphr::TLS

private KEY         = Ciphr::P256::PrivateKey.generate
private CERTIFICATE = TLS::Certificate.self_signed(KEY, ["localhost"])
private ROOTS       = TLS::TrustStore.new([TLS::Certificate.new(CERTIFICATE)])

# Carries datagrams between two connections, and loses some.
class Network
  property client : QUIC::Connection?
  property server : QUIC::Connection?

  # Gets each datagram and whether it is from the client, and returns
  # whether to deliver it.
  property filter : Proc(Bytes, Bool, Bool) = ->(_datagram : Bytes, _from_client : Bool) { true }
  getter delivered = 0

  @queue = Channel({Bytes, Bool}).new(100_000)

  def initialize
    spawn do
      while item = @queue.receive?
        datagram, from_client = item
        next unless filter.call(datagram, from_client)
        @delivered += 1
        (from_client ? server : client).try(&.receive(datagram))
      end
    end
  end

  def send(datagram : Bytes, from_client : Bool) : Nil
    @queue.send({datagram.dup, from_client})
  end

  def close : Nil
    @queue.close
  end
end

private def connect(network = Network.new, protocols = ["test"], server_protocols = ["test"]) : {QUIC::Connection, QUIC::Connection, Network}
  client = QUIC::Connection.client("localhost", protocols, ROOTS) { |datagram| network.send(datagram, true) }
  server = QUIC::Connection.server([CERTIFICATE], KEY, server_protocols, Random::Secure.random_bytes(8), client.source_id,
    Bytes.empty) { |datagram| network.send(datagram, false) }
  {client, server, network}
end

# A server that starts with the first packet of the client, as an endpoint
# makes it.
private def pair(network = Network.new, server_protocols = ["test"], start = true) : {QUIC::Connection, QUIC::Connection, Network}
  first = Channel(QUIC::Packet::Header).new(1)
  network.server = nil
  pending = [] of Bytes
  client = QUIC::Connection.client("localhost", ["test"], ROOTS) do |datagram|
    if network.server
      network.send(datagram, true)
    else
      header = QUIC::Packet.header(datagram, 8)
      server = QUIC::Connection.server([CERTIFICATE], KEY, server_protocols, Random::Secure.random_bytes(8),
        header.source, header.destination) { |answer| network.send(answer, false) }
      network.server = server
      server.start
      network.send(datagram, true)
    end
  end
  network.client = client
  client.start
  10.times do
    break if network.server
    Fiber.yield
  end
  {client, network.server.not_nil!, network}
end

private def within(span = 10.seconds, &block : -> T) : T forall T
  # The value in a tuple: it may be an exception that was expected.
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

describe Ciphr::QUIC::Connection do
  it "completes the handshake" do
    next unless Ciphr::AES128GCM.supported?
    client, server, network = pair
    within { client.wait; server.wait }
    client.protocol.should eq("test")
    server.protocol.should eq("test")
    client.peer_certificate.should eq(CERTIFICATE)
    client.export("EXPORTER-test").should eq(server.export("EXPORTER-test"))
    client.close
    within { loop { break if server.closed?; sleep 1.millisecond } }
    server.error.remote?.should be_true
    network.close
  end

  it "carries streams in both directions, with the end of each" do
    next unless Ciphr::AES128GCM.supported?
    client, server, network = pair
    within do
      client.wait
      stream = client.open_stream
      stream.bidirectional?.should be_true
      stream << "hello"
      stream.flush
      accepted = server.accept_stream
      accepted.id.should eq(stream.id)
      accepted.read_string(5).should eq("hello")
      accepted << "world"
      accepted.close_write
      stream.gets_to_end.should eq("world")
      stream << " again"
      stream.close_write
      accepted.gets_to_end.should eq(" again")

      one_way = server.open_stream(bidirectional: false)
      one_way.readable?.should be_false
      one_way << "notice"
      one_way.close
      incoming = client.accept_stream
      incoming.writable?.should be_false
      incoming.gets_to_end.should eq("notice")
      expect_raises(IO::Error) { incoming << "x" }
    end
    client.close
    network.close
  end

  it "transfers much data although packets are lost" do
    next unless Ciphr::AES128GCM.supported?
    network = Network.new
    random = Random.new(5)
    count = 0
    network.filter = ->(_datagram : Bytes, _from_client : Bool) do
      count += 1
      # Not the first ones, so that the test stays fast
      count < 6 || random.rand(100) >= 3
    end
    client, server, _ = pair(network)
    data = Random.new(6).random_bytes(3_000_000)
    within(60.seconds) do
      client.wait
      stream = client.open_stream
      spawn do
        stream.write(data)
        stream.close_write
      end
      accepted = server.accept_stream
      spawn do
        IO.copy(accepted, accepted)
        accepted.close_write
      end
      echoed = stream.getb_to_end
      echoed.size.should eq(data.size)
      (echoed == data).should be_true
    end
    client.close
    network.close
  end

  it "goes on to new keys, from either side" do
    next unless Ciphr::AES128GCM.supported?
    client, server, network = pair
    within do
      client.wait
      stream = client.open_stream
      accepted = uninitialized QUIC::Stream
      6.times do |round|
        stream << "round #{round}"
        accepted = server.accept_stream if round == 0
        accepted.read_string(7).should eq("round #{round}")
        accepted << "answer #{round}"
        stream.read_string(8).should eq("answer #{round}")
        side = round.even? ? client : server
        updated = false
        200.times do
          break if updated = side.update_keys
          sleep 1.millisecond
        end
        updated.should be_true
      end
      stream.write(Bytes.new(300_000, 7_u8))
      stream.close_write
      accepted.getb_to_end.size.should eq(300_000)
    end
    client.closed?.should be_false
    server.closed?.should be_false
    client.close
    network.close
  end

  it "fails without a protocol in common" do
    next unless Ciphr::AES128GCM.supported?
    client, server, network = pair(server_protocols: ["other"])
    error = within { expect_raises(QUIC::Error) { client.wait } }
    error.code.should eq(QUIC::TransportError::CryptoError.value + 120)
    error.remote?.should be_true
    server.closed?.should be_true
    expect_raises(QUIC::Error) { client.open_stream }
    expect_raises(QUIC::Error) { client.accept_stream }
    network.close
  end

  it "tells the streams when the peer ends the connection or a stream" do
    next unless Ciphr::AES128GCM.supported?
    client, server, network = pair
    within do
      client.wait
      stream = client.open_stream
      stream << "x"
      accepted = server.accept_stream
      accepted.read_string(1).should eq("x")

      accepted.reset(7_u64)
      error = expect_raises(QUIC::Error) { stream.gets_to_end }
      error.code.should eq(7)
      accepted.stop_reading(9_u64)
      error = expect_raises(QUIC::Error) do
        loop { stream << "y"; sleep 1.millisecond }
      end
      error.code.should eq(9)

      other = client.open_stream
      other << "z"
      reader = server.accept_stream
      server.close(42_u64, "enough")
      error = expect_raises(QUIC::Error) { other.gets_to_end }
      error.code.should eq(42)
      error.application?.should be_true
      error.message.to_s.should contain("enough")
      expect_raises(QUIC::Error) { reader.gets_to_end }
    end
    network.close
  end

  it "holds back a sender whose data is not read" do
    next unless Ciphr::AES128GCM.supported?
    client, server, network = pair
    chunks = (QUIC::Connection::STREAM_WINDOW + QUIC::Stream::SEND_BUFFER).to_i // 100_000 + 20
    total = chunks * 100_000
    within(30.seconds) do
      client.wait
      stream = client.open_stream
      written = 0
      spawn do
        chunks.times do
          stream.write(Bytes.new(100_000))
          written += 100_000
        end
        stream.close_write
      rescue IO::Error
      end
      accepted = server.accept_stream
      sleep 300.milliseconds
      # The window of the stream, and what waits to be sent
      written.should be < total
      (written <= QUIC::Connection::STREAM_WINDOW + QUIC::Stream::SEND_BUFFER + 100_000).should be_true
      accepted.getb_to_end.size.should eq(total)
    end
    client.close
    network.close
  end
end
