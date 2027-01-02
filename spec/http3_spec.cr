require "./spec_helper"

private alias QUIC = Ciphr::QUIC
private alias HTTP3 = Ciphr::QUIC::HTTP3
private alias TLS = Ciphr::TLS
private alias DER = Ciphr::TLS::DER

private KEY         = Ciphr::P256::PrivateKey.generate
private CERTIFICATE = TLS::Certificate.self_signed(KEY, ["127.0.0.1"])
private ROOTS       = TLS::TrustStore.new([TLS::Certificate.new(CERTIFICATE)])

private def listen(protocols = [HTTP3::PROTOCOL], &identity : -> {Array(Bytes), K}) : {QUIC::Server, Int32} forall K
  socket = UDPSocket.new
  socket.bind("127.0.0.1", 0)
  {QUIC::Server.new(socket, protocols, &identity), socket.local_address.port}
end

private def listen(protocols = [HTTP3::PROTOCOL]) : {QUIC::Server, Int32}
  listen(protocols) { {[CERTIFICATE], KEY} }
end

# A certificate for *key* on P-384 that `KEY` has signed, as `CERTIFICATE`.
private def p384_certificate(key : Ciphr::P384::PrivateKey) : Bytes
  oid = ->(hex : String) { DER.encode(DER::OID, hex.hexbytes) }
  algorithm = DER.encode(DER::SEQUENCE, oid.call("2a8648ce3d040302"))
  issuer = DER.encode(DER::SEQUENCE, DER.encode(0x31_u8, DER.encode(DER::SEQUENCE, oid.call("550403"), DER.encode(0x0c_u8, "127.0.0.1".to_slice))))
  subject = DER.encode(DER::SEQUENCE, DER.encode(0x31_u8, DER.encode(DER::SEQUENCE, oid.call("550403"), DER.encode(0x0c_u8, "p384".to_slice))))
  public_key = key.public_key
  body = DER.encode(DER::SEQUENCE,
    DER.encode(DER.constructed(0), DER.encode_integer(Bytes[2])),
    DER.encode_integer(Bytes[2]),
    algorithm,
    issuer,
    DER.encode(DER::SEQUENCE, DER.encode(DER::UTC_TIME, "240101000000Z".to_slice), DER.encode(DER::UTC_TIME, "491231235959Z".to_slice)),
    subject,
    DER.encode(DER::SEQUENCE,
      DER.encode(DER::SEQUENCE, oid.call("2a8648ce3d0201"), oid.call("2b81040022")),
      DER.encode(DER::BIT_STRING, Bytes[0, 4], public_key.x, public_key.y)),
    DER.encode(DER.constructed(3), DER.encode(DER::SEQUENCE,
      DER.encode(DER::SEQUENCE, oid.call("551d11"), DER.encode(DER::OCTET_STRING,
        DER.encode(DER::SEQUENCE, DER.encode(DER.primitive(7), Bytes[127, 0, 0, 1])))))))
  DER.encode(DER::SEQUENCE, body, algorithm, DER.encode(DER::BIT_STRING, Bytes[0], TLS::Signature.encode_ecdsa(KEY.sign(body))))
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

describe Ciphr::QUIC::Server do
  it "has a certificate with a key on P-384" do
    next unless Ciphr::AES128GCM.supported?
    key = Ciphr::P384::PrivateKey.generate
    certificate = p384_certificate(key)
    server, port = listen(["echo"]) { {[certificate, CERTIFICATE], key} }
    spawn do
      stream = server.accept.accept_stream
      IO.copy(stream, stream)
      stream.close_write
    rescue IO::Error
    end
    within do
      client = QUIC::Client.connect("127.0.0.1", port, ["echo"], ROOTS)
      client.peer_certificate.should eq(certificate)
      TLS::Certificate.new(client.peer_certificate).public_key.should eq(key.public_key)
      stream = client.open_stream
      stream << "hello"
      stream.close_write
      stream.gets_to_end.should eq("hello")
      client.close
    end
    server.close

    # With another key than that of the certificate, no client gets in.
    server, port = listen(["echo"]) { {[certificate, CERTIFICATE], Ciphr::P384::PrivateKey.generate} }
    within do
      expect_raises(QUIC::Error, "does not have the key of its certificate") { QUIC::Client.connect("127.0.0.1", port, ["echo"], ROOTS) }
    end
    server.close
  end

  it "takes several clients on one socket" do
    next unless Ciphr::AES128GCM.supported?
    server, port = listen(["echo"])
    spawn do
      loop do
        connection = server.accept
        spawn do
          stream = connection.accept_stream
          IO.copy(stream, stream)
          stream.close_write
        rescue IO::Error
        end
      end
    rescue IO::Error
    end
    within do
      clients = Array.new(3) { QUIC::Client.connect("127.0.0.1", port, ["echo"], ROOTS) }
      clients.each_with_index do |client, index|
        stream = client.open_stream
        stream << "client #{index}"
        stream.close_write
        stream.gets_to_end.should eq("client #{index}")
      end
      server.size.should eq(3)
      server.address(server.@addresses.keys.first).address.should eq("127.0.0.1")
      clients.each(&.close)
      loop { break if server.size == 0; sleep 1.millisecond }
    end
    server.close
  end

  it "refuses a certificate that is not trusted, unless the caller takes it" do
    next unless Ciphr::AES128GCM.supported?
    server, port = listen(["echo"])
    within do
      expect_raises(IO::Error) { QUIC::Client.connect("127.0.0.1", port, ["echo"], TLS::TrustStore.new([] of TLS::Certificate)) }
      seen = Bytes.empty
      client = QUIC::Client.connect("127.0.0.1", port, ["echo"], TLS::TrustStore.new([] of TLS::Certificate),
        ->(certificate : TLS::Certificate, _error : TLS::CertificateError) { seen = certificate.to_slice; true })
      seen.should eq(CERTIFICATE)
      client.peer_certificate.should eq(CERTIFICATE)
      client.close
    end
    server.close
  end

  it "stays there when its certificate cannot be read, and for what is not QUIC" do
    next unless Ciphr::AES128GCM.supported?
    broken = true
    server, port = listen(["echo"]) do
      raise "no certificate" if broken
      {[CERTIFICATE], KEY}
    end
    junk = UDPSocket.new
    junk.connect("127.0.0.1", port)
    junk.send(Bytes.new(1200, 0x41_u8))
    junk.send(Bytes.new(3))
    noise = Random::Secure.random_bytes(1300)
    noise[0] &= 0x7f_u8 # not another version, which gets an answer
    junk.send(noise)
    # Another version: the server tells which one it has.
    junk.send(("c0" + "0a0a0a0a" + "08" + "01" * 8 + "04" + "02" * 4).hexbytes + Bytes.new(1200))
    answer = Bytes.new(100)
    size = within { junk.receive(answer)[0] }
    answer[1, size - 1].hexstring.should eq("00000000" + "04" + "02" * 4 + "08" + "01" * 8 + "00000001")
    junk.close

    spawn do
      QUIC::Client.connect("127.0.0.1", port, ["echo"], ROOTS)
    rescue IO::Error
    end
    sleep 100.milliseconds
    server.size.should eq(0)
    broken = false
    within { QUIC::Client.connect("127.0.0.1", port, ["echo"], ROOTS).close }
    server.close
  end

  it "fails when nobody listens" do
    next unless Ciphr::AES128GCM.supported?
    socket = UDPSocket.new
    socket.bind("127.0.0.1", 0)
    port = socket.local_address.port
    socket.close
    within(15.seconds) { expect_raises(IO::Error) { QUIC::Client.connect("127.0.0.1", port, ["echo"], ROOTS) } }
  end

  it "asks the system for larger UDP socket buffers" do
    next unless Ciphr::AES128GCM.supported?
    socket = UDPSocket.new
    socket.bind("127.0.0.1", 0)
    server = QUIC::Server.new(socket, ["echo"]) { {[CERTIFICATE], KEY} }
    socket.recv_buffer_size.should be >= 512 * 1024
    socket.send_buffer_size.should be >= 512 * 1024
    server.close
  end
end

describe Ciphr::QUIC::HTTP3 do
  it "opens a tunnel with CONNECT and a protocol, and streams beside it" do
    next unless Ciphr::AES128GCM.supported?
    server, port = listen
    requests = Channel(HTTP3::Request).new(4)
    exporter = Channel(Bytes).new(1)
    spawn do
      http = HTTP3::Connection.new(server.accept)
      exporter.send(http.quic.export("EXPORTER-test"))
      spawn do
        loop do
          type, stream = http.accept_stream
          stream << "type #{type.to_s(16)}: " << stream.gets_to_end
          stream.close_write
        end
      rescue IO::Error
      end
      loop do
        request = http.accept
        requests.send(request)
        if request.method == "CONNECT" && request.protocol == "ssh3" && request.path.starts_with?("/ssh3")
          request.respond(200, HTTP::Headers{"Server" => "test"})
        else
          request.respond(404)
          request.stream.close
        end
      end
    rescue IO::Error
    end

    within do
      http = HTTP3::Connection.new(QUIC::Client.connect("127.0.0.1", port, [HTTP3::PROTOCOL], ROOTS))
      http.quic.protocol.should eq("h3")
      response = http.connect("127.0.0.1:#{port}", "/ssh3?user=me", "ssh3",
        HTTP::Headers{"User-Agent" => "SSH 3.0 test", "Authorization" => "Bearer abc"})
      http.connect_protocol?.should be_true
      response.status.should eq(200)
      response.headers["server"].should eq("test")
      request = requests.receive
      request.method.should eq("CONNECT")
      request.protocol.should eq("ssh3")
      request.scheme.should eq("https")
      request.authority.should eq("127.0.0.1:#{port}")
      request.path.should eq("/ssh3?user=me")
      request.headers["user-agent"].should eq("SSH 3.0 test")
      request.headers["authorization"].should eq("Bearer abc")
      request.stream.id.should eq(response.stream.id)
      http.quic.export("EXPORTER-test").should eq(exporter.receive)

      # The tunnel itself carries bytes as they are.
      response.stream << "ping"
      request.stream.read_string(4).should eq("ping")

      2.times do |index|
        stream = http.open_stream(0xaf3627e6_u64)
        stream << "channel #{index}"
        stream.close_write
        stream.gets_to_end.should eq("type af3627e6: channel #{index}")
      end

      http.connect("127.0.0.1:#{port}", "/other", "ssh3").status.should eq(404)
      requests.receive.path.should eq("/other")
      http.close
    end
    server.close
  end

  it "does not ask a server without tunnels for one" do
    next unless Ciphr::AES128GCM.supported?
    server, port = listen
    spawn do
      # As a client: its settings do not offer tunnels.
      quic = server.accept
      control = quic.open_stream(bidirectional: false)
      control.write(Bytes[0x00, 0x04, 0x00])
    rescue IO::Error
    end
    within do
      http = HTTP3::Connection.new(QUIC::Client.connect("127.0.0.1", port, [HTTP3::PROTOCOL], ROOTS))
      expect_raises(QUIC::Error, "no tunnels") { http.connect("127.0.0.1", "/ssh3", "ssh3") }
      http.close
    end
    server.close
  end

  it "ends the connection for what HTTP/3 does not allow, and a request alone for wrong fields" do
    next unless Ciphr::AES128GCM.supported?
    server, port = listen
    https = Channel(HTTP3::Connection).new(4)
    spawn do
      loop { https.send(HTTP3::Connection.new(server.accept)) }
    rescue IO::Error
    end
    within do
      # A request without a method: only the stream ends.
      quic = QUIC::Client.connect("127.0.0.1", port, [HTTP3::PROTOCOL], ROOTS)
      http = https.receive
      stream = quic.open_stream
      HTTP3.write_frame(stream, 0x01_u64, QUIC::QPACK.encode([{":path", "/"}]))
      error = expect_raises(QUIC::Error) { stream.gets_to_end }
      error.code.should eq(HTTP3::ErrorCode::MessageError.value)
      quic.closed?.should be_false

      # A frame of data before the fields
      stream = quic.open_stream
      stream.write(Bytes[0x00, 0x01, 0x41])
      error = expect_raises(QUIC::Error) { stream.gets_to_end }
      error.code.should eq(HTTP3::ErrorCode::FrameUnexpected.value)
      error.remote?.should be_true

      # A control stream that does not start with settings
      quic = QUIC::Client.connect("127.0.0.1", port, [HTTP3::PROTOCOL], ROOTS)
      http = https.receive
      control = quic.open_stream(bidirectional: false)
      control.write(Bytes[0x00, 0x07, 0x01, 0x00])
      expect_raises(QUIC::Error) { http.wait_settings }
      loop { break if quic.closed?; sleep 1.millisecond }
      quic.error.code.should eq(HTTP3::ErrorCode::MissingSettings.value)
    end
    server.close
  end
end
