require "./spec_helper"

private alias QUIC = Ciphr::QUIC

private def secret(keys : QUIC::Keys) : String
  keys.secret.hexstring
end

describe Ciphr::QUIC::Keys do
  # RFC 9001, appendix A.1
  it "derives the keys of Initial packets" do
    next unless Ciphr::AES128GCM.supported?
    destination = "8394c8f03e515708".hexbytes
    client = QUIC::Keys.initial(destination, client: true)
    secret(client).should eq("c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea")
    client.mask("d1b1c98dd7689fb8ec11d242b123dc9b".hexbytes).hexstring.should eq("437b9aec36")
    server = QUIC::Keys.initial(destination, client: false)
    secret(server).should eq("3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b")
    server.mask("2cd0991cd25b0aac406a5816b6394100".hexbytes).hexstring.should eq("2ec0d8356a")
  end

  # RFC 9001, appendix A.5
  it "protects a short packet with ChaCha20-Poly1305" do
    suite = Ciphr::TLS::CipherSuite::TLS_CHACHA20_POLY1305_SHA256
    keys = QUIC::Keys.new(suite, "9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b".hexbytes)
    packet = QUIC::Packet.encode(QUIC::PacketType::OneRTT, Bytes.empty, Bytes.empty, Bytes.empty, 654360564_u64,
      Bytes[1], keys, number_size: 3)
    packet.hexstring.should eq("4cfe4189655e5cd55c41f69080575d7999c25a5bfb")
    secret(keys.next).should eq("1223504755036d556342ee9361d253421a826c9ecdf3c7148684b36b714881f9")

    header = QUIC::Packet.header(packet, 0)
    header.type.should eq(QUIC::PacketType::OneRTT)
    number, size = QUIC::Packet.unmask(packet, header, keys, 654360563_i64)
    number.should eq(654360564_u64)
    size.should eq(4)
    packet[0, 4].hexstring.should eq("4200bff4")
    keys.open(number, packet[0, size], packet + size).should eq(Bytes[1])
    packet[5] ^= 1
    expect_raises(Ciphr::AuthenticationError) { keys.open(number, packet[0, size], packet + size) }
  end
end

describe Ciphr::QUIC::Packet do
  it "protects and reads long packets" do
    next unless Ciphr::AES128GCM.supported?
    destination, source = Bytes[1, 2, 3, 4, 5, 6, 7, 8], Bytes[9, 9, 9]
    keys = QUIC::Keys.initial(destination, client: true)
    payload = Bytes.new(1100, 0_u8)
    payload[0] = 1
    packet = QUIC::Packet.encode(QUIC::PacketType::Initial, destination, source, Bytes[7, 7], 5_u64, payload, keys)
    packet.size.should eq(payload.size + QUIC::Packet.overhead(QUIC::PacketType::Initial, destination, source, Bytes[7, 7]))
    second = QUIC::Packet.encode(QUIC::PacketType::Handshake, destination, source, Bytes.empty, 0_u64, Bytes[1], keys, number_size: 1)
    datagram = Slice.join({packet, second})

    header = QUIC::Packet.header(datagram, 8)
    header.type.should eq(QUIC::PacketType::Initial)
    header.destination.should eq(destination)
    header.source.should eq(source)
    header.token.should eq(Bytes[7, 7])
    header.size.should eq(packet.size)
    number, size = QUIC::Packet.unmask(datagram, header, keys, -1_i64)
    number.should eq(5)
    keys.open(number, datagram[0, size], datagram[size, header.size - size]).should eq(payload)

    rest = datagram + header.size
    header = QUIC::Packet.header(rest, 8)
    header.type.should eq(QUIC::PacketType::Handshake)
    header.size.should eq(rest.size)
    number, size = QUIC::Packet.unmask(rest, header, keys, -1_i64)
    number.should eq(0)
    # Padded for the sample of the header protection
    keys.open(number, rest[0, size], rest + size).should eq(Bytes[1, 0, 0])
  end

  it "reads the headers of other versions, and rejects malformed ones" do
    negotiation = "80000000000408090a0b040102030400000001".hexbytes
    header = QUIC::Packet.header(negotiation, 4)
    header.version.should eq(0)
    header.destination.should eq(Bytes[8, 9, 10, 11])
    header.source.should eq(Bytes[1, 2, 3, 4])
    expect_raises(QUIC::Error) { QUIC::Packet.header("c000000001".hexbytes, 4) }
    expect_raises(QUIC::Error) { QUIC::Packet.header("c00000000100004005".hexbytes, 4) }
    expect_raises(QUIC::Error) { QUIC::Packet.header(Bytes[0x00, 1, 2, 3, 4], 4) }
    expect_raises(QUIC::Error) { QUIC::Packet.header(Bytes[0x40, 1], 4) }
  end

  # RFC 9000, appendixes A.2 and A.3
  it "shortens and restores packet numbers" do
    QUIC::Packet.number(0x9b32_u64, 2, 0xa82f30ea_i64).should eq(0xa82f9b32_u64)
    QUIC::Packet.number(0_u64, 1, -1_i64).should eq(0)
    QUIC::Packet.number(0xff_u64, 1, 0x100_i64).should eq(0xff)
    QUIC::Packet.number_size(0xac5c02_u64, 0xabe8b3_i64).should eq(2)
    QUIC::Packet.number_size(0xace8fe_u64, 0xabe8b3_i64).should eq(3)
    QUIC::Packet.number_size(0_u64, -1_i64).should eq(1)
  end
end

describe Ciphr::QUIC::Frame do
  it "writes what it reads" do
    frames = [
      QUIC::Frame::Padding.new(3),
      QUIC::Frame::Ping.new,
      QUIC::Frame::Ack.new([{90_u64, 100_u64}, {50_u64, 80_u64}, {0_u64, 0_u64}], 77_u64),
      QUIC::Frame::ResetStream.new(4_u64, 5_u64, 6_u64),
      QUIC::Frame::StopSending.new(4_u64, 5_u64),
      QUIC::Frame::Crypto.new(70000_u64, Bytes[1, 2, 3]),
      QUIC::Frame::NewToken.new(Bytes[9]),
      QUIC::Frame::Stream.new(8_u64, 0_u64, Bytes[1], false),
      QUIC::Frame::Stream.new(8_u64, 1_u64, Bytes.empty, true),
      QUIC::Frame::MaxData.new(1_u64 << 40),
      QUIC::Frame::MaxStreamData.new(8_u64, 9_u64),
      QUIC::Frame::MaxStreams.new(true, 10_u64),
      QUIC::Frame::MaxStreams.new(false, 11_u64),
      QUIC::Frame::DataBlocked.new(12_u64),
      QUIC::Frame::StreamDataBlocked.new(8_u64, 13_u64),
      QUIC::Frame::StreamsBlocked.new(true, 14_u64),
      QUIC::Frame::StreamsBlocked.new(false, 15_u64),
      QUIC::Frame::NewConnectionID.new(2_u64, 1_u64, Bytes[1, 2, 3, 4], Bytes.new(16, 5_u8)),
      QUIC::Frame::RetireConnectionID.new(1_u64),
      QUIC::Frame::PathChallenge.new(Bytes.new(8, 6_u8)),
      QUIC::Frame::PathResponse.new(Bytes.new(8, 7_u8)),
      QUIC::Frame::ConnectionClose.new(10_u64, 6_u64, "why", false),
      QUIC::Frame::ConnectionClose.new(0x100_u64, 0_u64, "", true),
      QUIC::Frame::HandshakeDone.new,
    ] of QUIC::Frame::Any
    payload = QUIC::Writer.build { |writer| frames.each { |frame| QUIC::Frame.write(writer, frame) } }
    QUIC::Frame.parse(payload).should eq(frames)
  end

  it "reads the forms that it does not write" do
    # A STREAM frame to the end of the packet, and an ACK with counts of ECN
    QUIC::Frame.parse("0804aabb".hexbytes).should eq([QUIC::Frame::Stream.new(4_u64, 0_u64, Bytes[0xaa, 0xbb], false)])
    QUIC::Frame.parse("030a00000301020301".hexbytes).should eq([QUIC::Frame::Ack.new([{7_u64, 10_u64}], 0_u64), QUIC::Frame::Ping.new])
  end

  it "rejects malformed frames" do
    {"", "06", "0600", "060005", "1f", "020a000b", "020a0001000900", "1800010009", "18010200"}.each do |hex|
      expect_raises(QUIC::Error) { QUIC::Frame.parse(hex.hexbytes) }
    end
  end
end

describe Ciphr::QUIC::Parameters do
  it "writes what it reads" do
    parameters = QUIC::Parameters.new
    parameters.original_destination_connection_id = Bytes[1, 2]
    parameters.has_original_destination_connection_id = true
    parameters.has_initial_source_connection_id = true
    parameters.max_idle_timeout = 30_000_u64
    parameters.stateless_reset_token = Bytes.new(16, 3_u8)
    parameters.max_udp_payload_size = 1452_u64
    parameters.initial_max_data = 1_u64 << 20
    parameters.initial_max_stream_data_bidi_local = 1_u64
    parameters.initial_max_stream_data_bidi_remote = 2_u64
    parameters.initial_max_stream_data_uni = 3_u64
    parameters.initial_max_streams_bidi = 100_u64
    parameters.initial_max_streams_uni = 3_u64
    parameters.ack_delay_exponent = 4_u64
    parameters.max_ack_delay = 30_u64
    parameters.disable_active_migration = true
    parameters.active_connection_id_limit = 4_u64

    read = QUIC::Parameters.decode(parameters.encode)
    read.original_destination_connection_id.should eq(Bytes[1, 2])
    read.has_original_destination_connection_id?.should be_true
    read.has_initial_source_connection_id?.should be_true
    read.initial_source_connection_id.empty?.should be_true
    read.encode.should eq(parameters.encode)
    read.initial_max_streams_bidi.should eq(100)
    read.disable_active_migration?.should be_true
  end

  it "has the values of RFC 9000 for what is absent, and ignores what it does not know" do
    read = QUIC::Parameters.decode("7f0102abcd".hexbytes)
    read.max_udp_payload_size.should eq(65527)
    read.ack_delay_exponent.should eq(3)
    read.max_ack_delay.should eq(25)
    read.active_connection_id_limit.should eq(2)
    read.initial_max_data.should eq(0)
    read.has_initial_source_connection_id?.should be_false
  end

  it "rejects invalid values" do
    {"0101", "040104040104", "0301ff", "0a0115", "0e0101", "0c0100", "020101", "0b0480004000", "04024000ff"}.each do |hex|
      error = expect_raises(QUIC::Error) { QUIC::Parameters.decode(hex.hexbytes) }
      error.code.should eq(QUIC::TransportError::TransportParameterError.value)
    end
  end
end
