require "./spec_helper"

private alias QUIC = Ciphr::QUIC

describe Ciphr::QUIC::Huffman do
  it "is a complete code without a code that starts another" do
    QUIC::Huffman::CODES.size.should eq(257)
    QUIC::Huffman::CODES.sum { |_, size| 1_u64 << (30 - size) }.should eq(1_u64 << 30)
    codes = QUIC::Huffman::CODES.map { |code, size| code.to_s(2).rjust(size, '0') }.sort!
    codes.each_cons_pair { |first, second| second.starts_with?(first).should be_false }
  end

  it "encodes the examples of RFC 7541, appendix C.4" do
    {
      "www.example.com" => "f1e3c2e5f23a6ba0ab90f4ff",
      "no-cache"        => "a8eb10649cbf",
      "custom-key"      => "25a849e95ba97d7f",
      "custom-value"    => "25a849e95bb8e8b4bf",
    }.each do |text, encoded|
      QUIC::Huffman.encode(text.to_slice).hexstring.should eq(encoded)
      String.new(QUIC::Huffman.decode(encoded.hexbytes)).should eq(text)
    end
  end

  it "decodes every byte" do
    bytes = Bytes.new(256) { |index| index.to_u8 }
    QUIC::Huffman.decode(QUIC::Huffman.encode(bytes)).should eq(bytes)
    random = Random.new(4).random_bytes(5000)
    QUIC::Huffman.decode(QUIC::Huffman.encode(random)).should eq(random)
  end

  it "refuses a wrong end" do
    # A whole byte of padding, zeros as padding, and the end as a symbol
    expect_raises(ArgumentError) { QUIC::Huffman.decode("a8eb10649cbfff".hexbytes) }
    expect_raises(ArgumentError) { QUIC::Huffman.decode("f1e3c2e5f23a6ba0ab90f4fe".hexbytes) }
    expect_raises(ArgumentError) { QUIC::Huffman.decode("fffffffc".hexbytes) }
    QUIC::Huffman.decode(Bytes.empty).empty?.should be_true
  end
end

describe Ciphr::QUIC::QPACK do
  it "reads the example of RFC 9204, appendix B.1" do
    QUIC::QPACK.decode("0000510b2f696e6465782e68746d6c".hexbytes).should eq([{":path", "/index.html"}])
    QUIC::QPACK.encode([{":path", "/index.html"}]).hexstring.should eq("0000510b2f696e6465782e68746d6c")
  end

  it "has the static table of RFC 9204" do
    QUIC::QPACK::STATIC.size.should eq(99)
    QUIC::QPACK::STATIC[15].should eq({":method", "CONNECT"})
    QUIC::QPACK::STATIC[25].should eq({":status", "200"})
    QUIC::QPACK::STATIC[84].should eq({"authorization", ""})
    QUIC::QPACK::STATIC[95].should eq({"user-agent", ""})
    QUIC::QPACK::STATIC[98].should eq({"x-frame-options", "sameorigin"})
    # In the order of the names, apart from the two parts of the table
    names = QUIC::QPACK::STATIC.map(&.[0])
    names[2..14].should eq(names[2..14].sort)
    names[29..62].should eq(names[29..62].sort)
    names[72..98].should eq(names[72..98].sort)
  end

  it "writes and reads fields of all three forms" do
    fields = [
      {":method", "CONNECT"}, {":protocol", "ssh3"}, {":scheme", "https"}, {":authority", "example.com:443"},
      {":path", "/ssh3?user=me"}, {"user-agent", "x" * 300}, {"authorization", "Bearer " + "a" * 2000},
      {"x-" + "n" * 200, ""}, {"server", ""},
    ]
    encoded = QUIC::QPACK.encode(fields)
    encoded[2].should eq(0xcf) # :method CONNECT of the static table
    QUIC::QPACK.decode(encoded).should eq(fields)
  end

  it "reads strings in the Huffman code" do
    name = QUIC::Huffman.encode("custom-key".to_slice)
    value = QUIC::Huffman.encode("custom-value".to_slice)
    io = IO::Memory.new
    name.size.should eq(8)
    # The size of the name does not fit in three bits.
    io.write(Bytes[0, 0, 0x2f, name.size - 7])
    io.write(name)
    io.write_byte(0x80_u8 | value.size)
    io.write(value)
    # user-agent of the static table (95), with a number in two bytes
    io.write(Bytes[0x5f, 95 - 15, 0x80 | value.size])
    io.write(value)
    QUIC::QPACK.decode(io.to_slice).should eq([{"custom-key", "custom-value"}, {"user-agent", "custom-value"}])
  end

  it "refuses what needs the dynamic table, and what is cut" do
    [
      "0100c1",     # entries of the dynamic table are needed
      "000080",     # a field of the dynamic table
      "00004000",   # a name of the dynamic table
      "000010",     # a field after the base
      "000000",     # a name after the base
      "0000ff7f",   # no such field of the static table
      "0000510b2f", # cut
      "00",
      "00005181ff", # a wrong Huffman code
    ].each do |encoded|
      error = expect_raises(QUIC::Error) { QUIC::QPACK.decode(encoded.hexbytes) }
      error.code.should eq(QUIC::QPACK::DECOMPRESSION_FAILED)
    end
  end
end
