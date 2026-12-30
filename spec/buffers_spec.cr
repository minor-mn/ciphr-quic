require "./spec_helper"

private alias QUIC = Ciphr::QUIC

describe Ciphr::QUIC::RangeSet do
  it "joins and splits runs" do
    set = QUIC::RangeSet.new
    set.add(10_u64, 20_u64)
    set.add(30_u64, 40_u64)
    set.add(0_u64, 5_u64)
    set.ranges.should eq([{0_u64, 5_u64}, {10_u64, 20_u64}, {30_u64, 40_u64}])
    set.add(20_u64, 30_u64)
    set.ranges.should eq([{0_u64, 5_u64}, {10_u64, 40_u64}])
    set.add(3_u64, 12_u64)
    set.ranges.should eq([{0_u64, 40_u64}])
    set.remove(5_u64, 10_u64)
    set.remove(35_u64, 50_u64)
    set.ranges.should eq([{0_u64, 5_u64}, {10_u64, 35_u64}])
    set.includes?(4_u64).should be_true
    set.includes?(5_u64).should be_false
    set.missing(2_u64, 40_u64).should eq([{5_u64, 10_u64}, {35_u64, 40_u64}])
    set.missing(11_u64, 12_u64).empty?.should be_true
    set.limit(1)
    set.ranges.should eq([{10_u64, 35_u64}])
    set.remove(0_u64, 100_u64)
    set.empty?.should be_true
  end

  it "does as a set of numbers does" do
    random = Random.new(1)
    set = QUIC::RangeSet.new
    numbers = Set(UInt64).new
    500.times do
      start = random.rand(100).to_u64
      stop = start + random.rand(10)
      if random.next_bool
        set.add(start, stop)
        (start...stop).each { |number| numbers << number }
      else
        set.remove(start, stop)
        (start...stop).each { |number| numbers.delete(number) }
      end
      (0_u64..110_u64).each { |number| set.includes?(number).should eq(numbers.includes?(number)) }
      set.ranges.each_cons_pair { |first, second| (first[1] < second[0]).should be_true }
    end
  end
end

describe Ciphr::QUIC::SendBuffer do
  it "sends again what was lost, and forgets what was acknowledged" do
    buffer = QUIC::SendBuffer.new
    buffer.write("hello world".to_slice)
    buffer.next(5).should eq({0_u64, "hello".to_slice})
    buffer.next(100, 8_u64).should eq({5_u64, " wo".to_slice})
    buffer.pending?(8_u64).should be_false
    buffer.next(100, 8_u64)[1].empty?.should be_true
    buffer.next(100).should eq({8_u64, "rld".to_slice})
    buffer.pending?.should be_false

    buffer.lose(0_u64, 5)
    buffer.acknowledge(5_u64, 3)
    buffer.lose(2_u64, 9)
    buffer.next(100).should eq({0_u64, "hello".to_slice})
    buffer.next(100).should eq({8_u64, "rld".to_slice})
    buffer.buffered.should eq(11)
    buffer.acknowledge(0_u64, 5)
    buffer.buffered.should eq(3)
    buffer.write("!".to_slice)
    buffer.acknowledge(8_u64, 3)
    buffer.acknowledged?.should be_false
    buffer.next(100).should eq({11_u64, "!".to_slice})
    buffer.acknowledge(11_u64, 1)
    buffer.acknowledged?.should be_true
    buffer.lose(0_u64, 12)
    buffer.pending?.should be_false
  end

  it "keeps the bytes of a large transfer in their places" do
    random = Random.new(2)
    data = random.random_bytes(700_000)
    buffer = QUIC::SendBuffer.new
    received = Bytes.new(data.size)
    written = 0
    sent = [] of {UInt64, Int32}
    until written == data.size && buffer.acknowledged?
      if written < data.size && buffer.buffered < 100_000
        size = Math.min(random.rand(1..5000), data.size - written)
        buffer.write(data[written, size])
        written += size
      end
      offset, bytes = buffer.next(random.rand(1..1200))
      unless bytes.empty?
        bytes.copy_to(received + offset.to_i)
        sent << {offset, bytes.size}
      end
      next if sent.empty? || random.rand(3) == 0
      offset, size = sent.delete_at(random.rand(sent.size))
      random.rand(5) == 0 ? buffer.lose(offset, size) : buffer.acknowledge(offset, size)
    end
    received.should eq(data)
  end

  it "compacts a large buffer only once the acknowledged part is as large as the rest" do
    buffer = QUIC::SendBuffer.new
    buffer.write(Bytes.new(1_000_000, 3_u8))
    buffer.next(200_000)[1].size.should eq(200_000)
    before = buffer.@data
    buffer.acknowledge(0_u64, 200_000)
    # 200 KB < 800 KB remaining: no copy yet
    buffer.@data.should be(before)
    buffer.next(800_000)[1].size.should eq(800_000)
    buffer.acknowledge(200_000_u64, 400_000)
    # 600 KB >= 400 KB remaining: compacted
    buffer.@data.should_not be(before)
    buffer.buffered.should eq(400_000)
    buffer.acknowledge(600_000_u64, 400_000)
    buffer.acknowledged?.should be_true
  end
end

describe Ciphr::QUIC::ReceiveBuffer do
  it "puts what arrives in order" do
    buffer = QUIC::ReceiveBuffer.new
    buffer.insert(6_u64, "world".to_slice)
    buffer.available?.should be_false
    buffer.highest.should eq(11)
    buffer.insert(0_u64, "hel".to_slice)
    buffer.insert(2_u64, "llo w".to_slice)
    buffer.available.should eq(11)
    slice = Bytes.new(4)
    buffer.read(slice).should eq(4)
    String.new(slice).should eq("hell")
    buffer.insert(0_u64, "XXXXXXXXXXX!".to_slice)
    slice = Bytes.new(20)
    String.new(slice[0, buffer.read(slice)]).should eq("o world!")
    buffer.offset.should eq(12)
    buffer.read(slice).should eq(0)
  end

  it "reads the same from parts in any order, also when they overlap" do
    random = Random.new(3)
    data = random.random_bytes(50_000)
    parts = [] of {Int32, Int32}
    offset = 0
    while offset < data.size
      size = Math.min(random.rand(1..900), data.size - offset)
      parts << {offset, size}
      parts << {Math.max(offset - random.rand(50), 0), size} if random.rand(4) == 0
      offset += size
    end
    buffer = QUIC::ReceiveBuffer.new
    result = IO::Memory.new
    slice = Bytes.new(3000)
    parts.shuffle(random).each do |start, size|
      buffer.insert(start.to_u64, data[start, size])
      result.write(slice[0, buffer.read(slice)]) if random.next_bool
    end
    while (count = buffer.read(slice)) > 0
      result.write(slice[0, count])
    end
    result.to_slice.should eq(data)
  end
end
