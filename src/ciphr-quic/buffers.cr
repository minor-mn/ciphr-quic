require "./wire"

module Ciphr::QUIC
  # A set of numbers, as runs from a first number to before a last one, in
  # ascending order.
  #
  # :nodoc:
  class RangeSet
    getter ranges = [] of {UInt64, UInt64}

    def empty? : Bool
      @ranges.empty?
    end

    def add(start : UInt64, stop : UInt64) : Nil
      return if start >= stop
      result = [] of {UInt64, UInt64}
      placed = false
      @ranges.each do |range|
        if range[1] < start
          result << range
        elsif range[0] > stop
          unless placed
            result << {start, stop}
            placed = true
          end
          result << range
        else
          # Overlapping or touching
          start = Math.min(start, range[0])
          stop = Math.max(stop, range[1])
        end
      end
      result << {start, stop} unless placed
      @ranges = result
    end

    def remove(start : UInt64, stop : UInt64) : Nil
      return if start >= stop || @ranges.empty?
      return if @ranges.last[1] <= start || @ranges.first[0] >= stop
      result = [] of {UInt64, UInt64}
      @ranges.each do |range|
        if range[1] <= start || range[0] >= stop
          result << range
        else
          result << {range[0], start} if range[0] < start
          result << {stop, range[1]} if range[1] > stop
        end
      end
      @ranges = result
    end

    def includes?(number : UInt64) : Bool
      @ranges.any? { |range| range[0] <= number < range[1] }
    end

    # The parts of a run that are not in the set.
    def missing(start : UInt64, stop : UInt64) : Array({UInt64, UInt64})
      result = [] of {UInt64, UInt64}
      @ranges.each do |range|
        break if start >= stop
        next if range[1] <= start
        break if range[0] >= stop
        result << {start, range[0]} if range[0] > start
        start = Math.max(start, range[1])
      end
      result << {start, stop} if start < stop
      result
    end

    # Forgets the lowest runs, so that at most *count* are left.
    def limit(count : Int32) : Nil
      @ranges.shift(@ranges.size - count) if @ranges.size > count
    end
  end

  # The bytes of a stream that are to be sent, until the peer has
  # acknowledged them.
  #
  # :nodoc:
  class SendBuffer
    # The number of bytes that were written in all.
    getter size = 0_u64

    # The offset of the first byte that is kept.
    @base = 0_u64
    @data = IO::Memory.new

    # The bytes at the start of the data that are below the base
    @skipped = 0
    @pending = RangeSet.new
    @acknowledged = RangeSet.new

    def write(bytes : Bytes) : Nil
      return if bytes.empty?
      @data.write(bytes)
      @pending.add(@size, @size + bytes.size)
      @size += bytes.size
    end

    # The bytes that the peer has not acknowledged.
    def buffered : UInt64
      @size - @base
    end

    def acknowledged? : Bool
      @base == @size
    end

    # Whether there is something to send below the offset *limit*.
    def pending?(limit : UInt64 = UInt64::MAX) : Bool
      !@pending.empty? && @pending.ranges.first[0] < limit
    end

    # Takes at most *max* bytes to send, below the offset *limit*. Returns
    # their offset and a copy of them, which is empty if there are none.
    def next(max : Int32, limit : UInt64 = UInt64::MAX) : {UInt64, Bytes}
      return {0_u64, Bytes.empty} unless max > 0 && pending?(limit)
      start, stop = @pending.ranges.first
      stop = Math.min(Math.min(stop, limit), start + max)
      @pending.remove(start, stop)
      {start, @data.to_slice[@skipped + (start - @base).to_i, (stop - start).to_i].dup}
    end

    def acknowledge(offset : UInt64, size : Int32) : Nil
      stop = Math.min(offset + size, @size)
      return if stop <= @base
      offset = Math.max(offset, @base)
      @acknowledged.add(offset, stop)
      @pending.remove(offset, stop)
      first = @acknowledged.ranges.first
      discard(first[1]) if first[0] <= @base
    end

    # Marks bytes that may not have arrived, to send them again.
    def lose(offset : UInt64, size : Int32) : Nil
      stop = Math.min(offset + size, @size)
      offset = Math.max(offset, @base)
      @acknowledged.missing(offset, stop).each { |range| @pending.add(range[0], range[1]) }
    end

    # Forgets everything below the offset *base*.
    private def discard(base : UInt64) : Nil
      @acknowledged.remove(0_u64, base)
      @skipped += (base - @base).to_i
      @base = base
      rest = @data.to_slice + @skipped
      # Not for each acknowledgment: that copies the rest each time.
      skipped = @data.size - rest.size
      return unless rest.empty? || (skipped >= 64 * 1024 && skipped >= rest.size)
      data = IO::Memory.new(Math.max(rest.size, 64))
      data.write(rest)
      @data = data
      @skipped = 0
    end
  end

  # The bytes of a stream that have arrived, in any order, until they are
  # read.
  #
  # :nodoc:
  class ReceiveBuffer
    # The offset of the next byte to read.
    getter offset = 0_u64

    # The offset after the last byte that has arrived.
    getter highest = 0_u64

    @received = RangeSet.new
    # In ascending order, without overlaps
    @segments = [] of {UInt64, Bytes}

    def insert(offset : UInt64, data : Bytes) : Nil
      stop = offset + data.size
      @highest = Math.max(@highest, stop)
      start = Math.max(offset, @offset)
      @received.missing(start, stop).each do |range|
        segment = {range[0], data[(range[0] - offset).to_i, (range[1] - range[0]).to_i].dup}
        index = @segments.bsearch_index { |other| other[0] > range[0] } || @segments.size
        @segments.insert(index, segment)
        @received.add(range[0], range[1])
      end
    end

    # Whether the next byte can be read.
    def available? : Bool
      !@segments.empty? && @segments.first[0] == @offset
    end

    # The bytes that can be read without a gap.
    def available : UInt64
      range = @received.ranges.first?
      range && range[0] <= @offset ? range[1] - @offset : 0_u64
    end

    # Copies what there is in order to *slice*, and returns the number of
    # bytes.
    def read(slice : Bytes) : Int32
      count = 0
      while !slice.empty? && available?
        start, data = @segments.first
        size = Math.min(slice.size, data.size)
        data[0, size].copy_to(slice)
        slice += size
        count += size
        @offset += size
        if size == data.size
          @segments.shift
        else
          @segments[0] = {start + size, data + size}
        end
      end
      @received.remove(0_u64, @offset)
      count
    end

    # Forgets what has arrived, when nobody is going to read it.
    def clear : Nil
      @offset = @highest
      @segments.clear
      @received = RangeSet.new
    end
  end
end
