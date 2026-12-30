require "./spec_helper"

private SEGMENT = 1200

# Acknowledges a full window in each time of an answer, for *span*. Returns
# the time after it.
private def run(congestion : Ciphr::QUIC::Congestion, from : Time::Span, span : Time::Span, rtt : Time::Span) : Time::Span
  now = from
  while now < from + span
    now += rtt
    (congestion.window // SEGMENT).times { congestion.acknowledged(SEGMENT, now - rtt, now, rtt, true) }
  end
  now
end

# A window of *size* that has just had a loss, and the time of that.
private def after_loss(size : Int32) : {Ciphr::QUIC::Congestion, Time::Span}
  congestion = Ciphr::QUIC::Congestion.new(SEGMENT)
  now = 1.second
  while congestion.window < size
    congestion.acknowledged(SEGMENT, now, now, 100.milliseconds, true)
  end
  congestion.window.should eq(size)
  now += 1.second
  congestion.lost(now - 1.millisecond, now).should be_true
  {congestion, now}
end

describe Ciphr::QUIC::Congestion do
  it "starts slowly: the window grows by what the peer has" do
    congestion = Ciphr::QUIC::Congestion.new(SEGMENT)
    congestion.window.should eq(10 * SEGMENT)
    congestion.slow_start?.should be_true
    congestion.acknowledged(SEGMENT, 1.second, 2.seconds, 100.milliseconds, true)
    congestion.acknowledged(500, 1.second, 2.seconds, 100.milliseconds, true)
    congestion.window.should eq(10 * SEGMENT + SEGMENT + 500)
  end

  it "does not grow a window that is not used" do
    congestion = Ciphr::QUIC::Congestion.new(SEGMENT)
    congestion.acknowledged(SEGMENT, 1.second, 2.seconds, 100.milliseconds, false)
    congestion.window.should eq(10 * SEGMENT)
  end

  it "takes the window to 7/10 after a loss, once for the losses of a time" do
    congestion, now = after_loss(120_000)
    congestion.window.should eq(84_000)
    congestion.slow_start?.should be_false
    # Sent before the loss was seen
    congestion.lost(now - 1.millisecond, now + 10.milliseconds).should be_false
    congestion.lost(now, now + 10.milliseconds).should be_false
    congestion.window.should eq(84_000)
    # What was sent before does not grow it either.
    congestion.acknowledged(SEGMENT, now, now + 10.milliseconds, 100.milliseconds, true)
    congestion.window.should eq(84_000)
  end

  it "does not go below two datagrams" do
    congestion = Ciphr::QUIC::Congestion.new(SEGMENT)
    now = 1.second
    10.times do
      now += 1.second
      congestion.lost(now - 1.millisecond, now)
    end
    congestion.window.should eq(2 * SEGMENT)
  end

  it "grows along the curve: back to the size of the loss, slowly around it, and beyond" do
    rtt = 100.milliseconds
    congestion, lost = after_loss(1_200_000)
    congestion.window.should eq(840_000)
    # The curve begins with the first answer. It is at the size of the loss
    # after the cube root of (1200000 - 840000) / (0.4 * 1200) = 750 seconds:
    # 9.086
    now = run(congestion, lost + rtt, 1.second, rtt)
    # 0.9 seconds on the curve: between there and a time of an answer
    # ahead, which is 0.4 * 1200 * (t - 9.086)^3 + 1200000 for 0.9 and 1.0
    congestion.window.should be > 936_700
    congestion.window.should be < 946_300
    now = run(congestion, now, 8.seconds, rtt)
    congestion.window.should be_close(1_200_000, 3_000)
    before = congestion.window
    now = run(congestion, now, 500.milliseconds, rtt)
    (congestion.window - before).should be < SEGMENT
    run(congestion, now, 3.seconds, rtt)
    # 0.4 * 1200 * (12.5 - 9.086)^3 + 1200000
    congestion.window.should be_close(1_219_100, 3_000)
  end

  it "is not slower than Reno, where the curve is: with a small window and fast answers" do
    rtt = 1.millisecond
    congestion, lost = after_loss(24_000)
    congestion.window.should eq(16_800)
    # The curve would be at 18400 after 200 ms. Reno adds a datagram for
    # each time of an answer, once it is back at the size of the loss.
    run(congestion, lost + rtt, 200.milliseconds, rtt)
    congestion.window.should be > 200_000
  end

  it "leaves room after a loss below the size of the last one" do
    rtt = 100.milliseconds
    congestion, lost = after_loss(1_200_000)
    now = run(congestion, lost + rtt, 1.second, rtt)
    size = congestion.window
    size.should be < 1_200_000
    now += 1.second
    congestion.lost(now - 1.millisecond, now).should be_true
    congestion.window.should be_close(size * 0.7, 2)
    # The curve goes to 85/100 of the size at this loss, not to that of the
    # one before. It is there after the cube root of
    # (0.85 - 0.7) * size / (0.4 * 1200) seconds: 6.66 for 946000
    now = run(congestion, now + rtt, 6.7.seconds, rtt)
    congestion.window.should be_close(size * 0.85, 3_000)
    before = congestion.window
    run(congestion, now, 500.milliseconds, rtt)
    (congestion.window - before).should be < SEGMENT
  end

  it "starts again for another way to the peer" do
    congestion, _ = after_loss(120_000)
    congestion.reset
    congestion.window.should eq(10 * SEGMENT)
    congestion.slow_start?.should be_true
  end

  it "does not count a time without much to send as time on the curve" do
    rtt = 100.milliseconds
    congestion, lost = after_loss(120_000)
    now = run(congestion, lost + rtt, 500.milliseconds, rtt)
    size = congestion.window
    # A minute later, the curve would be far beyond.
    now += 1.minute
    congestion.acknowledged(SEGMENT, now - rtt, now, rtt, false)
    now = run(congestion, now, 200.milliseconds, rtt)
    congestion.window.should be < size + 10 * SEGMENT
  end
end
