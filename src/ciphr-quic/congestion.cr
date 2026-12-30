module Ciphr::QUIC
  # How much may be on the way to the peer at a time: CUBIC (RFC 9438), with
  # the slow start and the recovery of RFC 9002.
  #
  # After a loss, the window grows along a cubic curve of the time since then:
  # fast at first, slowly around the size at which the loss was, and faster
  # again beyond it. That depends less on how long answers take than a growth
  # for each answer.
  #
  # :nodoc:
  class Congestion
    # Section 4.6 and 5.1
    BETA = 0.7
    C    = 0.4

    # The growth that takes as much as Reno does, while the window is below
    # the one before the loss (section 4.3).
    ALPHA = 3 * (1 - BETA) / (1 + BETA)

    # RFC 9002, section 7.2
    INITIAL_SEGMENTS = 10
    MINIMUM_SEGMENTS =  2

    @window : Float64
    @threshold = Float64::INFINITY
    @recovery_start = Time::Span.zero - 1.second
    # The size at which the last loss was, and that before it was made
    # smaller
    @maximum = 0.0
    @prior = 0.0
    # The curve since the window has last begun to grow after a loss
    @growing = false
    @epoch = Time::Span.zero
    @origin = 0.0
    @delay = 0.0
    @estimate = 0.0

    # *segment* is the size of the largest datagram.
    def initialize(@segment : Int32)
      @window = (INITIAL_SEGMENTS * @segment).to_f
    end

    # The bytes that may be on the way.
    def window : Int32
      @window.to_i
    end

    def slow_start? : Bool
      @window < @threshold
    end

    # The way to the peer is another one, of which nothing is known.
    def reset : Nil
      @window = (INITIAL_SEGMENTS * @segment).to_f
      @threshold = Float64::INFINITY
      @maximum = 0.0
      @prior = 0.0
      @growing = false
    end

    # The peer has *size* bytes that were sent at the time *sent*. *rtt* is
    # the time that answers take. If the window was not *used*, as when there
    # is little to send, it does not grow.
    def acknowledged(size : Int32, sent : Time::Span, now : Time::Span, rtt : Time::Span, used : Bool) : Nil
      # RFC 9002, section 7.3.2
      return if sent <= @recovery_start
      unless used
        # The time without much to send is none on the curve (section 5.8).
        @growing = false
        return
      end
      if slow_start?
        @window += size
        return
      end

      start(now) unless @growing
      # Section 4.3
      @estimate += (@estimate < @prior ? ALPHA : 1.0) * size * @segment / @window
      elapsed = (now - @epoch).total_seconds
      if curve(elapsed) < @estimate
        # Not slower than Reno
        @window = Math.max(@window, @estimate)
      else
        # Sections 4.4 and 4.5
        target = curve(elapsed + rtt.total_seconds).clamp(@window, @window * 1.5)
        @window += (target - @window) * size / @window
      end
    end

    # A packet is lost that was sent at the time *sent*. Returns whether the
    # window is smaller now: only once for the losses of a time.
    def lost(sent : Time::Span, now : Time::Span) : Bool
      return false if sent <= @recovery_start
      @recovery_start = now
      @prior = @window
      # Leaves room for others, if the window was still below the last one
      # (section 4.7).
      @maximum = @window < @maximum ? @window * (1 + BETA) / 2 : @window
      @threshold = Math.max(@window * BETA, (MINIMUM_SEGMENTS * @segment).to_f)
      @window = @threshold
      @growing = false
      true
    end

    private def start(now : Time::Span) : Nil
      @growing = true
      @epoch = now
      @estimate = @window
      if @window < @maximum
        @origin = @maximum
        @delay = Math.cbrt((@maximum - @window) / (C * @segment))
      else
        @origin = @window
        @delay = 0.0
      end
    end

    # The window after *seconds* on the curve (section 4.2).
    private def curve(seconds : Float64) : Float64
      C * @segment * (seconds - @delay) ** 3 + @origin
    end
  end
end
