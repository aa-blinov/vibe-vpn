package session

import "time"

// pacer is a small token bucket that spaces outbound data frames. Its
// zero/nil form is disabled (rate 0), so pacing is opt-in via
// shaping.pacing_mbps. One pacer belongs to one session run loop; no
// locking is needed.
type pacer struct {
	rate   float64 // bytes per second
	burst  float64 // bucket capacity in bytes
	tokens float64

	last  time.Time
	now   func() time.Time
	sleep func(time.Duration)
}

func newPacer(bytesPerSec int64) *pacer {
	if bytesPerSec <= 0 {
		return nil
	}
	rate := float64(bytesPerSec)
	burst := rate * 0.010 // 10ms smoothing window
	if burst < 1600 {     // always admit one full tunnel frame
		burst = 1600
	}
	return &pacer{rate: rate, burst: burst, tokens: burst, last: time.Now(), now: time.Now, sleep: time.Sleep}
}

func (p *pacer) wait(n int) {
	if p == nil || p.rate <= 0 {
		return
	}
	if n < 1 {
		n = 1
	}
	now := p.now()
	if elapsed := now.Sub(p.last).Seconds(); elapsed > 0 {
		p.tokens += elapsed * p.rate
		if p.tokens > p.burst {
			p.tokens = p.burst
		}
		p.last = now
	}
	need := float64(n)
	if need > p.burst {
		// A frame larger than the bucket is allowed once the bucket is
		// full; it never deadlocks.
		need = p.burst
	}
	if p.tokens < need {
		waitDur := (need - p.tokens) / p.rate
		p.sleep(time.Duration(waitDur * float64(time.Second)))
		p.tokens = 0
		p.last = p.now()
		return
	}
	p.tokens -= need
}
