package traffic

import (
	"context"
	"math/rand/v2"
	"net/netip"
	"sync"
	"time"

	"github.com/trick77/homeguard/internal/behaviour"
	"github.com/trick77/homeguard/internal/sim/world"
)

const (
	tcpShare = 0.05
	v6Share  = 0.50 // of the steps of a device that has IPv6
)

// The streams of newRand. A world has far fewer than 1000 devices.
const (
	beaconStream     = 0
	rotateStream     = 1
	safeSearchStream = 2
	listedStream     = 3
	twinStream       = 100  // of the first twin, the others follow
	unnamedStream    = 200  // likewise
	mixStream        = 1000 // of the first device, the others follow, then the guest
	choiceStream     = 2000 // likewise
)

// newRand returns a generator of its own for one goroutine: the stream tells apart those of one seed.
func newRand(seed int64, stream uint64) *rand.Rand {
	return rand.New(rand.NewPCG(uint64(seed), stream)) //nolint:gosec // not a secret: jitter and choices
}

// play asks what the mix of d asks until ctx ends, and waits for the questions on their way. index tells the devices
// apart.
func (r *runner) play(ctx context.Context, d *world.Device, index int) {
	var wg sync.WaitGroup
	defer wg.Wait()
	// The choices have a generator of their own: the mix is the same at every rate and with every scenario.
	mix := r.world.NewMix(d, newRand(r.seed, mixStream+uint64(index))) //nolint:gosec // an index is never negative
	choice := newRand(r.seed, choiceStream+uint64(index))              //nolint:gosec // as above
	start := time.Now()
	for {
		step := mix.Next()
		// Counts from the planned start of the step before: neither answers nor a busy machine shift the rhythm.
		start = start.Add(time.Duration(float64(step.Pause) / r.rate))
		if !pause(ctx, time.Until(start)) {
			return
		}
		from := source{d.Name, r.address(d, choice)}
		for _, q := range step.Questions {
			tcp := choice.Float64() < tcpShare
			if !r.wanted(d, q, choice) {
				continue
			}
			at := start.Add(q.After)
			wg.Go(func() {
				if pause(ctx, time.Until(at)) {
					r.ask(ctx, from, q.Name, q.Qtype, tcp)
				}
			})
		}
	}
}

// wanted says whether a question of the mix of d is asked in this run.
func (r *runner) wanted(d *world.Device, q world.Question, choice *rand.Rand) bool {
	switch q.Kind {
	case world.Ad:
		return r.on[Ads]
	case world.NX:
		// Every mistyped domain of a frozen device would be a signal of its own, beside the one to expect.
		if r.on[Freeze] && d == r.world.TV() {
			return false
		}
		// The mix keeps missing domains below the detector's limit at rate 1, faster they would be a burst.
		return r.rate <= 1 || choice.Float64() < 1/r.rate
	case world.Everyday:
		// Asked for only before this run: once the list has it, a live question would be blocked and counted.
		return !r.on[Lookback] || !behaviour.Under(q.Name, []string{r.earlier})
	default:
		return true
	}
}

// address returns the address d sends its next step from.
func (r *runner) address(d *world.Device, choice *rand.Rand) netip.Addr {
	switch {
	case !d.V6.IsValid() || choice.Float64() >= v6Share:
		return d.V4
	case !d.Apple:
		return d.V6
	case d == r.world.Phone():
		return d.Temp(int(r.phoneTemp.Load()))
	default:
		return d.Temp(r.otherTemp)
	}
}

// pause waits for d and reports whether ctx still goes on.
func pause(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return ctx.Err() == nil
	}
}
