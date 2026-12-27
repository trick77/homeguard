package traffic

import (
	"context"
	"math/rand/v2"
	"time"

	"github.com/miekg/dns"

	"github.com/trick77/homeguard/internal/sim/world"
)

const (
	busyGap  = 4 * time.Second  // mean time between two questions of a device that is not quiet, at rate 1
	quietGap = 60 * time.Second // of a quiet one
	maxGap   = 10               // the longest gap, in means

	adShare   = 0.08 // of the questions of a device that is not quiet, with the scenario Ads
	tcpShare  = 0.05
	aShare    = 0.60
	aaaaShare = 0.30 // what is left asks for HTTPS
)

// The streams of newRand.
const (
	beaconStream   = 0
	baselineStream = 1 // of the first device, the others follow
)

// newRand returns a generator of its own for one goroutine: the stream tells apart those of one seed.
func newRand(seed int64, stream uint64) *rand.Rand {
	return rand.New(rand.NewPCG(uint64(seed), stream)) //nolint:gosec // not a secret: jitter and choices
}

// baseline asks for the everyday names of d until ctx ends.
func (r *runner) baseline(ctx context.Context, d *world.Device, rng *rand.Rand) {
	mean := busyGap
	if d.Quiet {
		mean = quietGap
	}
	for pause(ctx, time.Duration(min(rng.ExpFloat64(), maxGap)*float64(mean)/r.rate)) {
		names := d.Names
		// A quiet device never meets a new name here: that alone would be a signal.
		if r.on[Ads] && !d.Quiet && rng.Float64() < adShare {
			names = r.world.AdNames
		}
		r.ask(ctx, d, names[rng.IntN(len(names))], questionType(rng), rng.Float64() < tcpShare)
	}
}

func questionType(rng *rand.Rand) uint16 {
	switch x := rng.Float64(); {
	case x < aShare:
		return dns.TypeA
	case x < aShare+aaaaShare:
		return dns.TypeAAAA
	default:
		return dns.TypeHTTPS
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
