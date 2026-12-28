package dnsproxy

import (
	"context"
	"sync"
)

// background runs work no client waits for, until stop.
type background struct {
	ctx    context.Context // ends with stop, not with the query that started the work
	cancel context.CancelFunc

	mu      sync.Mutex // guards stopped, and wg.Add against a Wait
	stopped bool
	wg      sync.WaitGroup
}

func newBackground() *background {
	b := &background{}
	b.ctx, b.cancel = context.WithCancel(context.Background())
	return b
}

// run starts f, false when stop came first.
func (b *background) run(f func(context.Context)) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.stopped {
		return false
	}
	b.wg.Go(func() { f(b.ctx) })
	return true
}

// stop ends what is running and waits for it.
func (b *background) stop() {
	b.mu.Lock()
	b.stopped = true
	b.mu.Unlock()
	b.cancel()
	b.wg.Wait()
}

// refresh renews the stale answer for k. One that fails leaves it: an old answer beats none.
func (s *Server) refresh(to *pool, k key, generation uint64) {
	started := s.background.run(func(ctx context.Context) {
		stored := false
		defer func() { s.cache.refreshed(k, stored) }()
		ctx, cancel := context.WithTimeout(ctx, queryTimeout)
		defer cancel()
		m, err := to.Exchange(ctx, k.question())
		if err != nil {
			if s.background.ctx.Err() == nil { // cut off by the shutdown says nothing about the upstream
				s.noteFailure(to, err)
			}
			return
		}
		stored = s.cache.put(k, m, generation)
	})
	if !started {
		s.cache.refreshed(k, false)
	}
}
