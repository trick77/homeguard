package identify

import (
	"cmp"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/trick77/ship/kit/logging"

	"github.com/trick77/homeguard/internal/store"
)

const (
	keyEnabled = "auto_identify" // of the table setting; missing: on

	// lookEvery is the time between two rounds, and before a device is asked for the second time.
	lookEvery = 2 * time.Minute
	// firstAfter is how long after the start the first round waits: the neighbour table and the devices settle first.
	firstAfter = 30 * time.Second
	// againAfter is the longest a device without an answer is left alone, knownFor one that is identified.
	againAfter = 24 * time.Hour
	knownFor   = 30 * 24 * time.Hour
	// guessedFor is knownFor where the model chose the kind: it did so on little, and more may have come since.
	guessedFor = 7 * 24 * time.Hour
	// maxCarried is how many looks a device may answer without what it said before, until that is dropped: another
	// system may be on it by now.
	maxCarried = 3
	roundMax   = 20
	// seenAge is how recent an address must be to be asked: an older one may be another device's by now. A device
	// without one is not looked at either.
	seenAge      = 7 * 24 * time.Hour
	maxAddresses = 50
	maxDomains   = 8 // those asked for most

	modelEvery   = 24 * time.Hour
	modelTimeout = time.Minute
	// enoughDomains for the model to guess from nothing else.
	enoughDomains = 5

	heardFor    = 90 * 24 * time.Hour
	heardAgain  = time.Hour // an unchanged request is written again after that
	maxHeard    = 2000      // MACs: whoever makes them up must not fill the database
	writeWithin = 10 * time.Second
)

// ErrNotAsked is Options.Kind's when the model got no question, for want of budget or after another one failed.
var ErrNotAsked = errors.New("the model was not asked")

// Options configures a Service.
type Options struct {
	DB  *sql.DB
	Log *slog.Logger
	// Ask is Prober's Identify.
	Ask func(ctx context.Context, device int64, ips []netip.Addr) (Result, error)
	// Still leaves out the addresses somebody else has now, see device.Devices.
	Still func(ctx context.Context, device int64, ips []netip.Addr) ([]netip.Addr, error)
	// Kind has the language model choose one of store.DeviceKinds; nil: there is no model.
	Kind func(ctx context.Context, vendor string, e Evidence) (string, error)
	// Vendor is the maker of a MAC, oui.Vendor.
	Vendor func(mac string) (string, bool)
	// Interfaces returns the indexes of those the home network is behind, Listen hears what devices say to the DHCP
	// server on one of them until ctx ends. Either nil: nobody listens.
	Interfaces func(context.Context) ([]int, error)
	Listen     func(ctx context.Context, index int, heard func(mac string, d DHCP)) error
	Now        func() time.Time // nil for time.Now
}

// Service finds out what devices are, by itself and on a click, and remembers it. Safe for concurrent use.
type Service struct {
	opt  Options
	wake chan struct{} // holds one: the switch was set

	mu    sync.Mutex
	heard map[string]heard // by MAC, what is stored
}

type heard struct {
	DHCP
	at time.Time
}

// Found is what is stored about a device.
type Found struct {
	Evidence Evidence
	Guess    Guess
	AskedAt  time.Time // zero: it was never looked at
}

// NewService returns a Service that does nothing by itself until Run.
func NewService(o Options) *Service {
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Service{opt: o, wake: make(chan struct{}, 1), heard: map[string]heard{}}
}

// Enabled reports whether unknown devices are identified without a click.
func (s *Service) Enabled(ctx context.Context) (bool, error) {
	var value string
	err := s.opt.DB.QueryRowContext(ctx, `SELECT value FROM setting WHERE key = ?`, keyEnabled).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("read whether to identify devices: %w", err)
	}
	return value != "false", nil
}

// SetEnabled switches it on or off. What was found stays.
func (s *Service) SetEnabled(ctx context.Context, on bool) error {
	if err := writeEnabled(ctx, s.opt.DB, on); err != nil {
		return err
	}
	s.AfterRestore()
	return nil
}

// RestoreTx stores the switch of a backup. Run follows with AfterRestore.
func (s *Service) RestoreTx(ctx context.Context, tx *sql.Tx, on bool) error {
	return writeEnabled(ctx, tx, on)
}

// AfterRestore makes Run look at the switch.
func (s *Service) AfterRestore() {
	select {
	case s.wake <- struct{}{}:
	default: // Run has yet to look, it sees this change too
	}
}

func writeEnabled(ctx context.Context, db interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}, on bool,
) error {
	if _, err := db.ExecContext(ctx, `INSERT INTO setting (key, value) VALUES (?, ?)
		ON CONFLICT (key) DO UPDATE SET value = excluded.value`, keyEnabled, strconv.FormatBool(on)); err != nil {
		return fmt.Errorf("store whether to identify devices: %w", err)
	}
	return nil
}

// Run identifies the devices the owner has not named until ctx ends, and listens to what they ask the DHCP server.
// While it is switched off it does neither.
func (s *Service) Run(ctx context.Context) {
	var listening sync.WaitGroup
	defer listening.Wait()
	for ctx.Err() == nil {
		on, err := s.Enabled(ctx)
		if err != nil && ctx.Err() == nil {
			s.opt.Log.Warn("identifying devices failed", logging.Err(err))
		}
		if !on {
			wait(ctx, lookEvery, s.wake)
			continue
		}
		// Until the switch is set again.
		active, stop := context.WithCancel(ctx)
		listening.Go(func() { s.listen(active) })
		s.rounds(active)
		stop()
		listening.Wait()
	}
}

// wait ends after d, with ctx or with wake, which it reports.
func wait(ctx context.Context, d time.Duration, wake <-chan struct{}) (woken bool) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	case <-wake:
		return true
	}
	return false
}

// rounds goes on until the switch was set or ctx ends. A round under way is broken off then.
func (s *Service) rounds(ctx context.Context) {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for pause := firstAfter; ; pause = lookEvery {
			if wait(ctx, pause, nil); ctx.Err() != nil {
				return
			}
			if err := s.round(ctx); err != nil && ctx.Err() == nil {
				s.opt.Log.Warn("identifying devices failed", logging.Err(err))
			}
		}
	}()
	select {
	case <-ctx.Done():
	case <-s.wake:
	}
	cancel()
	<-done
}

// round looks at the devices whose turn it is, one after the other.
func (s *Service) round(ctx context.Context) error {
	ids, err := s.due(ctx)
	if err != nil {
		return fmt.Errorf("read the devices to identify: %w", err)
	}
	var errs []error
	for _, id := range ids {
		if ctx.Err() != nil {
			break
		}
		// Gone, or asked with a click right now: nothing is wrong.
		if _, err := s.look(ctx, id, true); err != nil && !errors.Is(err, sql.ErrNoRows) && !errors.Is(err, ErrRunning) {
			errs = append(errs, fmt.Errorf("device %d: %w", id, err))
		}
	}
	return errors.Join(errs...)
}

// due returns the devices without a name of the owner's whose turn it is, the longest not looked at first. The wait
// doubles with every time that brought nothing. Loopback is the host itself.
func (s *Service) due(ctx context.Context) ([]int64, error) {
	now := s.opt.Now()
	rows, err := s.opt.DB.QueryContext(ctx, `SELECT d.id FROM device d LEFT JOIN device_guess g ON g.device_id = d.id
		WHERE d.name_owner = 0
			AND EXISTS (SELECT 1 FROM device_addr a WHERE a.device_id = d.id AND a.last_seen >= ?1
				AND a.ip NOT LIKE '127.%' AND a.ip <> '::1')
			AND (g.device_id IS NULL
				OR g.asked_at > ?2 -- the clock was set back
				OR g.asked_at <= ?2 - CASE WHEN g.tries > 0 THEN min(?4, ?5 << min(g.tries - 1, 20))
					WHEN g.model_kind <> '' THEN ?7 ELSE ?3 END)
		ORDER BY coalesce(g.asked_at, 0), d.id LIMIT ?6`,
		now.Add(-seenAge).UnixMilli(), now.UnixMilli(), knownFor.Milliseconds(), againAfter.Milliseconds(),
		lookEvery.Milliseconds(), roundMax, guessedFor.Milliseconds())
	if err != nil {
		return nil, err
	}
	return collect(rows, func() (id int64, err error) { return id, rows.Scan(&id) })
}

func collect[T any](rows *sql.Rows, scan func() (T, error)) ([]T, error) {
	defer func() { _ = rows.Close() }()
	out := []T{}
	for rows.Next() {
		v, err := scan()
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// Identify looks at a device now, whoever named it. It returns what was found this time, and the addresses it was asked
// at: none when it is in no network of this host. sql.ErrNoRows when there is no such device, ErrRunning while it is
// being asked already.
func (s *Service) Identify(ctx context.Context, id int64) (Look, error) {
	return s.look(ctx, id, false)
}

// Look is what one look at a device brought.
type Look struct {
	Found
	Asked []netip.Addr
}

func (s *Service) look(ctx context.Context, id int64, byItself bool) (Look, error) {
	var mac, name string
	// The owner may have named it since the round began.
	if err := s.opt.DB.QueryRowContext(ctx, `SELECT coalesce(mac, ''), iif(name_owner = 1, auto_name, name) FROM device
		WHERE id = ? AND (name_owner = 0 OR NOT ?)`, id, byItself).Scan(&mac, &name); err != nil {
		return Look{}, err
	}
	// What is known here first: it costs nothing and holds for a device that is asleep, too.
	e, err := s.known(ctx, id)
	if err != nil {
		return Look{}, err
	}
	e.Name = name
	ips, err := s.addresses(ctx, id)
	if err != nil {
		return Look{}, fmt.Errorf("read a device's addresses: %w", err)
	}
	if ips, err = s.opt.Still(ctx, id, ips); err != nil {
		return Look{}, err
	}
	answer, err := s.opt.Ask(ctx, id, ips)
	if err != nil {
		return Look{}, err
	}
	if err := ctx.Err(); err != nil {
		return Look{}, err // cut off: what is missing says nothing
	}
	// Only now the neighbour table surely knows who has an address nobody asked from lately: another device answered.
	still, err := s.opt.Still(ctx, id, answer.Asked)
	if err != nil {
		return Look{}, err
	}
	if len(still) < len(answer.Asked) {
		answer = Result{Asked: still}
	}
	now := s.opt.Now()
	e.Answered, e.MAC = answer.Answered, answer.MAC
	e.Claims = append([]Claim{}, answer.Claims...)
	e.Services = append([]string{}, answer.Services...)
	e.Ports = append([]Port{}, answer.Ports...)

	before, err := s.stored(ctx, id)
	if err != nil {
		return Look{}, err
	}
	keep, carried := e.with(before.Evidence), before.carried
	if e.Answered {
		more := len(keep.Claims) > len(e.Claims) || len(keep.Services) > len(e.Services) || len(keep.Ports) > len(e.Ports)
		if carried++; !more {
			carried = 0
		} else if carried > maxCarried {
			keep, carried = e.with(Evidence{Hints: before.Evidence.Hints}), 0
		}
	}
	after := row{
		Found:   Found{Evidence: keep, Guess: MakeGuess(keep), AskedAt: now},
		carried: carried, modelAt: before.modelAt, modelKey: before.modelKey,
	}
	if after.Guess.Kind == "" {
		after.fromModel(before.modelKind)
		// Not on a click: whoever waits for the answer would wait for the model too, and the next round asks it.
		if byItself {
			s.askModel(ctx, mac, before, &after)
		}
		if after.Guess.Kind == "" {
			after.tries = before.tries + 1
		}
	}
	if err := s.write(ctx, id, after); err != nil {
		return Look{}, fmt.Errorf("store what a device is: %w", err)
	}
	return Look{Found: Found{Evidence: e, Guess: after.Guess, AskedAt: now}, Asked: answer.Asked}, nil
}

// with adds what an earlier look found and this one did not: the query log forgets, and a device that dozes answers some
// questions or none. Hints go by the latest that there are: a computer may have got another system.
func (e Evidence) with(earlier Evidence) Evidence {
	if len(e.Hints) == 0 {
		e.Hints = earlier.Hints
	}
	claims := slices.Clone(e.Claims)
	for _, c := range earlier.Claims {
		if !slices.ContainsFunc(e.Claims, func(now Claim) bool { return now.Source == c.Source }) && len(claims) < maxClaims {
			claims = append(claims, c)
		}
	}
	e.Claims = claims
	// Never nil, the UI counts on lists.
	e.Services = append(append([]string{}, e.Services...), earlier.Services...)
	slices.Sort(e.Services)
	e.Services = slices.Compact(e.Services)
	e.Ports = append(append([]Port{}, e.Ports...), earlier.Ports...)
	slices.SortFunc(e.Ports, func(a, b Port) int { return cmp.Compare(a.Port, b.Port) })
	e.Ports = slices.CompactFunc(e.Ports, func(a, b Port) bool { return a.Port == b.Port })
	e.MAC = cmp.Or(e.MAC, earlier.MAC)
	e.Answered = e.Answered || earlier.Answered
	return e
}

// askModel fills in the kind where the rules found none: once a day at most, and only when there is something new to go
// by. In between its last answer stands. Only ever a kind: its words could be the device's own.
func (s *Service) askModel(ctx context.Context, mac string, before row, after *row) {
	e := after.Evidence
	// A time ahead of now is from before the clock was set back.
	if age := s.opt.Now().Sub(before.modelAt); s.opt.Kind == nil || age >= 0 && age < modelEvery || !worthAsking(e) {
		return
	}
	vendor, _ := s.opt.Vendor(mac)
	e.Domains = slices.Sorted(slices.Values(e.Domains)) // which one leads is nothing new
	question, err := json.Marshal([]any{vendor, e})
	if err != nil {
		return
	}
	sum := sha256.Sum256(question)
	key := hex.EncodeToString(sum[:16])
	if key == before.modelKey {
		return
	}
	mctx, cancel := context.WithTimeout(ctx, modelTimeout)
	defer cancel()
	kind, err := s.opt.Kind(mctx, vendor, e)
	if errors.Is(err, ErrNotAsked) {
		return
	}
	// A failure counts too: a model that is down must not be asked about every device in every round.
	after.modelAt = s.opt.Now()
	if err != nil {
		if ctx.Err() == nil {
			s.opt.Log.Debug("the model did not tell what a device is", logging.Err(err))
		}
		return
	}
	after.modelKey = key
	if !slices.Contains(store.DeviceKinds, kind) || kind == store.DeviceKindOther {
		kind = ""
	}
	after.fromModel(kind)
}

func worthAsking(e Evidence) bool {
	return len(e.Claims)+len(e.Services)+len(e.Hints) > 0 || e.DHCP != nil || e.Name != "" || len(e.Domains) >= enoughDomains
}

// known reads what is known about a device without asking it.
func (s *Service) known(ctx context.Context, id int64) (e Evidence, err error) {
	if e.Hints, err = s.hints(ctx, id); err != nil {
		return e, fmt.Errorf("read a device's hints: %w", err)
	}
	rows, err := s.opt.DB.QueryContext(ctx,
		`SELECT domain FROM device_domain WHERE device_id = ? ORDER BY queries DESC, domain LIMIT ?`, id, maxDomains)
	if err == nil {
		e.Domains, err = collect(rows, func() (d string, err error) { return d, rows.Scan(&d) })
	}
	if err != nil {
		return e, fmt.Errorf("read a device's domains: %w", err)
	}
	var d DHCP
	err = s.opt.DB.QueryRowContext(ctx, `SELECT hostname, vendor_class, params FROM dhcp_seen s
		JOIN device_mac m ON m.mac = s.mac WHERE m.device_id = ? ORDER BY s.seen_at DESC, s.mac LIMIT 1`, id).
		Scan(&d.Hostname, &d.VendorClass, &d.Params)
	switch {
	case err == nil:
		e.DHCP = &d
	case !errors.Is(err, sql.ErrNoRows):
		return e, fmt.Errorf("read a device's DHCP request: %w", err)
	}
	return e, nil
}

// hints are the telling names among those the device asked for, as far back as the query log goes.
func (s *Service) hints(ctx context.Context, id int64) ([]Hint, error) {
	names := make([]string, 0, len(Hints()))
	for _, h := range Hints() {
		names = append(names, h.Name)
	}
	list, err := json.Marshal(names)
	if err != nil {
		return nil, err
	}
	rows, err := s.opt.DB.QueryContext(ctx,
		`SELECT DISTINCT name FROM query WHERE device_id = ? AND name IN (SELECT value FROM json_each(?))`, id, string(list))
	if err != nil {
		return nil, err
	}
	asked, err := collect(rows, func() (name string, err error) { return name, rows.Scan(&name) })
	if err != nil {
		return nil, err
	}
	out := []Hint{}
	for _, h := range Hints() { // in their order
		if slices.Contains(asked, h.Name) {
			out = append(out, h)
		}
	}
	return out, nil
}

func (s *Service) addresses(ctx context.Context, id int64) ([]netip.Addr, error) {
	rows, err := s.opt.DB.QueryContext(ctx,
		`SELECT ip FROM device_addr WHERE device_id = ? AND last_seen >= ? ORDER BY last_seen DESC, ip LIMIT ?`,
		id, s.opt.Now().Add(-seenAge).UnixMilli(), maxAddresses)
	if err != nil {
		return nil, err
	}
	stored, err := collect(rows, func() (ip string, err error) { return ip, rows.Scan(&ip) })
	var ips []netip.Addr
	for _, text := range stored {
		if ip, err := netip.ParseAddr(text); err == nil {
			ips = append(ips, ip)
		}
	}
	return ips, err
}

func (r *row) fromModel(kind string) {
	r.modelKind = kind
	r.Guess.Kind = kind
	if kind != "" && r.Guess.Label == "" {
		r.Guess.Source = SourceModel
	}
}

// Found returns what is stored about a device. sql.ErrNoRows when there is no such device.
func (s *Service) Found(ctx context.Context, id int64) (Found, error) {
	var one int
	if err := s.opt.DB.QueryRowContext(ctx, `SELECT 1 FROM device WHERE id = ?`, id).Scan(&one); err != nil {
		return Found{}, err
	}
	r, err := s.stored(ctx, id)
	return r.Found, err
}

// stored is the zero row, with an Evidence without nil in it, for a device that was never looked at.
func (s *Service) stored(ctx context.Context, id int64) (row, error) {
	r := row{Found: Found{Evidence: Evidence{
		Claims: []Claim{}, Services: []string{}, Ports: []Port{}, Hints: []Hint{}, Domains: []string{},
	}}}
	var (
		evidence string
		asked    int64
		model    sql.NullInt64
	)
	err := s.opt.DB.QueryRowContext(ctx, `SELECT label, kind, source, evidence, asked_at, tries, carried, model_at, model_key,
		model_kind FROM device_guess WHERE device_id = ?`, id).Scan(&r.Guess.Label, &r.Guess.Kind, &r.Guess.Source,
		&evidence, &asked, &r.tries, &r.carried, &model, &r.modelKey, &r.modelKind)
	if errors.Is(err, sql.ErrNoRows) {
		return r, nil
	}
	if err == nil {
		err = json.Unmarshal([]byte(evidence), &r.Evidence)
	}
	if err != nil {
		return row{}, fmt.Errorf("read what a device is: %w", err)
	}
	r.AskedAt = time.UnixMilli(asked)
	if model.Valid {
		r.modelAt = time.UnixMilli(model.Int64)
	}
	return r, nil
}

// write stores r, unless the device went meanwhile: deleted, or merged into another.
func (s *Service) write(ctx context.Context, id int64, r row) error {
	evidence, err := json.Marshal(r.Evidence)
	if err != nil {
		return err
	}
	var model any
	if !r.modelAt.IsZero() {
		model = r.modelAt.UnixMilli()
	}
	// A look with a click may have been quicker than the model of one that began before: the later one stands, unless it
	// is from before the clock was set back.
	res, err := s.opt.DB.ExecContext(ctx, `INSERT INTO device_guess
			(device_id, label, kind, source, evidence, asked_at, tries, model_at, model_key, model_kind, carried)
		SELECT id, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11 FROM device WHERE id = ?1
		ON CONFLICT (device_id) DO UPDATE SET label = excluded.label, kind = excluded.kind, source = excluded.source,
			evidence = excluded.evidence, asked_at = excluded.asked_at, tries = excluded.tries,
			model_at = excluded.model_at, model_key = excluded.model_key, model_kind = excluded.model_kind,
			carried = excluded.carried
		WHERE device_guess.asked_at <= excluded.asked_at OR device_guess.asked_at > ?12`,
		id, r.Guess.Label, r.Guess.Kind, r.Guess.Source, string(evidence), r.AskedAt.UnixMilli(), r.tries, model,
		r.modelKey, r.modelKind, r.carried, s.opt.Now().UnixMilli())
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n > 0 {
		return err
	}
	// That the model was asked counts all the same: once a day.
	_, err = s.opt.DB.ExecContext(ctx, `UPDATE device_guess SET model_at = ?1
		WHERE device_id = ?2 AND coalesce(model_at, 0) < ?1`, model, id)
	return err
}

// listen hears the home network's DHCP requests until ctx ends. An interface that appears later is found with the next
// look, one that failed is tried again.
func (s *Service) listen(ctx context.Context) {
	if s.opt.Interfaces == nil || s.opt.Listen == nil {
		return
	}
	var (
		wg     sync.WaitGroup
		mu     sync.Mutex
		active = map[int]bool{}
		failed bool // told once: a host that denies it does so every time
	)
	defer wg.Wait()
	for ctx.Err() == nil {
		if err := s.forget(ctx); err != nil && ctx.Err() == nil {
			s.opt.Log.Warn("deleting old DHCP requests failed", logging.Err(err))
		}
		indexes, err := s.opt.Interfaces(ctx)
		if err != nil && ctx.Err() == nil {
			s.opt.Log.Debug("finding the home network's interfaces failed", logging.Err(err))
		}
		for _, index := range indexes {
			mu.Lock()
			running := active[index]
			active[index] = true
			mu.Unlock()
			if running {
				continue
			}
			wg.Go(func() {
				err := s.opt.Listen(ctx, index, func(mac string, d DHCP) { s.hear(ctx, mac, d) })
				mu.Lock()
				defer mu.Unlock()
				delete(active, index)
				if err != nil && ctx.Err() == nil && !failed {
					failed = true
					s.opt.Log.Info("DHCP requests are not heard, devices are identified without them", logging.Err(err))
				}
			})
		}
		wait(ctx, 5*time.Minute, nil)
	}
}

func (s *Service) forget(ctx context.Context) error {
	_, err := s.opt.DB.ExecContext(ctx, `DELETE FROM dhcp_seen WHERE seen_at < ?`, s.opt.Now().Add(-heardFor).UnixMilli())
	return err
}

// hear stores what a device said, unless it said the same lately.
func (s *Service) hear(ctx context.Context, mac string, d DHCP) {
	now := s.opt.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if had, ok := s.heard[mac]; ok && had.DHCP == d && now.Sub(had.at) < heardAgain {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, writeWithin)
	defer cancel()
	_, err := s.opt.DB.ExecContext(ctx, `INSERT INTO dhcp_seen (mac, hostname, vendor_class, params, seen_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (mac) DO UPDATE SET hostname = excluded.hostname, vendor_class = excluded.vendor_class,
			params = excluded.params, seen_at = excluded.seen_at`, mac, d.Hostname, d.VendorClass, d.Params, now.UnixMilli())
	if err == nil {
		// The oldest go, or made-up ones would keep out every new device.
		_, err = s.opt.DB.ExecContext(ctx, `DELETE FROM dhcp_seen WHERE mac IN
			(SELECT mac FROM dhcp_seen ORDER BY seen_at DESC, mac = ? DESC LIMIT -1 OFFSET ?)`, mac, maxHeard)
	}
	if err != nil {
		if ctx.Err() == nil {
			s.opt.Log.Warn("storing a DHCP request failed", logging.Err(err))
		}
		return // the next one counts
	}
	if len(s.heard) >= maxHeard {
		clear(s.heard)
	}
	s.heard[mac] = heard{d, now}
}
