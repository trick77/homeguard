// Package llm asks the models: a verdict on a signal, a guess at what a device is, the explanation of an incident and
// the paragraph on a week. It is the only place that knows llmwire.
//
// What a model may do is narrow on purpose. It chooses from a fixed list or writes a short text without any figure.
// Names seen on the network are hostile text: they reach it only inside the JSON object of the user message.
package llm

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/trick77/ship/kit/logging"
	"github.com/trick77/toolkit/llmwire"

	"github.com/trick77/homeguard/internal/store"
)

const (
	// callTimeout is the longest a call may take, whatever the caller allows.
	callTimeout = 45 * time.Second
	// fairWait is how long a model must have had before a deadline of the caller counts as its failure. A caller may
	// have only seconds left, which says nothing about the model.
	fairWait = 30 * time.Second
	// pauseAfterFailure is how long a model is left alone after a failed call.
	pauseAfterFailure = 10 * time.Minute
	// maxUnusable is how many unusable answers in a row make a model a failing one.
	maxUnusable = 3
	// verdictValid is how long a stored verdict is used again.
	verdictValid = 30 * 24 * time.Hour
	// bookTimeout bounds the write that follows a call, which happens even when the caller is gone.
	bookTimeout = 10 * time.Second

	maxText  = 500 // characters
	maxNames = 20  // names of one list in a message

	// What the visible answer may take, in tokens. Thinking comes on top, by the model's profile.
	choiceTokens = 100
	textTokens   = 400
)

// ErrUnavailable means that no answer can be had now: no model is set up, the daily budget is used up, or the model
// failed, on this call or less than ten minutes ago.
var ErrUnavailable = errors.New("the model is not available")

// ErrNotAsked is the ErrUnavailable of a question that was not even sent.
var ErrNotAsked = fmt.Errorf("%w, no question was sent", ErrUnavailable)

// ErrUnusable means that this one question got no answer to use: the model refused it, or answered outside the choice or
// with a text that must not be shown. It says nothing about the next question.
var ErrUnusable = errors.New("the model's answer is not usable")

// Statuses of a model.
const (
	StatusOK      = "ok"
	StatusMissing = "missing" // not set up
	// StatusFailing is a model whose call failed, or whose last answers were all unusable. Only a valid answer ends it.
	// Run asks for one: without a signal to rate nobody else would, and the model would fail for days.
	StatusFailing = "failing"
	StatusBudget  = "budget" // the daily budget, which the models share, is used up
)

// Options configures a Service.
type Options struct {
	DB  *sql.DB
	Log *slog.Logger
	// Client and Model choose from a fixed list, TextClient and TextModel write. A nil client: no such model.
	Client     *llmwire.Client
	Model      string
	TextClient *llmwire.Client
	TextModel  string
	// The budget of a day, for both models together. Tokens are input plus output.
	DailyCalls, DailyTokens int64
	Location                *time.Location // of the day, default time.Local
	Now                     func() time.Time
}

// Service asks the models. It is safe for concurrent use.
type Service struct {
	o             Options
	verdict, text *model
}

// model is one model and how it is doing.
type model struct {
	client *llmwire.Client
	id     string
	format llmwire.ResponseFormatKind

	changed chan struct{} // holds one when the model began or ceased to fail

	mu       sync.Mutex
	failedAt time.Time // of the last failed call, zero once it answered again
	unusable int       // answers in a row
	since    time.Time // when it began to fail, zero while it does not
	lastErr  string    // of the last failed call or unusable answer
	lastOK   time.Time // of the last usable answer
}

// probeAfter is how long a failing model is left alone before it is probed, then between one probe and the next. The
// last one repeats: a model that is gone for good must not use up the budget.
var probeAfter = []time.Duration{pauseAfterFailure, time.Hour, 6 * time.Hour}

// The questions of a probe are made up: nothing seen on the network. The signal has no subject, so its verdict is
// neither looked up nor stored.
var (
	probeVerdict = VerdictInput{Kind: store.SignalNXBurst, DeviceKind: store.DeviceKindTV,
		Examples: []string{"one.example", "two.example", "three.example"}}
	probeText = ExplainInput{DeviceKind: store.DeviceKindTV, Signals: []ExplainSignal{{Kind: store.SignalNXBurst}}}
)

// FromEnv builds the client of a model from llmwire's own variables (LLMWIRE_<PROVIDER>_API_KEY, LLMWIRE_LITELLM_*).
// Without the key it returns nil and no error: homeguard runs without a model, it only detects less.
func FromEnv(model string, cfg llmwire.Config) (*llmwire.Client, error) {
	c, err := llmwire.FromEnv(model, cfg)
	if _, missing := errors.AsType[*llmwire.MissingEnvError](err); missing {
		return nil, nil
	}
	return c, err
}

// New returns a Service.
func New(o Options) *Service {
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.Location == nil {
		o.Location = time.Local
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	s := &Service{o: o, verdict: newModel(o.Client, o.Model), text: newModel(o.TextClient, o.TextModel)}
	if o.Client != nil && o.TextClient != nil && o.Model == o.TextModel {
		s.text = s.verdict // one model for both: it pauses for both
	}
	return s
}

func newModel(client *llmwire.Client, id string) *model {
	m := &model{client: client, id: id, changed: make(chan struct{}, 1)}
	if client == nil {
		return m
	}
	// What the profile was measured to support, never an assumption.
	if p, err := client.Registry().Lookup(id); err == nil {
		switch {
		case p.Output.JSONSchema:
			m.format = llmwire.FormatJSONSchema
		case p.Output.JSONObject:
			m.format = llmwire.FormatJSONObject
		}
	}
	return m
}

// Run probes the models that fail until ctx ends, so that each is known to work again without a question to ask it.
func (s *Service) Run(ctx context.Context) {
	var wg sync.WaitGroup
	wg.Go(func() {
		s.watch(ctx, s.verdict, func() error { _, err := s.Verdict(ctx, probeVerdict); return err })
	})
	if s.text != s.verdict {
		wg.Go(func() {
			s.watch(ctx, s.text, func() error { _, err := s.Explain(ctx, probeText); return err })
		})
	}
	wg.Wait()
}

// watch waits for m to fail and has it probed.
func (s *Service) watch(ctx context.Context, m *model, ask func() error) {
	for ctx.Err() == nil {
		if since := m.failingSince(); !since.IsZero() {
			s.probe(ctx, m, since, ask)
			continue
		}
		select {
		case <-ctx.Done():
		case <-m.changed:
		}
	}
}

// probe asks m now and then until the failure that began at since is over, whoever's question ended it.
func (s *Service) probe(ctx context.Context, m *model, since time.Time, ask func() error) {
	over := func() bool { return ctx.Err() != nil || !m.failingSince().Equal(since) }
	wait := probeAfter[0]
	for n := 1; ; {
		timer := time.NewTimer(wait)
		for due := false; !due; {
			select {
			case <-ctx.Done():
			case <-m.changed:
			case <-timer.C:
				due = true
			}
			if over() {
				timer.Stop()
				return
			}
		}
		if err := s.available(ctx, m); err != nil {
			wait = pauseAfterFailure // the budget is used up, or somebody else's call just failed: not a probe
			continue
		}
		if err := ask(); err != nil && ctx.Err() == nil {
			s.o.Log.Debug("a failing model was probed in vain", "model", m.id, logging.Err(err))
		}
		if over() {
			return
		}
		wait = probeAfter[min(n, len(probeAfter)-1)]
		n++
	}
}

// VerdictInput is a signal to rate and what is known about its device.
type VerdictInput struct {
	Kind, Subject      string // Subject is the domain, empty when there is no single one
	Examples           []string
	Vendor, DeviceKind string
	TopDomains         []string
	Registered         time.Time // the domain, zero when unknown
}

// Verdict rates a signal: store.VerdictLikelyHarmless, VerdictUnclear or VerdictLikelyMalicious. The same kind, subject
// and kind of device is rated once in 30 days.
func (s *Service) Verdict(ctx context.Context, in VerdictInput) (string, error) {
	key := cached{kind: in.Kind, subject: in.Subject, deviceKind: in.DeviceKind}
	if in.Subject != "" {
		switch verdict, err := s.stored(ctx, key); {
		case err != nil:
			return "", fmt.Errorf("reading the stored verdict: %w", err)
		case verdict != "":
			return verdict, nil
		}
	}
	data := struct {
		Signal     string   `json:"signal"`
		Domain     string   `json:"domain,omitempty"`
		Examples   []string `json:"examples,omitempty"`
		Vendor     string   `json:"device_vendor,omitempty"`
		DeviceKind string   `json:"device_kind,omitempty"`
		TopDomains []string `json:"device_top_domains,omitempty"`
		AgeDays    *int64   `json:"domain_age_days,omitempty"`
	}{in.Kind, in.Subject, head(in.Examples), in.Vendor, in.DeviceKind, head(in.TopDomains), nil}
	if !in.Registered.IsZero() {
		days := max(0, int64(s.o.Now().Sub(in.Registered)/(24*time.Hour)))
		data.AgeDays = &days
	}
	verdict, err := s.choose(ctx, "verdict", verdictPrompt, data, verdicts)
	if err != nil {
		return "", err
	}
	if in.Subject != "" {
		key.verdict, key.created = verdict, s.o.Now().UnixMilli()
		if err := s.store(ctx, key); err != nil {
			s.o.Log.Warn("storing a verdict failed", logging.Err(err))
		}
	}
	return verdict, nil
}

// KindInput is what is known about a device.
type KindInput struct {
	Vendor     string
	TopDomains []string
}

// DeviceKind guesses what a device is, one of store.DeviceKinds.
func (s *Service) DeviceKind(ctx context.Context, in KindInput) (string, error) {
	return s.choose(ctx, "kind", deviceKindPrompt, struct {
		Vendor     string   `json:"device_vendor,omitempty"`
		TopDomains []string `json:"device_top_domains,omitempty"`
	}{in.Vendor, head(in.TopDomains)}, store.DeviceKinds)
}

// IdentifyInput is all that is known about a device the owner has not named, most of it in the device's own words.
type IdentifyInput struct {
	Vendor, Name                   string // Name is what the network calls it
	Claims, Services, Ports, Hints []string
	DHCPHostname, DHCPClass        string
	TopDomains                     []string
}

// Identify guesses what a device is, one of store.DeviceKinds, from more than DeviceKind does. The answer is for
// showing alone, never for rating a signal: a device could talk itself into it.
func (s *Service) Identify(ctx context.Context, in IdentifyInput) (string, error) {
	return s.choose(ctx, "kind", identifyPrompt, struct {
		Vendor     string   `json:"device_vendor,omitempty"`
		Name       string   `json:"network_name,omitempty"`
		Claims     []string `json:"claims,omitempty"`
		Services   []string `json:"services,omitempty"`
		Ports      []string `json:"open_ports,omitempty"`
		Hints      []string `json:"platform_hints,omitempty"`
		Hostname   string   `json:"dhcp_hostname,omitempty"`
		Class      string   `json:"dhcp_vendor_class,omitempty"`
		TopDomains []string `json:"device_top_domains,omitempty"`
	}{
		in.Vendor, in.Name, head(in.Claims), head(in.Services), head(in.Ports), head(in.Hints), in.DHCPHostname,
		in.DHCPClass, head(in.TopDomains),
	}, store.DeviceKinds)
}

// ExplainInput is an incident to explain.
type ExplainInput struct {
	Vendor, DeviceKind string
	Signals            []ExplainSignal
}

// ExplainSignal is a signal of an incident. Verdict is empty when it has none.
type ExplainSignal struct {
	Kind, Subject, Verdict string
}

// Explain writes what the signals of an incident together could mean, as plain text.
func (s *Service) Explain(ctx context.Context, in ExplainInput) (string, error) {
	type signal struct {
		Signal  string `json:"signal"`
		Domain  string `json:"domain,omitempty"`
		Verdict string `json:"verdict,omitempty"`
	}
	signals := make([]signal, 0, len(in.Signals))
	names := make([]string, 0, len(in.Signals))
	for _, sig := range head(in.Signals) {
		signals = append(signals, signal{sig.Kind, sig.Subject, sig.Verdict})
		names = append(names, sig.Subject)
	}
	return s.write(ctx, explainPrompt, struct {
		Vendor     string   `json:"device_vendor,omitempty"`
		DeviceKind string   `json:"device_kind,omitempty"`
		Signals    []signal `json:"signals"`
	}{in.Vendor, in.DeviceKind, signals}, names...)
}

// SummaryFacts is what was counted over a week.
type SummaryFacts struct {
	Queries, Blocked, ThreatBlocked    int64
	IncidentsOpened, IncidentsResolved int64
	Signals, DampedSignals, NewDevices int64
}

// Summarise writes a paragraph on the week, as plain text without any figure.
func (s *Service) Summarise(ctx context.Context, facts SummaryFacts) (string, error) {
	return s.write(ctx, summaryPrompt, struct {
		Queries           int64 `json:"recorded_lookups"`
		Blocked           int64 `json:"blocked"`
		ThreatBlocked     int64 `json:"threats_blocked"`
		IncidentsOpened   int64 `json:"incidents_opened"`
		IncidentsResolved int64 `json:"incidents_resolved"`
		Signals           int64 `json:"signals"`
		DampedSignals     int64 `json:"signals_rated_harmless"`
		NewDevices        int64 `json:"new_devices"`
	}(facts))
}

// State is how the models are doing.
type State struct {
	Model, TextModel string
	// Status is of Model, TextStatus of TextModel.
	Status, TextStatus string
	// LastError is why a model is failing, of Model when both are; empty when none is.
	LastError string
	// LastOK is when Model last answered, zero when it has not since the start.
	LastOK                 time.Time
	CallsToday, DailyCalls int64
}

// State reports how the models are doing.
func (s *Service) State(ctx context.Context) (State, error) {
	u, err := s.used(ctx, s.day())
	if err != nil {
		return State{}, err
	}
	st := State{Model: s.o.Model, TextModel: s.o.TextModel, CallsToday: u.calls, DailyCalls: s.o.DailyCalls}
	var textErr string
	st.Status, st.LastError, st.LastOK = s.status(s.verdict, u)
	st.TextStatus, textErr, _ = s.status(s.text, u)
	if st.LastError == "" {
		st.LastError = textErr
	}
	return st, nil
}

func (s *Service) status(m *model, u usage) (status, lastErr string, lastOK time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	failing := !m.since.IsZero()
	if failing {
		lastErr = m.lastErr
	}
	switch {
	case m.client == nil:
		status = StatusMissing
	case s.spent(u):
		status = StatusBudget
	case failing:
		status = StatusFailing
	default:
		status = StatusOK
	}
	return status, lastErr, m.lastOK
}

// choose has the verdict model pick one of choices, which prompt spells out.
func (s *Service) choose(ctx context.Context, field, prompt string, data any, choices []string) (string, error) {
	answer, err := s.ask(ctx, s.verdict, field, map[string]any{"type": "string", "enum": choices}, prompt, data, choiceTokens)
	if err == nil && !slices.Contains(choices, answer) {
		answer, err = "", fmt.Errorf("%w: %s is none of the choices", ErrUnusable, field)
	}
	s.verdict.note(s.o.Now(), err)
	return answer, err
}

// write has the text model write a paragraph that repeats none of names, the domains in data.
func (s *Service) write(ctx context.Context, prompt string, data any, names ...string) (string, error) {
	answer, err := s.ask(ctx, s.text, "text", map[string]any{"type": "string"}, prompt, data, textTokens)
	if err != nil {
		s.text.note(s.o.Now(), err)
		return "", err
	}
	text, err := plainText(answer, names)
	if err != nil {
		return "", err // the model works, and where it rates signals too, a bad text says nothing about that
	}
	s.text.note(s.o.Now(), nil)
	return text, nil
}

// domainShape is a label, a dot, also one of those a browser takes for it, and a top-level domain. "e.g." is none.
var domainShape = regexp.MustCompile(`[\p{L}\p{N}_-][.。．｡]\p{L}{2,}`)

// plainText returns a text of the model on one line, or ErrUnusable: every figure shown is counted here, never by the
// model, and a link or a name could be an attacker's.
func plainText(text string, names []string) (string, error) {
	text = strings.Join(strings.Fields(text), " ")
	lower := strings.ToLower(text)
	switch {
	case domainShape.MatchString(text), slices.ContainsFunc(names, func(name string) bool {
		return name != "" && strings.Contains(lower, strings.ToLower(name))
	}):
		return "", fmt.Errorf("%w: the text holds a domain name", ErrUnusable)
	case text == "":
		return "", fmt.Errorf("%w: the text is empty", ErrUnusable)
	case utf8.RuneCountInString(text) > maxText:
		return "", fmt.Errorf("%w: the text is too long", ErrUnusable)
	case strings.ContainsFunc(text, unicode.IsNumber):
		return "", fmt.Errorf("%w: the text holds a figure", ErrUnusable)
	case strings.Contains(text, "://"):
		return "", fmt.Errorf("%w: the text holds a link", ErrUnusable)
	}
	return text, nil
}

// ask makes one call and returns the string the model put into field. The caller notes whether that is of use.
func (s *Service) ask(ctx context.Context, m *model, field string, schema map[string]any, prompt string, data any,
	tokens int) (string, error) {
	if err := s.available(ctx, m); err != nil {
		return "", err
	}
	payload, err := json.Marshal(data)
	if err != nil {
		return "", err
	}
	req := llmwire.ChatRequest{
		Model:           m.id,
		Messages:        []llmwire.Message{llmwire.System(prompt), llmwire.User(string(payload))},
		Reasoning:       llmwire.ReasoningBalanced(),
		MaxAnswerTokens: &tokens,
		BestEffort:      true,
	}
	switch m.format {
	case llmwire.FormatJSONSchema:
		req.ResponseFormat = llmwire.ResponseFormat{Kind: m.format, Name: field, Strict: true, Schema: map[string]any{
			"type": "object", "properties": map[string]any{field: schema}, "required": []string{field},
			"additionalProperties": false,
		}}
	case llmwire.FormatJSONObject:
		req.ResponseFormat = llmwire.ResponseFormat{Kind: m.format}
	}

	start, day := s.o.Now(), s.day()
	cctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	resp, _, err := m.client.Chat(cctx, req)
	s.book(ctx, day, resp)
	if err != nil {
		return "", s.failed(ctx, m, start, err)
	}

	object, ok := llmwire.JSONObject(resp.Content)
	if !ok {
		return "", fmt.Errorf("%w: it is no JSON object", ErrUnusable)
	}
	var fields map[string]any
	if err := json.Unmarshal([]byte(object), &fields); err != nil {
		return "", fmt.Errorf("%w: %w", ErrUnusable, err)
	}
	answer, ok := fields[field].(string)
	if !ok {
		return "", fmt.Errorf("%w: it has no %s", ErrUnusable, field)
	}
	return answer, nil
}

// available returns ErrUnavailable when m must not be called now. Calls running at the same time can each pass the
// check and overrun the budget by their number.
func (s *Service) available(ctx context.Context, m *model) error {
	if m.client == nil {
		return fmt.Errorf("%w: it is not set up", ErrNotAsked)
	}
	m.mu.Lock()
	paused := m.paused(s.o.Now())
	m.mu.Unlock()
	if paused {
		return fmt.Errorf("%w: it failed a short while ago", ErrNotAsked)
	}
	u, err := s.used(ctx, s.day())
	if err != nil {
		return fmt.Errorf("reading the model's usage: %w", err)
	}
	if s.spent(u) {
		return fmt.Errorf("%w: the daily budget is used up", ErrNotAsked)
	}
	return nil
}

// failed notes a failed call that began at start and returns what to tell the caller. A caller that gave up early says
// nothing about the model. Nor does a refused request pause it: an attacker could pick a name that trips a content
// filter, and no other signal would be rated for a while.
func (s *Service) failed(ctx context.Context, m *model, start time.Time, err error) error {
	now := s.o.Now()
	if cause := ctx.Err(); cause != nil && (!errors.Is(cause, context.DeadlineExceeded) || now.Sub(start) < fairWait) {
		return fmt.Errorf("asking the model: %w", err)
	}
	s.o.Log.Warn("a call to the model failed", "model", m.id, logging.Err(err))
	for _, refused := range []error{llmwire.ErrBadRequest, llmwire.ErrResponseShape, llmwire.ErrSchemaEnforcement} {
		if errors.Is(err, refused) {
			return fmt.Errorf("%w: %w", ErrUnusable, err)
		}
	}
	// Some endpoints refuse with an error object inside a successful response, which llmwire takes for an upstream failure.
	if api, ok := errors.AsType[*llmwire.APIError](err); ok && api.StatusCode == 0 {
		return fmt.Errorf("%w: %w", ErrUnusable, err)
	}
	m.mu.Lock()
	m.failedAt, m.lastErr = now, err.Error()
	m.fails(now)
	m.mu.Unlock()
	return fmt.Errorf("%w: %w", ErrUnavailable, err)
}

// note keeps how the model did on a question: err is nil for a usable answer. Failed calls are noted by failed.
func (m *model) note(now time.Time, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch {
	case err == nil:
		m.failedAt, m.unusable, m.lastErr, m.lastOK = time.Time{}, 0, "", now
		if !m.since.IsZero() {
			m.since = time.Time{}
			m.tell()
		}
	case errors.Is(err, ErrUnusable):
		m.unusable++
		m.lastErr = err.Error()
		if m.unusable >= maxUnusable {
			m.fails(now)
		}
	}
}

// fails makes m a failing model, if it is none yet. The caller holds mu.
func (m *model) fails(now time.Time) {
	if m.since.IsZero() {
		m.since = now
		m.tell()
	}
}

// tell wakes the goroutine that watches m.
func (m *model) tell() {
	select {
	case m.changed <- struct{}{}:
	default:
	}
}

func (m *model) failingSince() time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.since
}

// paused says whether the model is left alone after a failed call. The caller holds mu.
func (m *model) paused(now time.Time) bool {
	return !m.failedAt.IsZero() && now.Sub(m.failedAt) < pauseAfterFailure
}

// day is today's local date as yyyymmdd.
func (s *Service) day() int64 {
	y, m, d := s.o.Now().In(s.o.Location).Date()
	return int64(y*10000 + int(m)*100 + d)
}

func (s *Service) spent(u usage) bool {
	return u.calls >= s.o.DailyCalls || u.tokens >= s.o.DailyTokens
}

func (s *Service) used(ctx context.Context, day int64) (usage, error) {
	u := usage{day: day}
	err := s.o.DB.QueryRowContext(ctx, `SELECT calls, tokens FROM model_usage WHERE day = ?`, day).Scan(&u.calls, &u.tokens)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return u, err
}

// book counts a call that was made, resp being nil when it failed. A call its caller gave up on was made all the same.
func (s *Service) book(ctx context.Context, day int64, resp *llmwire.ChatResponse) {
	u := usage{day: day, calls: 1}
	if resp != nil {
		u.tokens, _ = resp.Usage.Total()
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), bookTimeout)
	defer cancel()
	if _, err := s.o.DB.ExecContext(ctx, `INSERT INTO model_usage (day, calls, tokens) VALUES (?, ?, ?)
		ON CONFLICT (day) DO UPDATE SET calls = calls + excluded.calls, tokens = tokens + excluded.tokens`,
		u.day, u.calls, u.tokens); err != nil {
		s.o.Log.Error("counting a call to the model failed", logging.Err(err))
	}
}

// stored returns the verdict given before, empty when there is none or it is too old.
func (s *Service) stored(ctx context.Context, key cached) (string, error) {
	err := s.o.DB.QueryRowContext(ctx, `SELECT verdict FROM verdict
		WHERE kind = ? AND subject = ? AND device_kind = ? AND created_at > ?`,
		key.kind, key.subject, key.deviceKind, s.o.Now().Add(-verdictValid).UnixMilli()).Scan(&key.verdict)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return key.verdict, err
}

// store keeps a verdict and drops the ones too old to be used.
func (s *Service) store(ctx context.Context, c cached) error {
	// The answer is paid for: kept even when the caller's time is up.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), bookTimeout)
	defer cancel()
	if _, err := s.o.DB.ExecContext(ctx, `INSERT INTO verdict (kind, subject, device_kind, verdict, created_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT DO UPDATE SET verdict = excluded.verdict, created_at = excluded.created_at`,
		c.kind, c.subject, c.deviceKind, c.verdict, c.created); err != nil {
		return err
	}
	_, err := s.o.DB.ExecContext(ctx, `DELETE FROM verdict WHERE created_at <= ?`,
		s.o.Now().Add(-verdictValid).UnixMilli())
	return err
}

// head bounds a list that goes into a message.
func head[T any](list []T) []T { return list[:min(len(list), maxNames)] }
