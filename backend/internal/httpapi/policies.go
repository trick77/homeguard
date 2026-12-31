package httpapi

import (
	"context"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/trick77/ship/kit/httpx"

	"github.com/trick77/homeguard/internal/filter"
	"github.com/trick77/homeguard/internal/lists"
	"github.com/trick77/homeguard/internal/safesearch"
	"github.com/trick77/homeguard/internal/services"
)

func newPolicyBody(p lists.Policy) policyBody {
	return policyBody{
		ID: p.ID, Name: p.Name, Default: p.ID == filter.DefaultPolicy, Allow: p.Allow, Block: p.Block, Lists: p.Lists,
		SafeSearch: p.SafeSearch, YouTube: p.YouTube, KeepDNS: p.KeepDNS, PausedUntil: optional(p.PausedUntil),
		Devices: p.Devices, Services: p.Services, FreeTimes: p.FreeTimes, ServicesFreeUntil: optional(p.ServicesFreeUntil),
	}
}

type policiesBody struct {
	Policies []policyBody `json:"policies"`
}

func (a api) policies(w http.ResponseWriter, r *http.Request) error {
	ps, err := a.Lists.Policies(r.Context())
	if err != nil {
		return err
	}
	b := policiesBody{Policies: make([]policyBody, 0, len(ps))}
	for _, p := range ps {
		b.Policies = append(b.Policies, newPolicyBody(p))
	}
	return ok(w, b)
}

type addPolicyBody struct {
	Name string `json:"name"`
}

func (a api) addPolicy(w http.ResponseWriter, r *http.Request) error {
	b, err := decode[addPolicyBody](w, r)
	if err != nil {
		return err
	}
	p, err := a.Lists.AddPolicy(r.Context(), b.Name)
	if err != nil {
		return err
	}
	httpx.WriteJSON(w, http.StatusCreated, newPolicyBody(p))
	return nil
}

type changePolicyBody struct { // a missing one stays as it is
	Name       *string `json:"name"`
	SafeSearch *bool   `json:"safeSearch"`
	YouTube    *string `json:"youtube"`
	KeepDNS    *bool   `json:"keepDns"`

	Services  []string          `json:"services"`
	FreeTimes services.Schedule `json:"freeTimes"`
}

func (a api) changePolicy(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	b, err := decode[changePolicyBody](w, r)
	if err != nil {
		return err
	}
	safe := b.SafeSearch != nil || b.YouTube != nil
	serve := b.Services != nil || b.FreeTimes != nil
	if b.Name == nil && !safe && !serve && b.KeepDNS == nil {
		return badRequest("name, safeSearch, youtube, keepDns, services or freeTimes is needed")
	}
	if b.YouTube != nil && !safesearch.ValidYouTube(*b.YouTube) { // before the first write
		return badRequest("the YouTube level is moderate, strict or empty for off")
	}
	if err := lists.CheckServices(b.Services, b.FreeTimes); err != nil { // the same
		return err
	}
	// One after the other, as in changeList.
	if safe {
		if err := a.Lists.SetPolicySafeSearch(r.Context(), id, b.SafeSearch, b.YouTube); err != nil {
			return err
		}
	}
	if b.KeepDNS != nil {
		if err := a.Lists.SetPolicyKeepDNS(r.Context(), id, *b.KeepDNS); err != nil {
			return err
		}
	}
	if serve {
		if err := a.Lists.SetPolicyServices(r.Context(), id, b.Services, b.FreeTimes); err != nil {
			return err
		}
	}
	if b.Name != nil {
		if err := a.Lists.RenamePolicy(r.Context(), id, *b.Name); err != nil {
			return err
		}
	}
	return done(w, nil)
}

func (a api) removePolicy(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	if err := a.Lists.RemovePolicy(r.Context(), id); err != nil {
		return err
	}
	a.Devices.PolicyRemoved(id)
	return done(w, nil)
}

func (a api) setPolicyRule(w http.ResponseWriter, r *http.Request) error {
	id, err := rulePolicy(r)
	if err != nil {
		return err
	}
	return a.writeRule(w, r, id)
}

func (a api) removePolicyRule(w http.ResponseWriter, r *http.Request) error {
	id, err := rulePolicy(r)
	if err != nil {
		return err
	}
	return done(w, a.Lists.RemoveRule(r.Context(), id, r.PathValue("domain")))
}

// rulePolicy is the {id} of the path. everyPolicy is none here: a rule meant for one would count for all.
func rulePolicy(r *http.Request) (int64, error) {
	id, err := pathID(r)
	if err == nil && id == everyPolicy {
		return 0, lists.ErrPolicyNotFound
	}
	return id, err
}

func (a api) switchPolicyList(w http.ResponseWriter, r *http.Request) error {
	list, err := pathNumber(r, "list")
	if err != nil {
		return err
	}
	id, on, err := decodeSwitch(w, r)
	if err != nil {
		return err
	}
	return done(w, a.Lists.SetPolicyList(r.Context(), id, list, on))
}

type policyPauseBody struct {
	PausedUntil *time.Time `json:"pausedUntil"` // null: not paused
}

func (a api) pausePolicy(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	b, err := decode[setPauseBody](w, r)
	if err != nil {
		return err
	}
	until, err := a.Lists.SetPolicyPause(r.Context(), id, b.Minutes)
	if err != nil {
		return err
	}
	return ok(w, policyPauseBody{PausedUntil: optional(until)})
}

func (a api) resumePolicy(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	if err := a.Lists.ResumePolicy(r.Context(), id); err != nil {
		return err
	}
	return ok(w, policyPauseBody{})
}

type devicePolicyBody struct {
	Policy *int64 `json:"policy"` // a missing one must not reset it
}

func (a api) setDevicePolicy(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	b, err := decode[devicePolicyBody](w, r)
	if err != nil {
		return err
	}
	if b.Policy == nil || *b.Policy < 1 {
		return badRequest("profile is missing")
	}
	return done(w, a.Devices.SetPolicy(r.Context(), id, *b.Policy))
}

// queryPolicy is the policy the request's query names, the default one without.
func (a api) queryPolicy(r *http.Request) (int64, error) {
	s := r.URL.Query().Get("policy")
	if s == "" {
		return filter.DefaultPolicy, nil
	}
	const unknown = badRequest("unknown profile")
	id, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, unknown
	}
	ps, err := a.Lists.Policies(r.Context())
	if err != nil {
		return 0, err
	}
	if !slices.ContainsFunc(ps, func(p lists.Policy) bool { return p.ID == id }) {
		return 0, unknown // the filter would take it for the default one
	}
	return id, nil
}

// pausedPolicies are the policies with a pause of their own that is running, never nil.
func (a api) pausedPolicies(ctx context.Context) ([]pausedPolicy, error) {
	ps, err := a.Lists.Policies(ctx)
	if err != nil {
		return nil, err
	}
	out := []pausedPolicy{}
	for _, p := range ps {
		if !p.PausedUntil.IsZero() {
			out = append(out, pausedPolicy{ID: p.ID, Name: p.Name, PausedUntil: p.PausedUntil.UTC()})
		}
	}
	return out, nil
}
