package httpapi

import (
	"context"
	"fmt"
	"net/http"

	"github.com/trick77/homeguard/internal/addrinfo"
	"github.com/trick77/homeguard/internal/llm"
)

const (
	featureOn      = "on"
	featureOff     = "off"
	featureFailing = "failing" // on, but it does not do its work
)

type featuresBody struct {
	Features []featureBody `json:"features"` // always all of them, in a fixed order
}

type featureBody struct {
	ID    string `json:"id"`
	State string `json:"state"` // on, off or failing
	// Detail is a short phrase, "" for none. Never a source's error text: that may quote what the other side sent.
	Detail string `json:"detail"`
}

// features answers what is optional and whether it is on.
func (a api) features(w http.ResponseWriter, r *http.Request) error {
	b := featuresBody{Features: []featureBody{}}
	for _, read := range []func(context.Context) ([]featureBody, error){
		a.modelFeature, a.addrInfoFeature, a.behaviourFeatures, a.rebindFeature, a.channelsFeature, a.decoysFeature,
		a.updateFeature,
	} {
		fs, err := read(r.Context())
		if err != nil {
			return err
		}
		b.Features = append(b.Features, fs...)
	}
	access := switched("api", a.APIAccess)
	if a.APIAccess {
		access.Detail = "read only"
	}
	b.Features = append(b.Features, access)
	return ok(w, b)
}

func switched(id string, on bool) featureBody {
	if on {
		return featureBody{ID: id, State: featureOn}
	}
	return featureBody{ID: id, State: featureOff}
}

func (a api) modelFeature(ctx context.Context) ([]featureBody, error) {
	s, err := a.modelState(ctx)
	if err != nil {
		return nil, err
	}
	f := featureBody{ID: "model", State: featureOn, Detail: s.Model}
	switch s.Status {
	case llm.StatusMissing:
		f.State, f.Detail = featureOff, ""
	case llm.StatusFailing:
		f.State, f.Detail = featureFailing, ""
	case llm.StatusBudget:
		f.State, f.Detail = featureFailing, "daily budget used up"
	}
	return []featureBody{f}, nil
}

func (a api) addrInfoFeature(ctx context.Context) ([]featureBody, error) {
	s, err := a.AddrInfo.State(ctx)
	if err != nil {
		return nil, err
	}
	f := switched("addrinfo", s.KeySet)
	switch s.Status {
	case addrinfo.StatusKeyRefused:
		f.State, f.Detail = featureFailing, "key refused"
	case addrinfo.StatusQuota:
		f.State, f.Detail = featureFailing, "monthly quota used up"
	case addrinfo.StatusFailing:
		f.State = featureFailing
	}
	return []featureBody{f}, nil
}

func (a api) behaviourFeatures(ctx context.Context) ([]featureBody, error) {
	s, err := a.Behaviour.Settings(ctx)
	if err != nil {
		return nil, err
	}
	return []featureBody{switched("rdap", s.RDAP), switched("weekly_summary", s.WeeklySummary)}, nil
}

func (a api) rebindFeature(ctx context.Context) ([]featureBody, error) {
	s, err := a.DNSConf.Settings(ctx)
	if err != nil {
		return nil, err
	}
	return []featureBody{switched("rebind", s.RebindProtection)}, nil
}

func (a api) channelsFeature(ctx context.Context) ([]featureBody, error) {
	cs, err := a.Incidents.Channels(ctx)
	if err != nil {
		return nil, err
	}
	on := 0
	for _, c := range cs {
		if c.Enabled {
			on++
		}
	}
	f := switched("channels", on > 0)
	f.Detail = "none set up"
	if len(cs) > 0 {
		f.Detail = fmt.Sprintf("%d of %d on", on, len(cs))
	}
	return []featureBody{f}, nil
}

func (a api) decoysFeature(ctx context.Context) ([]featureBody, error) {
	ds, err := a.DNSConf.Decoys(ctx)
	if err != nil {
		return nil, err
	}
	f := switched("decoys", len(ds) > 0)
	switch len(ds) {
	case 0:
	case 1:
		f.Detail = "1 name"
	default:
		f.Detail = fmt.Sprintf("%d names", len(ds))
	}
	return []featureBody{f}, nil
}

func (a api) updateFeature(ctx context.Context) ([]featureBody, error) {
	s, err := a.Update.State(ctx)
	if err != nil {
		return nil, err
	}
	f := switched("update_check", s.Supported && s.Enabled)
	switch {
	case !s.Supported:
		f.Detail = "this build is no release" // the switch may be on, it never asks
	case s.Enabled && s.LastError != "":
		f.State = featureFailing
	}
	return []featureBody{f}, nil
}
