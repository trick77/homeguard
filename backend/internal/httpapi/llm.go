package httpapi

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/trick77/homeguard/internal/llm"
)

type modelBody struct {
	Model      string     `json:"model"`      // rates signals and guesses what a device is
	TextModel  string     `json:"textModel"`  // writes
	Status     string     `json:"status"`     // of model: ok, missing, failing or budget
	TextStatus string     `json:"textStatus"` // of textModel, likewise
	LastError  string     `json:"lastError"`  // "" unless one of them fails
	LastOKAt   *time.Time `json:"lastOkAt"`   // null when model has not answered since the start
	CallsToday int64      `json:"callsToday"`
	DailyCalls int64      `json:"dailyCalls"`
}

func (a api) model(w http.ResponseWriter, r *http.Request) error {
	s, err := a.modelState(r.Context())
	if err != nil {
		return err
	}
	return ok(w, modelBody{
		Model: s.Model, TextModel: s.TextModel, Status: s.Status, TextStatus: s.TextStatus, LastError: s.LastError,
		LastOKAt: optional(s.LastOK), CallsToday: s.CallsToday, DailyCalls: s.DailyCalls,
	})
}

func (a api) modelState(ctx context.Context) (llm.State, error) {
	if a.Model == nil {
		return llm.State{Status: llm.StatusMissing, TextStatus: llm.StatusMissing}, nil
	}
	s, err := a.Model(ctx)
	if err != nil {
		return s, fmt.Errorf("read the model's state: %w", err)
	}
	return s, nil
}

// unratedReason says why signals go unrated, "" when they do not. Without the text model only texts are missing, which
// limits no detection.
func unratedReason(status string) string {
	switch status {
	case llm.StatusMissing:
		return "No model is set up, signals are not rated"
	case llm.StatusFailing:
		return "The model did not answer, signals are not rated"
	case llm.StatusBudget:
		return "The model's daily budget is used up"
	}
	return ""
}
