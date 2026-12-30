package httpapi

import (
	"net/http"

	"github.com/trick77/ship/kit/httpx"
)

func (a api) startRedirectCheck(w http.ResponseWriter, _ *http.Request) error {
	httpx.WriteJSON(w, http.StatusCreated, a.Redirect.Start())
	return nil
}

func (a api) redirectCheck(w http.ResponseWriter, r *http.Request) error {
	c, err := a.Redirect.Get(r.PathValue("id"))
	if err != nil {
		return err
	}
	return ok(w, c)
}
