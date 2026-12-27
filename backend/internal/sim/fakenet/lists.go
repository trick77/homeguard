package fakenet

import (
	"io"
	"net/http"
	"strings"

	"github.com/trick77/homeguard/internal/sim/world"
)

// maxMessage is how many bytes of a notification are read.
const maxMessage = 64 << 10

// Handler serves the block lists of w in hosts format at GET /ads.txt and GET /threat.txt. It takes notifications at
// POST /notify and calls notified with the trimmed body, up to 64 KiB of it; a nil notified drops them.
func Handler(w *world.World, notified func(message string)) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /ads.txt", serveList("simulated ads", w.AdNames))
	mux.HandleFunc("GET /threat.txt", serveList("simulated threats", w.ThreatNames))
	mux.HandleFunc("POST /notify", func(rw http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, maxMessage))
		if err != nil {
			http.Error(rw, "cannot read the body", http.StatusBadRequest)
			return
		}
		if notified != nil {
			notified(strings.TrimSpace(string(body)))
		}
		rw.WriteHeader(http.StatusNoContent)
	})
	return mux
}

// serveList answers with names in hosts format under a comment line with the title.
func serveList(title string, names []string) http.HandlerFunc {
	var b strings.Builder
	b.WriteString("# " + title + "\n")
	for _, name := range names {
		b.WriteString("0.0.0.0 " + name + "\n")
	}
	list := b.String()
	return func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(rw, list) // a client that is gone needs no list
	}
}
