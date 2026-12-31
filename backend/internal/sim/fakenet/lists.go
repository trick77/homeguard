package fakenet

import (
	"io"
	"net/http"
	"strings"
	"sync"

	"github.com/trick77/homeguard/internal/sim/world"
)

// maxMessage is how many bytes of a notification are read.
const maxMessage = 64 << 10

// Server is the HTTP server of the simulator. Safe for concurrent use.
type Server struct {
	http.Handler

	threat *list
}

// AddThreat puts a domain and everything below it on the threat list, from the next download on.
func (s *Server) AddThreat(domain string) { s.threat.add("||" + domain + "^") }

// Handler serves the lists of w in hosts format at GET /ads.txt, /threat.txt, /resolvers.txt and /engines.txt. It takes
// notifications at POST /notify and calls notified with the trimmed body, up to 64 KiB of it; a nil notified drops
// them.
func Handler(w *world.World, notified func(message string)) *Server {
	mux := http.NewServeMux()
	threat := newList("simulated threats", w.ThreatNames)
	mux.Handle("GET /ads.txt", newList("simulated ads", w.AdNames))
	mux.Handle("GET /threat.txt", threat)
	mux.Handle("GET /resolvers.txt", newList("simulated encrypted DNS", []string{world.ListedResolver}))
	mux.Handle("GET /engines.txt", newList("simulated search engines", []string{world.ListedEngine}))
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
	return &Server{Handler: mux, threat: threat}
}

// list is a block list that can grow while it is served.
type list struct {
	mu   sync.Mutex
	text string
}

// newList returns names in hosts format under a comment line with the title.
func newList(title string, names []string) *list {
	var b strings.Builder
	b.WriteString("# " + title + "\n")
	for _, name := range names {
		b.WriteString("0.0.0.0 " + name + "\n")
	}
	return &list{text: b.String()}
}

func (l *list) add(line string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.text += line + "\n"
}

// ServeHTTP implements http.Handler.
func (l *list) ServeHTTP(rw http.ResponseWriter, _ *http.Request) {
	l.mu.Lock()
	text := l.text
	l.mu.Unlock()
	rw.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(rw, text) // a client that is gone needs no list
}
