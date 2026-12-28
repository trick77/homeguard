package httpapi

import (
	"net/http"
	"time"

	"github.com/trick77/homeguard/internal/backup"
)

// backup answers with the configuration as a file. Its name is not the product's: a rename would tear a series apart.
func (a api) backup(w http.ResponseWriter, r *http.Request) error {
	d, err := a.Backup.Export(r.Context())
	if err != nil {
		return err
	}
	w.Header().Set("Content-Disposition", `attachment; filename="backup-`+a.Now().Format(time.DateOnly)+`.json"`)
	return ok(w, d) // with no-store, like every answer: the lists' and the upstreams' URLs may hold keys
}

func (a api) restore(w http.ResponseWriter, r *http.Request) error {
	d, err := decodeUpTo[backup.Document](w, r, maxBackupBody)
	if err != nil {
		return err
	}
	report, err := a.Backup.Restore(r.Context(), d)
	if err != nil {
		return err
	}
	return ok(w, report)
}
