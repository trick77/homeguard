package httpapi

import (
	"maps"
	"net/url"
	"slices"
	"strings"

	"github.com/trick77/homeguard/internal/store"
)

// sortKey is a column a table can be sorted by. Its SQL is the program's own, never text of a request.
type sortKey struct {
	expr string
	args []any
	desc bool // the first direction

	// lead goes before expr and does not turn with the direction, "" for none.
	lead     string
	leadArgs []any
}

// deviceSort goes by what the UI calls device d.
var deviceSort = sortKey{expr: `CASE WHEN d.name <> '' THEN ` + store.DeviceLabel + ` ELSE ` + deviceIP + ` END COLLATE NOCASE`}

// sortOrder turns the request's sort and dir into what follows ORDER BY, and its arguments. def is the key without a
// sort; latest puts equal rows in order and never turns.
func sortOrder(params url.Values, keys map[string]sortKey, def, latest string) (order string, args []any, err error) {
	name := params.Get("sort")
	if name == "" {
		name = def
	}
	key, known := keys[name]
	if !known {
		return "", nil, badRequest("sort is " + strings.Join(slices.Sorted(maps.Keys(keys)), ", "))
	}
	desc := key.desc
	switch params.Get("dir") {
	case "":
	case "asc":
		desc = false
	case "desc":
		desc = true
	default:
		return "", nil, badRequest("dir is asc or desc")
	}

	term := key.expr + " ASC"
	if desc {
		term = key.expr + " DESC"
	}
	if strings.HasPrefix(latest, term+",") { // already that order
		return latest, nil, nil
	}
	if key.lead != "" {
		term = key.lead + ", " + term
	}
	return term + ", " + latest, slices.Concat(key.leadArgs, key.args), nil
}
