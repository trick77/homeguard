package httpapi

import (
	"errors"
	"net/url"
	"slices"
	"testing"
)

func TestSortOrder(t *testing.T) {
	const latest = "last DESC, id DESC"
	keys := map[string]sortKey{
		"last":  {expr: "last", desc: true},
		"count": {expr: "count", desc: true},
		"name":  {expr: "f(name, ?)", args: []any{2}, lead: "g(name, ?)", leadArgs: []any{1}},
	}
	for params, want := range map[string]struct {
		order string
		args  []any
		err   string
	}{
		"":                    {order: latest},
		"sort=&dir=":          {order: latest},
		"sort=last":           {order: latest},
		"dir=desc":            {order: latest},
		"dir=asc":             {order: "last ASC, " + latest},
		"sort=count":          {order: "count DESC, " + latest},
		"sort=count&dir=asc":  {order: "count ASC, " + latest},
		"sort=count&dir=desc": {order: "count DESC, " + latest},
		"sort=name":           {order: "g(name, ?), f(name, ?) ASC, " + latest, args: []any{1, 2}},
		"sort=name&dir=desc":  {order: "g(name, ?), f(name, ?) DESC, " + latest, args: []any{1, 2}},
		"sort=id":             {err: "sort is count, last, name"},
		"sort=Count":          {err: "sort is count, last, name"},
		"dir=up":              {err: "dir is asc or desc"},
		"sort=count&dir=ASC":  {err: "dir is asc or desc"},
	} {
		t.Run(params, func(t *testing.T) {
			values, err := url.ParseQuery(params)
			if err != nil {
				t.Fatal(err)
			}
			order, args, err := sortOrder(values, keys, "last", latest)
			if want.err != "" {
				if e, ok := errors.AsType[badRequest](err); !ok || string(e) != want.err {
					t.Errorf("error = %v, want %q", err, want.err)
				}
				return
			}
			if err != nil || order != want.order || !slices.Equal(args, want.args) {
				t.Errorf("order = %q, %v, %v, want %q, %v", order, args, err, want.order, want.args)
			}
		})
	}
}
