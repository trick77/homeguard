package dnsconf

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/trick77/homeguard/internal/filter"
)

func (f *fixture) hidden() []string {
	f.t.Helper()
	names, err := f.HiddenNames(f.t.Context())
	f.ok(err)
	return names
}

func TestHiddenNames(t *testing.T) {
	f := newFixture(t)
	same(t, f.hidden(), []string{})
	for _, name := range []string{"noise.example", " _dns-sd._udp.Lan. ", "a.example", "NOISE.example"} {
		f.ok(f.HideName(t.Context(), name))
	}
	same(t, f.hidden(), []string{"_dns-sd._udp.lan", "a.example", "noise.example"})
	for _, name := range []string{"", ".", "a b", "a..example", "*.example", "zürich.example"} {
		if err := f.HideName(t.Context(), name); !errors.Is(err, ErrInvalid) {
			t.Errorf("%q: got %v", name, err)
		}
	}
	if err := f.ShowName(t.Context(), "www.a.example"); !errors.Is(err, ErrNotFound) {
		t.Errorf("got %v, want ErrNotFound", err)
	}
	for _, name := range []string{"A.example.", "noise.example", "_dns-sd._udp.lan"} {
		f.ok(f.ShowName(t.Context(), name))
	}
	same(t, f.hidden(), []string{})
}

// Whatever a device asked for can be hidden, in the spelling the statistics have it in.
func TestHideName_asRecorded(t *testing.T) {
	f := newFixture(t)
	for _, labels := range []string{"My Printer", "a,b", "0/25", `quo"te`, "Büro", "tab\t"} {
		wire := append([]byte{byte(len(labels))}, labels...)
		asked, _, err := dns.UnpackDomainName(append(wire, "\x03lan\x00"...), 0)
		f.ok(err)
		name := filter.Normalize(asked)
		f.ok(f.HideName(t.Context(), name))
		same(t, f.hidden(), []string{name})
		f.ok(f.ShowName(t.Context(), name))
	}
}

func TestHideName_limit(t *testing.T) {
	f := newFixture(t)
	for i := range maxHidden {
		f.ok(f.HideName(t.Context(), fmt.Sprintf("n%d.example", i)))
	}
	f.ok(f.HideName(t.Context(), "n1.example"))
	if err := f.HideName(t.Context(), "more.example"); !errors.Is(err, ErrInvalid) {
		t.Errorf("got %v", err)
	}
}

func TestRestore_hiddenNames(t *testing.T) {
	from, to := newFixture(t), newFixture(t)
	from.ok(from.Start(t.Context()))
	to.ok(to.Start(t.Context()))
	from.ok(from.HideName(t.Context(), "noise.example"))
	from.ok(from.HideName(t.Context(), "a.example"))
	to.ok(to.HideName(t.Context(), "gone.example"))
	b := from.backup()
	to.restore(b)
	if got := to.backup(); !reflect.DeepEqual(got, b) {
		t.Errorf("backup = %+v, want %+v", got, b)
	}
	same(t, to.hidden(), []string{"a.example", "noise.example"})

	b.HiddenNames = []string{"a.example", "a b"}
	if _, err := CheckBackup(b); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "hidden name 2") {
		t.Errorf("got %v", err)
	}
	b.HiddenNames = nil // a file from before there were any
	to.restore(b)
	same(t, to.hidden(), []string{})
}
