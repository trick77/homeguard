package dhcpseen

import (
	"encoding/binary"
	"slices"
	"testing"

	"golang.org/x/net/bpf"
)

var mac = []byte{2, 0, 0, 0, 0, 0x52}

// frame is a request with these options, in IPv4 with that many bytes of IP options.
func frame(ipOptions int, options ...byte) []byte {
	b := make([]byte, 240)
	b[0], b[1], b[2] = 1, 1, 6
	copy(b[28:], mac)
	binary.BigEndian.PutUint32(b[236:], 0x63825363)
	b = append(b, options...)
	ip := make([]byte, 20+ipOptions+8)
	ip[0], ip[9] = 0x40|byte((20+ipOptions)/4), 17
	binary.BigEndian.PutUint16(ip[20+ipOptions+2:], 67)
	return slices.Concat(make([]byte, 12), []byte{8, 0}, ip, b)
}

func options(kind byte) []byte {
	return slices.Concat([]byte{0, 53, 1, kind, 12, 3}, []byte("cam"), []byte{60, 8}, []byte("MSFT 5.0"),
		[]byte{55, 3, 1, 3, 252, 255, 12, 1, 'x'})
}

func TestParse(t *testing.T) {
	want := Request{"02:00:00:00:00:52", "cam", "MSFT 5.0", "1,3,252"}
	change := func(f func(b []byte)) []byte {
		b := frame(0, options(1)...)
		f(b[42:])
		return b
	}
	for _, tt := range []struct {
		name  string
		frame []byte
		ok    bool
	}{
		{"discover", frame(0, options(1)...), true},
		{"request, with IP options", frame(8, options(3)...), true},
		{"inform", frame(0, options(8)...), true},
		{"release", frame(0, options(7)...), false},
		{"an answer", change(func(b []byte) { b[0] = 2 }), false},
		{"no cookie", change(func(b []byte) { b[236] = 0 }), false},
		{"a group's MAC", change(func(b []byte) { b[28] = 1 }), false},
		{"tells nothing", frame(0, 53, 1, 1, 255), false},
		{"cut before the options", frame(0)[:200], false},
		{"empty", nil, false},
	} {
		r, ok := parse(tt.frame)
		if ok != tt.ok || ok && r != want {
			t.Errorf("%s: %+v, %v", tt.name, r, ok)
		}
	}
	// An option cut off is left out, those before it count.
	if r, ok := parse(frame(0, 53, 1, 1, 12, 3, 'c', 'a', 'm', 60, 9, 'x')); !ok || r.Hostname != "cam" || r.VendorClass != "" {
		t.Errorf("cut off: %+v, %v", r, ok)
	}
}

func FuzzParse(f *testing.F) {
	f.Add(frame(0, options(1)...))
	f.Add(frame(8, options(3)...)[:290])
	f.Fuzz(func(_ *testing.T, b []byte) {
		parse(b)
		for range frames(b) {
			continue
		}
	})
}

func TestFilter(t *testing.T) {
	vm, err := bpf.NewVM(filter)
	if err != nil {
		t.Fatal(err)
	}
	change := func(at int, to byte) []byte {
		b := frame(8, options(1)...)
		b[at] = to
		return b
	}
	for _, tt := range []struct {
		name  string
		frame []byte
		want  bool
	}{
		{"request", frame(0, options(1)...), true},
		{"with IP options", frame(8, options(1)...), true},
		{"IPv6", change(12, 0x86), false},
		{"TCP", change(14+9, 6), false},
		{"a later fragment", change(14+7, 1), false},
		{"another port", change(14+28+3, 68), false},
	} {
		if n, err := vm.Run(tt.frame); err != nil || (n > 0) != tt.want {
			t.Errorf("%s: %d, %v, want %v", tt.name, n, err, tt.want)
		}
	}
}

func TestFrames(t *testing.T) {
	packet := func(text string) []byte {
		b := make([]byte, 32) // as the kernel pads it
		binary.NativeEndian.PutUint32(b[16:], uint32(len(text)))
		binary.NativeEndian.PutUint16(b[24:], 32)
		return append(b, text...)
	}
	b := slices.Concat(packet("first"), make([]byte, 3), packet("second"))
	var got []string
	for f := range frames(b) {
		got = append(got, string(f))
	}
	if !slices.Equal(got, []string{"first", "second"}) {
		t.Errorf("frames = %q", got)
	}
	for f := range frames(b[:len(b)-1]) {
		if string(f) != "first" {
			t.Errorf("one cut off came through: %q", f)
		}
	}
}
