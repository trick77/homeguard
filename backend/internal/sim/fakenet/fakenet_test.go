package fakenet

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/trick77/homeguard/internal/sim/world"
)

func newWorld(t *testing.T) *world.World {
	t.Helper()
	w, err := world.New(1, 10)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func query(name string, qtype uint16) *dns.Msg {
	return new(dns.Msg).SetQuestion(dns.Fqdn(name), qtype)
}

// address returns the only answer's address.
func address(t *testing.T, m *dns.Msg) netip.Addr {
	t.Helper()
	if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 1 {
		t.Fatalf("want one record, got %v", m)
	}
	if ttl := m.Answer[0].Header().Ttl; ttl != 60 {
		t.Errorf("TTL = %d, want 60", ttl)
	}
	var ip []byte
	switch rr := m.Answer[0].(type) {
	case *dns.A:
		ip = rr.A
	case *dns.AAAA:
		ip = rr.AAAA
	default:
		t.Fatalf("not an address: %v", rr)
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		t.Fatalf("bad address in %v", m)
	}
	return addr
}

// wantNegative checks for an empty answer with the SOA a cache needs.
func wantNegative(t *testing.T, m *dns.Msg, rcode int, owner string) {
	t.Helper()
	if m.Rcode != rcode || len(m.Answer) != 0 || len(m.Ns) != 1 {
		t.Fatalf("want an empty %s with one SOA, got %v", dns.RcodeToString[rcode], m)
	}
	soa, ok := m.Ns[0].(*dns.SOA)
	if !ok || soa.Hdr.Name != owner || soa.Hdr.Ttl != 60 || soa.Minttl != 60 ||
		soa.Ns != "ns.invalid." || soa.Mbox != "hostmaster.invalid." {
		t.Errorf("SOA = %v, want one of %s", m.Ns[0], owner)
	}
	if _, err := m.Pack(); err != nil {
		t.Errorf("the answer does not pack: %v", err)
	}
}

func TestAnswer_addresses(t *testing.T) {
	w := newWorld(t)
	name := w.Laptop().Names[0]
	for _, asked := range []string{name, strings.ToUpper(name)} {
		req := query(asked, dns.TypeA)
		m := Answer(w, req)
		if got := address(t, m); got != world.Addr4(name) {
			t.Errorf("A %s = %s, want %s", asked, got, world.Addr4(name))
		}
		if !m.Response || !m.Authoritative || !m.RecursionAvailable || m.Id != req.Id {
			t.Errorf("header = %v", m.MsgHdr)
		}
		if got := address(t, Answer(w, query(asked, dns.TypeAAAA))); got != world.Addr6(name) {
			t.Errorf("AAAA %s = %s, want %s", asked, got, world.Addr6(name))
		}
	}
}

func TestListenEncrypted(t *testing.T) {
	w := newWorld(t)
	u, trust, err := ListenEncrypted(w, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := u.Close(); err != nil {
			t.Error(err)
		}
	}()
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(trust) {
		t.Fatal("no certificate")
	}
	name := w.Laptop().Names[0]
	c := &dns.Client{Net: "tcp-tls", TLSConfig: &tls.Config{ServerName: "127.0.0.1", RootCAs: roots}, Timeout: 30 * time.Second}
	m, _, err := c.ExchangeContext(t.Context(), query(name, dns.TypeA), u.Addr())
	if err != nil {
		t.Fatal(err)
	}
	if got := address(t, m); got != world.Addr4(name) {
		t.Errorf("A = %s, want %s", got, world.Addr4(name))
	}
	c.TLSConfig = &tls.Config{ServerName: "127.0.0.1"}
	if _, _, err := c.ExchangeContext(t.Context(), query(name, dns.TypeA), u.Addr()); err == nil {
		t.Error("trusted without its certificate")
	}
}

func TestAnswer_rebind(t *testing.T) {
	w := newWorld(t)
	if got := address(t, Answer(w, query(world.Rebind, dns.TypeA))); got != world.Router4 {
		t.Errorf("A = %s, want the router's", got)
	}
	wantNegative(t, Answer(w, query(world.Rebind, dns.TypeAAAA)), dns.RcodeSuccess, "example.")
}

func TestAnswer_negative(t *testing.T) {
	w := newWorld(t)
	for _, qtype := range []uint16{dns.TypeMX, dns.TypeTXT, dns.TypePTR} {
		wantNegative(t, Answer(w, query(w.Laptop().Names[0], qtype)), dns.RcodeSuccess, "example.")
	}
	wantNegative(t, Answer(w, query(w.Scenarios.NXDomains[0], dns.TypeA)), dns.RcodeNameError, "example.")
	wantNegative(t, Answer(w, query(".", dns.TypeNS)), dns.RcodeNameError, ".")
}

func TestAnswer_local(t *testing.T) {
	w := newWorld(t)
	if w.Sensor().V6.IsValid() || !w.Laptop().V6.IsValid() || !w.Guest.V6.IsValid() {
		t.Fatal("want a sensor without IPv6, a laptop and a guest with it")
	}
	for _, d := range []*world.Device{w.Laptop(), w.Sensor(), w.Guest} {
		name := d.Name + ".lan"
		for _, asked := range []string{name, strings.ToUpper(name)} {
			if got := address(t, Answer(w, query(asked, dns.TypeA))); got != d.V4 {
				t.Errorf("A %s = %s, want %s", asked, got, d.V4)
			}
			m := Answer(w, query(asked, dns.TypeAAAA))
			if !d.V6.IsValid() {
				wantNegative(t, m, dns.RcodeSuccess, "lan.")
			} else if got := address(t, m); got != d.V6 {
				t.Errorf("AAAA %s = %s, want %s", asked, got, d.V6)
			}
		}
		for _, qtype := range []uint16{dns.TypeHTTPS, dns.TypeTXT, dns.TypePTR} {
			wantNegative(t, Answer(w, query(name, qtype)), dns.RcodeSuccess, "lan.")
		}
	}
	for _, name := range []string{"lan", "wpad.lan", "_dns-sd._udp.lan", "nobody.lan", "www." + w.Laptop().Name + ".lan"} {
		for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypePTR} {
			wantNegative(t, Answer(w, query(name, qtype)), dns.RcodeNameError, "lan.")
		}
	}
}

// reverse returns the PTR name of addr.
func reverse(t *testing.T, addr netip.Addr) string {
	t.Helper()
	name, err := dns.ReverseAddr(addr.String())
	if err != nil {
		t.Fatal(err)
	}
	return name
}

func TestAnswer_reverse(t *testing.T) {
	w := newWorld(t)
	for _, d := range []*world.Device{w.Laptop(), w.Sensor(), w.Guest} {
		m := Answer(w, query(reverse(t, d.V4), dns.TypePTR))
		if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 1 {
			t.Fatalf("%s: want one record, got %v", d.V4, m)
		}
		ptr, ok := m.Answer[0].(*dns.PTR)
		if !ok || ptr.Ptr != d.Name+".lan." || ptr.Hdr.Ttl != 60 {
			t.Errorf("%s: %v, want %s.lan.", d.V4, m.Answer[0], d.Name)
		}
	}
	apple := slices.IndexFunc(w.Devices, func(d *world.Device) bool { return d.Apple })
	if apple < 0 {
		t.Fatal("no device has temporary addresses")
	}
	for _, name := range []string{
		reverse(t, w.Devices[apple].V6), // a router knows no IPv6 address
		reverse(t, w.Devices[apple].Temp(0)),
		"1.2.0.192.in-addr.arpa", // no device
		"2." + strings.Repeat("0.", 31) + "ip6.arpa",
		"0.127.in-addr.arpa", // no whole address
		"1.0.ip6.arpa",
		"::1.in-addr.arpa", // no reverse name at all
		strings.Repeat("x.", 32) + "ip6.arpa",
		"in-addr.arpa",
	} {
		wantNegative(t, Answer(w, query(name, dns.TypePTR)), dns.RcodeNameError, "arpa.")
	}
}

func TestAnswer_refusals(t *testing.T) {
	w := newWorld(t)
	name := w.Laptop().Names[0]

	two := query(name, dns.TypeA)
	two.Question = append(two.Question, two.Question[0])
	chaos := query(name, dns.TypeA)
	chaos.Question[0].Qclass = dns.ClassCHAOS
	for _, c := range []struct {
		what  string
		req   *dns.Msg
		rcode int
	}{
		{"no question", new(dns.Msg), dns.RcodeFormatError},
		{"two questions", two, dns.RcodeFormatError},
		{"class CH", chaos, dns.RcodeRefused},
	} {
		if m := Answer(w, c.req); m.Rcode != c.rcode || len(m.Answer) != 0 {
			t.Errorf("%s: %v, want %s", c.what, m, dns.RcodeToString[c.rcode])
		}
	}
}

func TestAnswer_edns(t *testing.T) {
	w := newWorld(t)
	req := query(w.Laptop().Names[0], dns.TypeA)
	if opt := Answer(w, req).IsEdns0(); opt != nil {
		t.Errorf("OPT without being asked: %v", opt)
	}
	req.SetEdns0(4096, true)
	if opt := Answer(w, req).IsEdns0(); opt == nil || opt.UDPSize() != 1232 {
		t.Errorf("OPT = %v, want size 1232", opt)
	}
}

func TestListenUpstream(t *testing.T) {
	w := newWorld(t)
	u, err := ListenUpstream(w, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	name := w.Laptop().Names[0]
	for _, network := range []string{"udp", "tcp"} {
		c := &dns.Client{Net: network, Timeout: 30 * time.Second}
		m, _, err := c.ExchangeContext(t.Context(), query(name, dns.TypeA), u.Addr())
		if err != nil {
			t.Errorf("%s: %v", network, err)
			continue
		}
		if got := address(t, m); got != world.Addr4(name) {
			t.Errorf("%s: %s, want %s", network, got, world.Addr4(name))
		}
	}
	for range 2 {
		if err := u.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	}
}

func TestListenUpstream_badAddress(t *testing.T) {
	w := newWorld(t)
	if _, err := ListenUpstream(w, "nowhere"); err == nil {
		t.Error("an address without a port passed")
	}
	u, err := ListenUpstream(w, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ListenUpstream(w, u.Addr()); err == nil {
		t.Error("a taken port passed")
	}
	if err := u.Close(); err != nil {
		t.Error(err)
	}
}

func serve(h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
	return rec
}

func TestHandler_lists(t *testing.T) {
	w := newWorld(t)
	h := Handler(w, nil)
	for path, want := range map[string][]string{
		"/ads.txt": w.AdNames, "/threat.txt": w.ThreatNames,
		"/resolvers.txt": {world.ListedResolver}, "/engines.txt": {world.ListedEngine},
	} {
		rec := serve(h, http.MethodGet, path, "")
		if ct := rec.Header().Get("Content-Type"); rec.Code != http.StatusOK || !strings.HasPrefix(ct, "text/plain") {
			t.Errorf("%s: %d, %s", path, rec.Code, ct)
		}
		lines := strings.Split(strings.TrimSuffix(rec.Body.String(), "\n"), "\n")
		if !strings.HasPrefix(lines[0], "# ") {
			t.Errorf("%s starts with %q, want a comment", path, lines[0])
		}
		var names []string
		for _, line := range lines[1:] {
			name, ok := strings.CutPrefix(line, "0.0.0.0 ")
			if !ok {
				t.Errorf("%s: line %q", path, line)
			}
			names = append(names, name)
		}
		if !slices.Equal(names, want) {
			t.Errorf("%s = %v, want %v", path, names, want)
		}
	}
}

func TestHandler_addThreat(t *testing.T) {
	h := Handler(newWorld(t), nil)
	ads, threat := serve(h, http.MethodGet, "/ads.txt", ""), serve(h, http.MethodGet, "/threat.txt", "")
	var wg sync.WaitGroup
	for range 5 { // while it is served
		wg.Go(func() { serve(h, http.MethodGet, "/threat.txt", "") })
	}
	h.AddThreat("late.example")
	wg.Wait()
	if got, want := serve(h, http.MethodGet, "/threat.txt", "").Body.String(), threat.Body.String()+"||late.example^\n"; got != want {
		t.Errorf("threat list %q, want %q", got, want)
	}
	if got := serve(h, http.MethodGet, "/ads.txt", "").Body.String(); got != ads.Body.String() {
		t.Errorf("the ads list changed: %q", got)
	}
}

func TestHandler_notify(t *testing.T) {
	w := newWorld(t)
	var got []string
	h := Handler(w, func(message string) { got = append(got, message) })
	long := strings.Repeat("x", maxMessage)
	for _, body := range []string{" a threat\nwas blocked\n", long + "y"} {
		if rec := serve(h, http.MethodPost, "/notify", body); rec.Code != http.StatusNoContent {
			t.Errorf("status = %d, want 204", rec.Code)
		}
	}
	if !slices.Equal(got, []string{"a threat\nwas blocked", long}) {
		t.Errorf("got %d messages, not the two sent, the long one cut", len(got))
	}
	if rec := serve(Handler(w, nil), http.MethodPost, "/notify", "x"); rec.Code != http.StatusNoContent {
		t.Errorf("without a callback: %d, want 204", rec.Code)
	}
}

func TestHandler_rejects(t *testing.T) {
	h := Handler(newWorld(t), func(string) { t.Error("notified") })
	for _, c := range []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, "/", http.StatusNotFound},
		{http.MethodGet, "/other.txt", http.StatusNotFound},
		{http.MethodPost, "/ads.txt", http.StatusMethodNotAllowed},
		{http.MethodPut, "/threat.txt", http.StatusMethodNotAllowed},
		{http.MethodGet, "/notify", http.StatusMethodNotAllowed},
	} {
		if rec := serve(h, c.method, c.path, ""); rec.Code != c.want {
			t.Errorf("%s %s = %d, want %d", c.method, c.path, rec.Code, c.want)
		}
	}
}
