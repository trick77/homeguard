package identify

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"

	"github.com/trick77/ship/kit/waittest"
)

var loopback = netip.MustParseAddr("127.0.0.1")

// listen starts a device's UDP service. reply gets every packet and returns the answers.
func listen(t *testing.T, reply func(packet []byte) [][]byte) (port uint16) {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 9000)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return // closed by the cleanup
			}
			for _, answer := range reply(buf[:n]) {
				_, _ = conn.WriteTo(answer, from)
			}
		}
	}()
	t.Cleanup(func() {
		_ = conn.Close()
		waittest.Done(t, "device returned", done)
	})
	return conn.LocalAddr().(*net.UDPAddr).AddrPort().Port()
}

// refusing is a UDP port nobody listens on: the kernel says so at once.
func refusing(t *testing.T) uint16 {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	return conn.LocalAddr().(*net.UDPAddr).AddrPort().Port()
}

// closedTCP is a TCP port nobody listens on.
func closedTCP(t *testing.T) uint16 {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	return l.Addr().(*net.TCPAddr).AddrPort().Port()
}

func portOf(t *testing.T, address string) uint16 {
	t.Helper()
	u, err := url.Parse(address)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	if err != nil {
		t.Fatal(err)
	}
	return uint16(port)
}

func rr(t *testing.T, s string) dns.RR {
	t.Helper()
	r, err := dns.NewRR(s)
	if err != nil {
		t.Fatal(err)
	}
	// Through the wire once: it spells a space in a name in another way than above.
	b, err := (&dns.Msg{Answer: []dns.RR{r}}).Pack()
	if err != nil {
		t.Fatal(err)
	}
	m := new(dns.Msg)
	if err := m.Unpack(b); err != nil {
		t.Fatal(err)
	}
	return m.Answer[0]
}

// bonjourDevice answers each question from records, by its name and type.
func bonjourDevice(t *testing.T, records ...dns.RR) uint16 {
	return listen(t, func(packet []byte) [][]byte {
		q := new(dns.Msg)
		if err := q.Unpack(packet); err != nil {
			t.Errorf("unpack the question: %v", err)
			return nil
		}
		m := new(dns.Msg).SetReply(q)
		for _, r := range records {
			if strings.EqualFold(r.Header().Name, q.Question[0].Name) && r.Header().Rrtype == q.Question[0].Qtype {
				m.Answer = append(m.Answer, r)
			}
		}
		out, err := m.Pack()
		if err != nil {
			t.Errorf("pack the answer: %v", err)
			return nil
		}
		return [][]byte{out}
	})
}

func TestBonjour(t *testing.T) {
	port := bonjourDevice(t,
		rr(t, `_services._dns-sd._udp.local. 10 IN PTR _airplay._tcp.local.`),
		rr(t, `_services._dns-sd._udp.local. 10 IN PTR _raop._tcp.local.`),
		rr(t, `_services._dns-sd._udp.local. 10 IN PTR _ipp._tcp.local.`),
		rr(t, `_services._dns-sd._udp.local. 10 IN PTR elsewhere.example.`),
		rr(t, `_airplay._tcp.local. 10 IN PTR Living\032Room._airplay._tcp.local.`),
		rr(t, `Living\032Room._airplay._tcp.local. 10 IN TXT "deviceid=1" "model=AppleTV14,1"`),
		rr(t, `_raop._tcp.local. 10 IN PTR 0123456789AB\@Living\032Room._raop._tcp.local.`),
		rr(t, `0123456789AB\@Living\032Room._raop._tcp.local. 10 IN TXT "md=0,1,2" "am=AppleTV14,1"`),
		// Less telling than the others: a random id, and the board's name.
		rr(t, `_services._dns-sd._udp.local. 10 IN PTR _trel._udp.local.`),
		rr(t, `_trel._udp.local. 10 IN PTR 724c34a9e8d54c27._trel._udp.local.`),
		rr(t, `_ipp._tcp.local. 10 IN PTR Printer._ipp._tcp.local.`),
		rr(t, `Printer._device-info._tcp.local. 10 IN TXT "model=J255AP"`),
	)
	r := run{ports: ports{bonjour: port}}
	r.bonjour(waittest.Context(t), loopback)
	got := r.result()
	want := Result{
		Answered: true, Services: []string{"_airplay._tcp", "_ipp._tcp", "_raop._tcp", "_trel._udp"},
		Claims: []Claim{{Source: SourceBonjour, Name: "Living Room", Model: "AppleTV14,1"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("result = %+v, want %+v", got, want)
	}
}

func TestAnnounced_theMostTelling(t *testing.T) {
	claim := func(name string) Claim { return Claim{Source: SourceBonjour, Name: name} }
	other := Claim{Source: SourceWeb, Name: "page"}
	r := run{}
	r.claim(other)
	for _, step := range []struct {
		telling int
		name    string
		want    []Claim
	}{
		{tellsName, "a", []Claim{claim("a"), other}},
		{tellsName, "b", []Claim{claim("a"), claim("b"), other}},
		{tellsModel, "c", []Claim{claim("c"), other}},
		{tellsBoard, "d", []Claim{claim("c"), other}},
		{tellsModel, "e", []Claim{claim("c"), claim("e"), other}},
	} {
		r.announced(step.telling, claim(step.name))
		if got := r.result().Claims; !slices.Equal(got, step.want) {
			t.Errorf("after %s: %+v, want %+v", step.name, got, step.want)
		}
	}
}

// A Thread border router answers for what is behind it.
func TestBonjour_notItsOwn(t *testing.T) {
	r := run{ports: ports{bonjour: bonjourDevice(t,
		rr(t, `1.0.0.127.in-addr.arpa. 10 IN PTR Speaker.local.`),
		rr(t, `_services._dns-sd._udp.local. 10 IN PTR _hap._tcp.local.`),
		rr(t, `_services._dns-sd._udp.local. 10 IN PTR _hap._udp.local.`),
		rr(t, `_hap._udp.local. 10 IN PTR Door._hap._udp.local.`),
		rr(t, `Door._hap._udp.local. 10 IN SRV 0 0 1 0123456789ABCDEF.local.`),
		rr(t, `Door._hap._udp.local. 10 IN TXT "md=Sensor"`),
		rr(t, `_hap._tcp.local. 10 IN PTR Window._hap._tcp.local.`),
		rr(t, `_hap._tcp.local. 10 IN PTR Own._hap._tcp.local.`),
		rr(t, `Window._hap._tcp.local. 10 IN SRV 0 0 1 FEDCBA9876543210.local.`),
		rr(t, `Window._hap._tcp.local. 10 IN TXT "md=Sensor"`),
		rr(t, `Own._hap._tcp.local. 10 IN SRV 0 0 1 speaker.local.`),
		rr(t, `Own._hap._tcp.local. 10 IN TXT "md=HomePod"`),
	)}}
	r.bonjour(waittest.Context(t), loopback)
	want := []Claim{{Source: SourceBonjour, Name: "Own", Model: "HomePod"}}
	if got := r.result().Claims; !slices.Equal(got, want) {
		t.Errorf("claims = %+v, want %+v", got, want)
	}
}

func TestWeb(t *testing.T) {
	page := func(w http.ResponseWriter, status int, title string) {
		w.Header().Set("Server", "tiny")
		w.WriteHeader(status)
		_, _ = w.Write([]byte("<title>" + title + "</title>"))
	}
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { page(w, 200, "NAS") }))
	t.Cleanup(secure.Close)
	tests := []struct {
		name  string
		serve http.HandlerFunc
		want  string
	}{
		{"to its encrypted page", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, secure.URL, http.StatusMovedPermanently)
		}, "NAS"},
		{"to another host", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", "http://192.0.2.1/")
			page(w, http.StatusFound, "302 Found")
		}, ""},
		{"needs a login", func(w http.ResponseWriter, _ *http.Request) { page(w, 401, "401 Unauthorized") }, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			web := httptest.NewServer(tt.serve)
			t.Cleanup(web.Close)
			r := run{ports: ports{web: portOf(t, web.URL)}}
			r.web(waittest.Context(t), loopback)
			want := []Claim{{Source: SourceWeb, Name: tt.want, Model: "tiny"}}
			if got := r.result().Claims; !slices.Equal(got, want) {
				t.Errorf("claims = %+v, want %+v", got, want)
			}
		})
	}
}

func TestBonjour_infoRecord(t *testing.T) {
	r := run{ports: ports{bonjour: bonjourDevice(t,
		rr(t, `_services._dns-sd._udp.local. 10 IN PTR _smb._tcp.local.`),
		rr(t, `_smb._tcp.local. 10 IN PTR Laptop._smb._tcp.local.`),
		rr(t, `Laptop._device-info._tcp.local. 10 IN TXT "model=MacBook\007Pro18,3"`),
	)}}
	r.bonjour(waittest.Context(t), loopback)
	want := []Claim{{Source: SourceBonjour, Name: "Laptop", Model: "MacBookPro18,3"}}
	if got := r.result().Claims; !slices.Equal(got, want) {
		t.Errorf("claims = %+v, want %+v", got, want)
	}
}

func location(to string) []byte {
	return []byte("HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\nLOCATION: " + to + "\r\n\r\n")
}

func TestUPnP(t *testing.T) {
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/d.xml" {
			to := map[string]string{"/moved": "/d.xml", "/away": "http://localhost:" + r.URL.Query().Get("port") + "/d.xml"}
			if at := to[r.URL.Path]; at != "" {
				http.Redirect(w, r, at, http.StatusFound)
				return
			}
			_, _ = w.Write([]byte("<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><root><device>" +
				"<friendlyName>K\xfcche</friendlyName><modelName>X</modelName><serviceList><serv"))
			return
		}
		_, _ = w.Write([]byte(`<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><device>
			<friendlyName>TV &amp; more</friendlyName><manufacturer>Maker</manufacturer>
			<modelName>X</modelName><modelNumber>55</modelNumber></device></root>`))
	}))
	t.Cleanup(web.Close)
	port := strconv.Itoa(int(portOf(t, web.URL)))

	tv := []Claim{{Source: SourceUPnP, Name: "TV & more", Maker: "Maker", Model: "X 55"}}
	tests := []struct {
		name    string
		answers [][]byte
		want    []Claim
	}{
		{"its own", [][]byte{location(web.URL + "/d.xml")}, tv},
		{"garbage first", [][]byte{[]byte("\x00\x01"), location(web.URL + "/d.xml")}, tv},
		// All of these lead to the same server: only the check keeps them from being fetched.
		{"another host first", [][]byte{
			location("http://127.0.0.2:" + port + "/d.xml"), location("http://localhost:" + port + "/d.xml"),
			location("file:///d.xml"), location(web.URL + "/d.xml"),
		}, tv},
		{"moved on the device", [][]byte{location(web.URL + "/moved")}, tv},
		{"moved elsewhere", [][]byte{location(web.URL + "/away?port=" + port)}, nil},
		{"Latin-1 and cut off", [][]byte{location(web.URL + "/old.xml")}, []Claim{{Source: SourceUPnP, Name: "Küche", Model: "X"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := run{ports: ports{ssdp: listen(t, func(packet []byte) [][]byte {
				if !strings.HasPrefix(string(packet), "M-SEARCH * HTTP/1.1\r\n") {
					t.Errorf("question = %q", packet)
				}
				return tt.answers
			})}}
			r.upnp(waittest.Context(t), loopback)
			if got := r.result(); !got.Answered || !slices.Equal(got.Claims, tt.want) {
				t.Errorf("result = %+v, want %+v", got, tt.want)
			}
		})
	}
}

// A location elsewhere is skipped, so search goes on to wait: the cancel ends it once the device has answered.
func TestSearch_neverElsewhere(t *testing.T) {
	ctx, cancel := context.WithCancel(waittest.Context(t))
	defer cancel()
	r := run{ports: ports{ssdp: listen(t, func([]byte) [][]byte {
		return [][]byte{location("http://192.0.2.1/d.xml")}
	})}}
	found := make(chan string, 1)
	go func() { found <- r.search(ctx, loopback) }()
	waittest.For(t, "the answer", func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		return r.out.Answered
	})
	cancel()
	if got := waittest.Recv(t, "search returned", found); got != "" {
		t.Errorf("search = %q, want nothing", got)
	}
}

func netbiosAnswer(names ...string) []byte {
	b := slices.Concat([]byte{'h', 'g', 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0}, make([]byte, 34+10), []byte{byte(len(names))})
	for _, n := range names {
		b = append(b, n...)
	}
	return b
}

func TestParseNetBIOS(t *testing.T) {
	group := "WORKGROUP      \x00\x84\x00"
	server := "NAS            \x20\x04\x00"
	host := "NAS            \x00\x04\x00"
	mac := []byte{0, 0, 0x0c, 1, 2, 3}
	tests := []struct {
		name          string
		answer        []byte
		wantName, mac string
		ok            bool
	}{
		{"name and MAC", append(netbiosAnswer(group, server, host), mac...), "NAS", "00:00:0c:01:02:03", true},
		{"no MAC to tell", append(netbiosAnswer(host), make([]byte, 6)...), "NAS", "", true},
		{"cut before the MAC", netbiosAnswer(host), "NAS", "", true},
		{"cut in the names", netbiosAnswer(group, host)[:70], "", "", false},
		{"only a header", netbiosAnswer()[:12], "", "", false},
		{"a question", append([]byte{'h', 'g', 0, 0}, make([]byte, 80)...), "", "", false},
		{"empty", nil, "", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			name, mac, ok := parseNetBIOS(tt.answer)
			if name != tt.wantName || mac != tt.mac || ok != tt.ok {
				t.Errorf("= %q, %q, %v, want %q, %q, %v", name, mac, ok, tt.wantName, tt.mac, tt.ok)
			}
		})
	}
}

func TestIdentify(t *testing.T) {
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "tiny/1.0")
		_, _ = w.Write([]byte("<html><TITLE>\n Garden &amp;\n camera </TITLE>"))
	}))
	t.Cleanup(web.Close)
	page := Port{portOf(t, web.URL), "Web page"}
	p := New()
	var asked atomic.Int32
	p.targets = func(ips []netip.Addr) ([]netip.Addr, error) { return ips, nil }
	p.ports = ports{
		bonjour: refusing(t), web: page.Port, tcp: []tcpPort{{Port: page}, {Port: Port{closedTCP(t), "nothing"}}},
		ssdp: listen(t, func([]byte) [][]byte { return [][]byte{location(web.URL)} }), // no description there
		netbios: listen(t, func(q []byte) [][]byte {
			asked.Add(1)
			if !slices.Equal(q, netbiosQuestion) || len(q) != 50 {
				t.Errorf("question = %q", q)
			}
			return [][]byte{append(netbiosAnswer("CAM            \x00\x04\x00"), 0, 0, 0x0c, 1, 2, 3)}
		}),
	}
	got, err := p.Identify(waittest.Context(t), 1, []netip.Addr{loopback})
	if err != nil {
		t.Fatal(err)
	}
	want := Result{
		Asked: []netip.Addr{loopback}, Answered: true, MAC: "00:00:0c:01:02:03", Ports: []Port{page},
		Claims: []Claim{
			{Source: SourceNetBIOS, Name: "CAM"},
			{Source: SourceWeb, Name: "Garden & camera", Model: "tiny/1.0"},
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("result = %+v, want %+v", got, want)
	}
	if n := asked.Load(); n != 1 {
		t.Fatalf("NetBIOS was asked %d times, want once", n)
	}

	// The same device, had it no address in a network of this host: nothing is sent.
	p.targets = inNetwork
	got, err = p.Identify(waittest.Context(t), 1, []netip.Addr{loopback, netip.MustParseAddr("2001:db8::5")})
	if err != nil || !reflect.DeepEqual(got, Result{}) || asked.Load() != 1 {
		t.Errorf("unreachable: %+v, %v, asked %d times, want nothing", got, err, asked.Load())
	}
}

func TestConnect_refusedIsAnAnswer(t *testing.T) {
	r := run{}
	r.connect(waittest.Context(t), loopback, tcpPort{Port: Port{closedTCP(t), "nothing"}})
	if got := r.result(); !got.Answered || len(got.Ports) != 0 {
		t.Errorf("result = %+v", got)
	}
}

func TestIdentify_oneRunPerDevice(t *testing.T) {
	p := New()
	entered, leave := make(chan struct{}), make(chan struct{})
	p.targets = func([]netip.Addr) ([]netip.Addr, error) {
		entered <- struct{}{}
		<-leave
		return nil, nil
	}
	errs := make(chan error, 2)
	run := func(id int64) {
		_, err := p.Identify(context.Background(), id, nil)
		errs <- err
	}
	go run(1)
	waittest.Recv(t, "first run", entered)
	if _, err := p.Identify(waittest.Context(t), 1, nil); !errors.Is(err, ErrRunning) {
		t.Fatalf("second run = %v, want ErrRunning", err)
	}
	// The refused one must not have let go of the first one's place.
	if _, err := p.Identify(waittest.Context(t), 1, nil); !errors.Is(err, ErrRunning) {
		t.Fatalf("third run = %v, want ErrRunning", err)
	}
	go run(2)
	waittest.Recv(t, "run of another device", entered)
	close(leave)
	for range 2 {
		if err := waittest.Recv(t, "run ended", errs); err != nil {
			t.Error(err)
		}
	}
	go func() { <-entered }()
	if _, err := p.Identify(waittest.Context(t), 1, nil); err != nil {
		t.Errorf("run after the first = %v", err)
	}
}

func TestTargets(t *testing.T) {
	n := network{
		prefixes: []netip.Prefix{
			netip.MustParsePrefix("192.168.1.1/24"), netip.MustParsePrefix("fd77::1/64"), netip.MustParsePrefix("127.0.0.1/8"),
			netip.MustParsePrefix("fe80::1/64"),
		},
		neighbours: map[netip.Addr]bool{netip.MustParseAddr("2001:db8::7"): true},
	}
	tests := []struct {
		name string
		ips  []string
		want []string
	}{
		{"one of each, the first", []string{"fd77::5", "192.168.1.5", "fd77::6", "192.168.1.6"}, []string{"192.168.1.5", "fd77::5"}},
		{"mapped", []string{"::ffff:192.168.1.5"}, []string{"192.168.1.5"}},
		{"IPv6 in no network of this host", []string{"fd08:492d::5", "2001:db8::5"}, nil},
		{"the next one is in one", []string{"fd08:492d::5", "fd77::5"}, []string{"fd77::5"}},
		{"a neighbour", []string{"2001:db8::7"}, []string{"2001:db8::7"}},
		{"behind another router", []string{"10.0.0.5"}, []string{"10.0.0.5"}},
		{"public", []string{"192.0.2.5"}, nil},
		{"this host", []string{"192.168.1.1", "fd77::1"}, nil},
		{"no device", []string{"127.0.0.5", "fe80::5", "224.0.0.251", "ff02::fb", "0.0.0.0", "::", "::1"}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var ips []netip.Addr
			for _, s := range tt.ips {
				ips = append(ips, netip.MustParseAddr(s))
			}
			var got []string
			for _, ip := range n.targets(ips) {
				got = append(got, ip.String())
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("targets = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestReadNetwork(t *testing.T) {
	n, err := readNetwork()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(n.prefixes, func(p netip.Prefix) bool { return p.Contains(loopback) }) {
		t.Errorf("prefixes = %v, want the loopback one among them", n.prefixes)
	}
}

func TestHints(t *testing.T) {
	seen := map[string]bool{}
	for _, h := range Hints() {
		if h.Hint == "" || h.Name != strings.ToLower(strings.Trim(h.Name, ". ")) || !strings.Contains(h.Name, ".") || seen[h.Name] {
			t.Errorf("bad hint %+v", h)
		}
		seen[h.Name] = true
	}
	if len(seen) == 0 {
		t.Error("no hints")
	}
}
