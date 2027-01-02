package identify

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/trick77/ship/kit/waittest"
)

func TestMain(m *testing.M) {
	stepTimeout = 20 * time.Second
	m.Run()
}

// serveTCP starts a device's TCP service.
func serveTCP(t *testing.T, serve func(net.Conn)) (port uint16) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := l.Accept()
			if err != nil {
				return // closed by the cleanup
			}
			serve(conn)
			_ = conn.Close()
		}
	}()
	t.Cleanup(func() {
		_ = l.Close()
		waittest.Done(t, "device returned", done)
	})
	return l.Addr().(*net.TCPAddr).AddrPort().Port()
}

// asks runs one probe and returns its claims.
func asks(t *testing.T, ask probe, port uint16) []Claim {
	t.Helper()
	r := run{}
	ask(&r, waittest.Context(t), loopback, port)
	return r.result().Claims
}

func TestBanner(t *testing.T) {
	for _, tt := range []struct{ name, sent, want string }{
		{"SSH", "SSH-2.0-OpenSSH_9.6 Ubuntu-3\r\nmore", "SSH-2.0-OpenSSH_9.6 Ubuntu-3"},
		{"Telnet", "\xff\xfd\x18\xff\xfa\x18\x01\xff\xf0\r\n\r\nrouter login: ", "router login:"},
		{"a negotiation cut off", "\xff\xfa\x18\x01", ""},
		{"nothing", "", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := asks(t, (*run).banner, serveTCP(t, func(c net.Conn) { _, _ = io.WriteString(c, tt.sent) }))
			var want []Claim
			if tt.want != "" {
				want = []Claim{{Source: SourceBanner, Model: tt.want}}
			}
			if !slices.Equal(got, want) {
				t.Errorf("claims = %+v, want %+v", got, want)
			}
		})
	}
}

func TestCertificate(t *testing.T) {
	secure := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(secure.Close)
	want := []Claim{{Source: SourceCert, Maker: "Acme Co"}}
	if got := asks(t, (*run).certificate, portOf(t, secure.URL)); !slices.Equal(got, want) {
		t.Errorf("claims = %+v, want %+v", got, want)
	}
	if got := asks(t, (*run).certificate, serveTCP(t, func(c net.Conn) { _, _ = io.WriteString(c, "no TLS") })); got != nil {
		t.Errorf("claims without TLS = %+v", got)
	}
}

func TestPages(t *testing.T) {
	for _, tt := range []struct {
		name string
		port uint16
		doc  string
		want Claim
	}{
		{
			"Hue", 80, `{"name":"Hue Bridge","bridgeid":"00","modelid":"BSB002"}`,
			Claim{SourcePage, "Hue Bridge", "Philips Hue", "BSB002"},
		},
		{"Shelly", 80, `{"name":null,"mac":"00","app":"Plus1PM"}`, Claim{SourcePage, "", "Shelly", "Plus1PM"}},
		{"old Shelly", 80, `{"type":"SHSW-25","mac":"00","auth":false}`, Claim{SourcePage, "", "Shelly", "SHSW-25"}},
		{
			"FRITZ!Box", 80, `<j:BoxInfo xmlns:j="x"><j:Name>FRITZ!Box 7590</j:Name><j:Serial>1</j:Serial></j:BoxInfo>`,
			Claim{SourcePage, "", "AVM", "FRITZ!Box 7590"},
		},
		{
			"Cast", 8008, `{"name":"Kitchen","device_info":{"manufacturer":"Google Inc.","model_name":"Google Nest Mini"}}`,
			Claim{SourcePage, "Kitchen", "Google Inc.", "Google Nest Mini"},
		},
		{"another device's page", 80, `{"name":"x"}`, Claim{}},
		{"no document", 80, `<html><p>hello`, Claim{}},
		{"empty", 80, ``, Claim{}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fields := flatten([]byte(tt.doc))
			var got Claim
			for _, p := range devicePages {
				if c, ok := p.read(fields); ok && p.port == tt.port {
					got = c
				}
			}
			if got != tt.want {
				t.Errorf("claim = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestFlatten_deep(t *testing.T) {
	for name, doc := range map[string]string{
		"XML":  strings.Repeat("<a>x", 50_000),
		"JSON": strings.Repeat(`{"b":"x","a":`, 5_000) + "1" + strings.Repeat("}", 5_000),
	} {
		if n := len(flatten([]byte(doc))); n > maxDepth {
			t.Errorf("%s: %d fields, want at most one per level", name, n)
		}
	}
}

func TestRTSP(t *testing.T) {
	serve := func(answer string) uint16 {
		return serveTCP(t, func(c net.Conn) {
			buf := make([]byte, 512)
			n, _ := c.Read(buf)
			if !strings.HasPrefix(string(buf[:n]), "OPTIONS rtsp://127.0.0.1:") {
				t.Errorf("question = %q", buf[:n])
			}
			_, _ = io.WriteString(c, answer)
		})
	}
	want := []Claim{{Source: SourceRTSP, Model: "Cam/1.0"}}
	if got := asks(t, (*run).rtsp, serve("RTSP/1.0 200 OK\r\nCSeq: 1\r\nServer: Cam/1.0\r\n\r\n")); !slices.Equal(got, want) {
		t.Errorf("claims = %+v, want %+v", got, want)
	}
	if got := asks(t, (*run).rtsp, serve("HTTP/1.1 400\r\nServer: web\r\n\r\n")); got != nil {
		t.Errorf("claims of another protocol = %+v", got)
	}
}

func TestIPP(t *testing.T) {
	attribute := func(name, value string) []byte {
		b := []byte{0x41}
		for _, s := range []string{name, value} {
			b = append(binary.BigEndian.AppendUint16(b, uint16(len(s))), s...)
		}
		return b
	}
	answer := slices.Concat([]byte{1, 1, 0, 0, 0, 0, 0, 1, 4}, attribute(ippModel, "HP LaserJet 4"),
		attribute("", "another value"), attribute(ippName, "Study"), []byte{3})
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		if r.Method != http.MethodPost || r.URL.Path != "/ipp/print" || !bytes.Contains(q, []byte(ippModel)) {
			t.Errorf("question = %s %s %q", r.Method, r.URL.Path, q)
		}
		_, _ = w.Write(answer)
	}))
	t.Cleanup(web.Close)
	want := []Claim{{Source: SourceIPP, Name: "Study", Model: "HP LaserJet 4"}}
	if got := asks(t, (*run).ipp, portOf(t, web.URL)); !slices.Equal(got, want) {
		t.Errorf("claims = %+v, want %+v", got, want)
	}
	for n := range answer {
		ippAttributes(answer[:n]) // cut off anywhere
	}
}

func TestSNMP(t *testing.T) {
	if int(snmpQuestion[1]) != len(snmpQuestion)-2 {
		t.Fatalf("the question says it has %d bytes, it has %d", snmpQuestion[1], len(snmpQuestion)-2)
	}
	// As the question, with the text in place of the null, and the lengths that go with it.
	answer := slices.Clone(snmpQuestion[:len(snmpQuestion)-2])
	answer = append(answer, 4, 6, 'S', 'w', 'i', 't', 'c', 'h')
	for _, at := range []int{1, 14, 28, 30} {
		answer[at] += 6
	}
	answer[13] = 0xa2
	r := run{ports: ports{snmp: listen(t, func([]byte) [][]byte { return [][]byte{answer} })}}
	r.snmp(waittest.Context(t), loopback)
	if got, want := r.result().Claims, []Claim{{Source: SourceSNMP, Model: "Switch"}}; !slices.Equal(got, want) {
		t.Errorf("claims = %+v, want %+v", got, want)
	}
	for n := range answer {
		if got := snmpDescription(answer[:n]); got != "" {
			t.Errorf("cut off after %d: %q", n, got)
		}
	}
	// The same with a length of more bytes than it needs.
	padded := append([]byte{0x30, 0x82, 0, answer[1]}, answer[2:]...)
	if got := snmpDescription(padded); got != "Switch" {
		t.Errorf("padded length: %q", got)
	}
	if got := snmpDescription(snmpQuestion); got != "" {
		t.Errorf("a null: %q", got)
	}
}

func TestParseWSD(t *testing.T) {
	const match = `<e:Envelope xmlns:e="a" xmlns:d="b"><e:Body><d:ProbeMatches><d:ProbeMatch><d:Types>wsdp:Device</d:Types>` +
		`<d:Scopes>%s</d:Scopes></d:ProbeMatch></d:ProbeMatches></e:Body></e:Envelope>`
	for scopes, want := range map[string]Claim{
		"onvif://www.onvif.org/name/My%20Cam onvif://www.onvif.org/hardware/X1": {SourceWSD, "My Cam", "", "X1"},
		"": {SourceWSD, "", "", "wsdp:Device"},
	} {
		if got := parseWSD([]byte(strings.Replace(match, "%s", scopes, 1))); got != want {
			t.Errorf("claim = %+v, want %+v", got, want)
		}
	}
	if got := parseWSD([]byte("\x00")); got != (Claim{Source: SourceWSD}) {
		t.Errorf("garbage = %+v", got)
	}
}

func TestExchange_lostPacket(t *testing.T) {
	var n atomic.Int32
	port := listen(t, func([]byte) [][]byte {
		if n.Add(1) == 1 {
			return nil
		}
		return [][]byte{[]byte("here")}
	})
	r := run{}
	if got := r.exchange(waittest.Context(t), loopback, port, []byte("?")); string(got) != "here" {
		t.Errorf("answer = %q after %d questions", got, n.Load())
	}
}

func TestCoAP(t *testing.T) {
	r := run{ports: ports{coap: listen(t, func(q []byte) [][]byte {
		return [][]byte{append([]byte{0x60, 0x45, q[2], q[3], 0xc0, 0xff}, "</lights>"...)}
	})}}
	r.coap(waittest.Context(t), loopback)
	if got, want := r.result().Claims, []Claim{{Source: SourceCoAP, Model: "</lights>"}}; !slices.Equal(got, want) {
		t.Errorf("claims = %+v, want %+v", got, want)
	}
}

func TestTPLink(t *testing.T) {
	r := run{ports: ports{
		kasa: listen(t, func(q []byte) [][]byte {
			if got := string(kasaCipher(q, true)); got != kasaQuestion {
				t.Errorf("question = %q", got)
			}
			return [][]byte{kasaCipher([]byte(`{"system":{"get_sysinfo":{"alias":"Lamp","model":"HS110(EU)"}}}`), false)}
		}),
		tapo: listen(t, func(q []byte) [][]byte {
			return [][]byte{append(slices.Clone(q), `{"result":{"device_model":"P110(EU)"}}`...)}
		}),
	}}
	r.kasa(waittest.Context(t), loopback)
	r.tapo(waittest.Context(t), loopback)
	want := []Claim{{SourceTPLink, "", tpLink, "P110(EU)"}, {SourceTPLink, "Lamp", tpLink, "HS110(EU)"}}
	if got := r.result().Claims; !slices.Equal(got, want) {
		t.Errorf("claims = %+v, want %+v", got, want)
	}
}

func ntlmChallenge(build uint16, computer string) []byte {
	b := make([]byte, 56)
	copy(b, "NTLMSSP\x00\x02")
	b[48] = 10
	binary.LittleEndian.PutUint16(b[50:], build)
	pair := func(id uint16, text string) {
		units := utf16.Encode([]rune(text))
		b = binary.LittleEndian.AppendUint16(b, id)
		b = binary.LittleEndian.AppendUint16(b, uint16(2*len(units)))
		for _, u := range units {
			b = binary.LittleEndian.AppendUint16(b, u)
		}
	}
	pair(2, "WORKGROUP")
	pair(1, computer)
	pair(0, "")
	binary.LittleEndian.PutUint16(b[40:], uint16(len(b)-56))
	binary.LittleEndian.PutUint32(b[44:], 56)
	return b
}

func TestSMB(t *testing.T) {
	port := serveTCP(t, func(c net.Conn) {
		for id, body := range [][]byte{make([]byte, 64), ntlmChallenge(22631, "DÜSENTRIEB")} {
			q, err := readSMB(c)
			if err != nil || !bytes.HasPrefix(q, []byte("\xfeSMB")) || int(q[12]) != id || int(q[24]) != id {
				t.Errorf("question %d = %q, %v", id, q, err)
				return
			}
			if id == 1 { // the login starts where the message says it does
				at, n := binary.LittleEndian.Uint16(q[64+12:]), binary.LittleEndian.Uint16(q[64+14:])
				if !bytes.Equal(q[at:at+n], ntlmQuestion) {
					t.Errorf("login = %q", q[at:at+n])
				}
			}
			_, _ = c.Write(smbPacket(uint16(id), uint64(id), body))
		}
	})
	want := []Claim{{Source: SourceSMB, Name: "DÜSENTRIEB", Model: "Windows 11 or Server"}}
	if got := asks(t, (*run).smb, port); !slices.Equal(got, want) {
		t.Errorf("claims = %+v, want %+v", got, want)
	}
	// Longer than any: nothing is read into memory.
	if _, err := readSMB(bytes.NewReader([]byte{0xff, 0xff, 0xff, 0xff})); err == nil {
		t.Error("an answer of 4 GiB was taken")
	}
}

func FuzzParsers(f *testing.F) {
	f.Add(ntlmChallenge(0, "nas"))
	f.Add(snmpQuestion)
	f.Add([]byte(`{"a":{"b":"c"}}`))
	f.Add([]byte("\xff\xfa\xff\xf0x"))
	f.Fuzz(func(_ *testing.T, b []byte) {
		parseNTLM(b)
		snmpDescription(b)
		flatten(b)
		greeting(b)
		ippAttributes(b)
		parseWSD(b)
		parseNetBIOS(b)
	})
}

// A printer prints whatever comes in at these.
func TestRealPorts_printersAreNotTalkedTo(t *testing.T) {
	seen := map[uint16]bool{}
	for _, p := range realPorts.tcp {
		if seen[p.Port.Port] {
			t.Errorf("port %d is there twice", p.Port.Port)
		}
		seen[p.Port.Port] = true
		if (p.Port.Port == 9100 || p.Port.Port == 515) && p.ask != nil {
			t.Errorf("something is sent to port %d", p.Port.Port)
		}
	}
	if !seen[9100] {
		t.Error("port 9100 is not tried")
	}
}

func TestMakeGuess(t *testing.T) {
	claim := func(source, maker, model, name string) Evidence {
		return Evidence{Claims: []Claim{{source, name, maker, model}}}
	}
	hints := func(said ...string) (e Evidence) {
		for _, h := range said {
			e.Hints = append(e.Hints, Hint{Hint: h})
		}
		return e
	}
	for _, tt := range []struct {
		name string
		e    Evidence
		want Guess
	}{
		{"nothing", Evidence{}, Guess{}},
		{"maker and model", claim(SourceUPnP, "TP-Link", "Deco X60", ""), Guess{"TP-Link Deco X60", "network", SourceUPnP}},
		{"maker in the model", claim(SourceUPnP, "Sonos", "Sonos One", ""), Guess{"Sonos One", "speaker", SourceUPnP}},
		{"a Tapo plug", claim(SourceTPLink, tpLink, "P110(EU)", ""), Guess{"TP-Link P110(EU)", "appliance", SourceTPLink}},
		{
			"a plug named after what hangs on it", claim(SourceTPLink, tpLink, "HS110(EU)", "iPhone charger"),
			Guess{"TP-Link HS110(EU)", "appliance", SourceTPLink},
		},
		{"Nest Wifi", claim(SourcePage, "Google Inc.", "Google Nest Wifi", ""), Guess{"Google Inc. Google Nest Wifi", "network", SourcePage}},
		{"Nest Cam", claim(SourceUPnP, "", "Nest Cam", ""), Guess{"Nest Cam", "camera", SourceUPnP}},
		{"Nest Mini", claim(SourceUPnP, "", "Google Nest Mini", ""), Guess{"Google Nest Mini", "speaker", SourceUPnP}},
		{"Fire TV", claim(SourceUPnP, "Amazon", "AFTMM", ""), Guess{"Fire TV", "tv", SourceUPnP}},
		{"no Fire TV", claim(SourceBanner, "", "Try again after 5 minutes", ""), Guess{}},
		{"a web page on LG's port", Evidence{Ports: []Port{{22, ""}, {3001, ""}}}, Guess{}},
		{
			"a Mac with a printer",
			Evidence{Claims: []Claim{
				{SourceBonjour, "HP @ den", "", "HP LaserJet 400"}, {SourceBonjour, "den", "", "MacBookPro18,1"},
				{SourceIPP, "HP", "", "HP LaserJet 400"},
			}},
			Guess{"MacBook", "computer", SourceBonjour},
		},
		{
			"a Linux computer with a printer",
			Evidence{Claims: []Claim{{SourceBonjour, "HP @ box", "", "HP LaserJet 400"}}, Ports: []Port{{445, ""}}},
			Guess{},
		},
		{
			"a printer that shares files",
			Evidence{Claims: []Claim{{SourceIPP, "", "", "HP LaserJet 400"}}, Ports: []Port{{445, ""}, {9100, ""}}},
			Guess{"HP LaserJet 400", "printer", SourceIPP},
		},
		{"a code", claim(SourceBonjour, "", "AppleTV14,1", "Den"), Guess{"Apple TV", "tv", SourceBonjour}},
		{"a model nobody knows", claim(SourceUPnP, "Acme", "Z9", ""), Guess{"Acme Z9", "", SourceUPnP}},
		{"software is no model", claim(SourceWeb, "", "nginx/1.25", ""), Guess{}},
		{"software that tells", claim(SourceWeb, "", "", "Synology NAS"), Guess{"", "server", SourceWeb}},
		{"Windows", claim(SourceSMB, "", "Windows 11 or Server", "X"), Guess{"Windows computer", "computer", SourceSMB}},
		{"the router's name", Evidence{Name: "deco-x60.home"}, Guess{"", "network", SourceName}},
		{"a German name", Evidence{Name: "drucker-keller.lan"}, Guess{"", "printer", SourceName}},
		{"a watch", Evidence{Name: "watch.home"}, Guess{"", "wearable", SourceName}},
		{"only the host's name", Evidence{Name: "x.tv.example"}, Guess{}},
		{"Alexandra", Evidence{Name: "alexandras-tornado"}, Guess{}},
		{"DHCP, Windows", Evidence{DHCP: &DHCP{VendorClass: "MSFT 5.0"}}, Guess{"Windows computer", "computer", SourceDHCP}},
		{"DHCP, options", Evidence{DHCP: &DHCP{Params: "1,121,3,6,15,119,252"}}, Guess{"Apple device", "", SourceDHCP}},
		{"printer", Evidence{Ports: []Port{{9100, ""}}}, Guess{"", "printer", SourcePorts}},
		{"a computer that shares one", Evidence{Ports: []Port{{9100, ""}, {445, ""}}}, Guess{}},
		{"the hint that tells most", hints("Apple", "Mac"), Guess{"Mac", "computer", SourceHints}},
		{"two platforms", hints("Apple", "Windows or Xbox"), Guess{}},
		{
			"a model with the kind from elsewhere",
			Evidence{Claims: []Claim{{SourceUPnP, "", "Acme", "Z9"}}, Ports: []Port{{554, ""}}},
			Guess{"Acme Z9", "camera", SourceUPnP},
		},
	} {
		if got := MakeGuess(tt.e); got != tt.want {
			t.Errorf("%s: %+v, want %+v", tt.name, got, tt.want)
		}
	}
	long := MakeGuess(claim(SourceUPnP, "", strings.Repeat("ü", 80), "")).Label
	if n := len([]rune(long)); n != maxLabelRunes {
		t.Errorf("a label of %d characters", n)
	}
}

func TestRules(t *testing.T) {
	for _, r := range rules() {
		if r.Kind == "" || r.pattern.MatchString("") {
			t.Errorf("bad rule %+v", r)
		}
	}
	if !reflect.DeepEqual(rules(), rules()) {
		t.Error("not the same twice")
	}
}
