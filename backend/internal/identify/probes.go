package identify

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/xml"
	"errors"
	"html"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/miekg/dns"

	"github.com/trick77/homeguard/internal/mdnsname"
)

const (
	serviceTypes = "_services._dns-sd._udp.local."
	deviceInfo   = "_device-info._tcp.local."

	maxServices  = 16        // whose instances are asked for
	maxInstances = 8         // of a service, looked at for the device's own
	maxDocument  = 256 << 10 // of a page or a UPnP description
	maxRedirects = 3
)

// modelKeys are the TXT keys that name a model, the clearest first.
var modelKeys = []string{"ty", "md", "model", "rpmd", "am", "usb_mdl"}

// bonjour asks which services the device offers, and then what they say about it.
func (r *run) bonjour(ctx context.Context, ip netip.Addr) {
	at := netip.AddrPortFrom(ip, r.ports.bonjour)
	m, err := mdnsname.Ask(ctx, at, serviceTypes, dns.TypePTR)
	if err != nil {
		return
	}
	r.answered()
	var types []string
	for _, rr := range m.Answer {
		p, ok := rr.(*dns.PTR)
		if !ok || !strings.EqualFold(p.Hdr.Name, serviceTypes) {
			continue
		}
		if t := dns.CanonicalName(p.Ptr); serviceName(t) != "" && !slices.Contains(types, t) {
			types = append(types, t)
		}
	}
	types = types[:min(len(types), maxServices)]

	r.mu.Lock()
	for _, t := range types {
		r.out.Services = append(r.out.Services, serviceName(t))
	}
	r.mu.Unlock()
	host := r.host(ctx, at)
	var wg sync.WaitGroup
	for _, t := range types {
		wg.Go(func() { r.service(ctx, at, t, host) })
	}
	wg.Wait()
}

// host is the name the device has for itself, "" when it does not tell.
func (r *run) host(ctx context.Context, at netip.AddrPort) string {
	reverse, err := dns.ReverseAddr(at.Addr().String())
	if err != nil {
		return ""
	}
	m, err := mdnsname.Ask(ctx, at, reverse, dns.TypePTR)
	if err != nil {
		return ""
	}
	for _, rr := range m.Answer {
		if p, ok := rr.(*dns.PTR); ok && strings.EqualFold(p.Hdr.Name, reverse) {
			return p.Ptr
		}
	}
	return ""
}

// runsOn is the host an instance of a service runs on, "" for unknown.
func runsOn(ctx context.Context, at netip.AddrPort, instance string, sent []dns.RR) string {
	find := func(records []dns.RR) string {
		for _, rr := range records {
			if s, ok := rr.(*dns.SRV); ok && strings.EqualFold(s.Hdr.Name, instance) {
				return s.Target
			}
		}
		return ""
	}
	if host := find(sent); host != "" {
		return host
	}
	m, err := mdnsname.Ask(ctx, at, instance, dns.TypeSRV)
	if err != nil {
		return ""
	}
	return find(m.Answer)
}

// serviceName is "_airplay._tcp" of "_airplay._tcp.local.", "" for what is no service.
func serviceName(t string) string {
	labels := dns.SplitDomainName(t)
	if len(labels) != 3 || labels[2] != "local" || labels[1] != "_tcp" && labels[1] != "_udp" ||
		!strings.HasPrefix(labels[0], "_") {
		return ""
	}
	return mdnsname.Text(labels[0]) + "." + labels[1]
}

// service asks for the device's own instance of one service. Most devices send the TXT record along; the others, and the
// record with an Apple device's model, are asked for it.
//
// Not every instance is the device's: a Thread border router answers for the sensors and locks behind it, too. Theirs
// run on another host than the device's.
func (r *run) service(ctx context.Context, at netip.AddrPort, service, host string) {
	m, err := mdnsname.Ask(ctx, at, service, dns.TypePTR)
	if err != nil {
		return
	}
	sent := slices.Concat(m.Answer, m.Extra)
	for _, rr := range m.Answer[:min(len(m.Answer), maxInstances)] {
		p, ok := rr.(*dns.PTR)
		if !ok || !strings.EqualFold(p.Hdr.Name, service) {
			continue
		}
		labels := dns.SplitDomainName(p.Ptr)
		if len(labels) < 2 {
			continue
		}
		if on := runsOn(ctx, at, p.Ptr, sent); on != "" && host != "" && !strings.EqualFold(on, host) {
			continue
		}
		name := mdnsname.Text(labels[0])
		// "0123456789AB@Kitchen" is how AirPlay's audio names its instance.
		if _, after, found := strings.Cut(name, "@"); found && strings.HasPrefix(service, "_raop.") {
			name = after
		}
		model, telling := modelOf(sent, p.Ptr), tellsModel
		if model == "" {
			if txt, err := mdnsname.Ask(ctx, at, p.Ptr, dns.TypeTXT); err == nil {
				model = modelOf(txt.Answer, p.Ptr)
			}
		}
		if model == "" {
			telling = tellsName
			info := labels[0] + "." + deviceInfo
			if txt, err := mdnsname.Ask(ctx, at, info, dns.TypeTXT); err == nil {
				if model = modelOf(txt.Answer, info); model != "" {
					telling = tellsBoard
				}
			}
		}
		r.announced(telling, Claim{Source: SourceBonjour, Name: name, Model: model})
		return // one is enough
	}
}

// How much a service tells. An Apple TV has a dozen, most of them named by a random id: only the most telling ones count.
const (
	tellsName  = iota + 1
	tellsBoard // the model from the device's info record, an internal code on newer Apple devices
	tellsModel
)

// announced notes what a service says, unless another one told more.
func (r *run) announced(telling int, c Claim) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if telling > r.telling {
		r.telling = telling
		r.out.Claims = slices.DeleteFunc(r.out.Claims, func(c Claim) bool { return c.Source == SourceBonjour })
	}
	if telling == r.telling {
		r.add(c)
	}
}

// modelOf is the model in the TXT record of owner, "" for none.
func modelOf(records []dns.RR, owner string) string {
	found := map[string]string{}
	for _, rr := range records {
		t, ok := rr.(*dns.TXT)
		if !ok || !strings.EqualFold(t.Hdr.Name, owner) {
			continue
		}
		for _, s := range t.Txt {
			if key, value, ok := strings.Cut(s, "="); ok {
				found[strings.ToLower(key)] = mdnsname.Text(value)
			}
		}
	}
	for _, key := range modelKeys {
		if key == "md" && strings.Contains(owner, "._raop.") {
			continue // the kinds of metadata it takes, "0,1,2"
		}
		if found[key] != "" {
			return found[key]
		}
	}
	return ""
}

// upnp asks for the device's UPnP description and reads it.
func (r *run) upnp(ctx context.Context, ip netip.Addr) {
	location := r.search(ctx, ip)
	if location == "" {
		return
	}
	doc, err := fetch(ctx, ip, location)
	if err != nil || doc.status != http.StatusOK {
		return
	}
	var d struct {
		Device struct {
			Name   string `xml:"friendlyName"`
			Maker  string `xml:"manufacturer"`
			Model  string `xml:"modelName"`
			Number string `xml:"modelNumber"`
		} `xml:"device"`
	}
	decoder := xml.NewDecoder(bytes.NewReader(doc.body))
	decoder.CharsetReader = func(_ string, in io.Reader) (io.Reader, error) { return latin1(in) }
	// What it read before an error counts: the document may be cut off.
	_ = decoder.Decode(&d)
	model := mdnsname.Clean(d.Device.Model)
	if number := mdnsname.Clean(d.Device.Number); !strings.Contains(model, number) {
		model = strings.TrimSpace(model + " " + number)
	}
	r.claim(Claim{
		Source: SourceUPnP, Name: mdnsname.Clean(d.Device.Name), Maker: mdnsname.Clean(d.Device.Maker), Model: model,
	})
}

// latin1 reads any encoding that is not UTF-8 as ISO 8859-1: that is what devices declare, or something close to it.
func latin1(in io.Reader) (io.Reader, error) {
	b, err := io.ReadAll(in)
	if err != nil {
		return nil, err
	}
	runes := make([]rune, len(b))
	for i, c := range b {
		runes[i] = rune(c)
	}
	return strings.NewReader(string(runes)), nil
}

// search returns where the device keeps its UPnP description, "" for nowhere. Only on the device itself: an answer must
// not send homeguard elsewhere.
func (r *run) search(ctx context.Context, ip netip.Addr) string {
	// Not connected: the answer may come from any port.
	conn, err := net.ListenUDP("udp", nil)
	if err != nil {
		return ""
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	_ = conn.SetDeadline(time.Now().Add(stepTimeout))
	to := netip.AddrPortFrom(ip, r.ports.ssdp)
	for _, target := range []string{"upnp:rootdevice", "ssdp:all"} { // some know only one of them
		if _, err := conn.WriteToUDPAddrPort([]byte("M-SEARCH * HTTP/1.1\r\nHOST: "+to.String()+
			"\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: "+target+"\r\n\r\n"), to); err != nil {
			return ""
		}
	}
	buf := make([]byte, 4096)
	for {
		n, from, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return ""
		}
		if from.Addr().Unmap().WithZone("") != ip {
			continue
		}
		r.answered()
		resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(buf[:n])), nil)
		if err != nil {
			continue
		}
		_ = resp.Body.Close()
		u, err := url.Parse(resp.Header.Get("Location"))
		if err != nil || u.Scheme != "http" {
			continue
		}
		if host, err := netip.ParseAddr(u.Hostname()); err == nil && host.Unmap() == ip {
			return u.String()
		}
	}
}

var titlePattern = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

// web reads the title of the device's page and what serves it.
func (r *run) web(ctx context.Context, ip netip.Addr) { r.title(ctx, ip, "http", r.ports.web) }

func (r *run) title(ctx context.Context, ip netip.Addr, scheme string, port uint16) {
	doc, err := fetch(ctx, ip, scheme+"://"+netip.AddrPortFrom(ip, port).String()+"/")
	if err != nil {
		return
	}
	c := Claim{Source: SourceWeb, Model: mdnsname.Clean(doc.server)}
	// The title of any other answer is the error's, "401 Unauthorized".
	if m := titlePattern.FindSubmatch(doc.body); m != nil && doc.status == http.StatusOK {
		c.Name = mdnsname.Clean(strings.Join(strings.Fields(html.UnescapeString(string(m[1]))), " "))
	}
	r.claim(c)
}

// document is what a device's web server answered.
type document struct {
	status int
	server string // the header
	body   []byte // may be cut off
}

// fetch gets a document from the device at ip, whatever host the URL names. It follows redirects to that address only.
func fetch(ctx context.Context, ip netip.Addr, from string) (document, error) {
	return send(ctx, ip, http.MethodGet, from, "", nil)
}

// send is fetch with a body.
func send(ctx context.Context, ip netip.Addr, method, to, contentType string, body []byte) (document, error) {
	ctx, cancel := context.WithTimeout(ctx, stepTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, to, bytes.NewReader(body))
	if err != nil {
		return document{}, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	client := &http.Client{
		Transport: &http.Transport{
			DisableKeepAlives: true, MaxResponseHeaderBytes: 64 << 10,
			// Nobody signs a certificate for an address at home. Nothing secret is sent, and what comes is only shown.
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // see above
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				_, port, err := net.SplitHostPort(address)
				if err != nil {
					return nil, err
				}
				return new(net.Dialer).DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			},
		},
		CheckRedirect: func(next *http.Request, via []*http.Request) error {
			if to, err := netip.ParseAddr(next.URL.Hostname()); err != nil || to.Unmap() != ip || len(via) > maxRedirects {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return document{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	// What came before an error is still worth a look: small servers often close too early.
	read, _ := io.ReadAll(io.LimitReader(resp.Body, maxDocument))
	return document{status: resp.StatusCode, server: resp.Header.Get("Server"), body: read}, nil
}

// connect notes whether the device takes a connection on a port, and then asks what is behind it.
func (r *run) connect(ctx context.Context, ip netip.Addr, port tcpPort) {
	if r.slots != nil {
		select {
		case r.slots <- struct{}{}:
			defer func() { <-r.slots }()
		case <-ctx.Done():
			return
		}
	}
	d := net.Dialer{Timeout: stepTimeout}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(int(port.Port.Port))))
	if err != nil {
		if errors.Is(err, syscall.ECONNREFUSED) {
			r.answered() // it is there, only not on this port
		}
		return
	}
	_ = conn.Close()
	r.mu.Lock()
	r.out.Answered = true
	r.out.Ports = append(r.out.Ports, port.Port)
	r.mu.Unlock()
	for _, ask := range port.ask {
		ask(r, ctx, ip, port.Port.Port)
	}
}

// netbiosQuestion asks for the status of a node, RFC 1002 4.2.17: a header with one question for the name "*", padded
// with zeros and spelled in half bytes from 'A', type NBSTAT, class IN.
var netbiosQuestion = slices.Concat(
	[]byte{'h', 'g', 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 32},
	[]byte("CK"+strings.Repeat("A", 30)),
	[]byte{0, 0, 0x21, 0, 1},
)

// netbios asks for the name a Windows computer or a file server has, and its MAC.
func (r *run) netbios(ctx context.Context, ip netip.Addr) {
	d := net.Dialer{Timeout: stepTimeout}
	conn, err := d.DialContext(ctx, "udp", netip.AddrPortFrom(ip, r.ports.netbios).String())
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	_ = conn.SetDeadline(time.Now().Add(stepTimeout))
	if _, err := conn.Write(netbiosQuestion); err != nil {
		return
	}
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil {
		return
	}
	name, mac, ok := parseNetBIOS(buf[:n])
	if !ok {
		r.answered()
		return
	}
	r.claim(Claim{Source: SourceNetBIOS, Name: name})
	r.mu.Lock()
	defer r.mu.Unlock()
	r.out.MAC = mac
}

// parseNetBIOS reads the answer: a header, the name asked for, type, class, TTL and length, then the names with 15
// bytes, a suffix and flags each, then the MAC, all zero where there is none to tell.
func parseNetBIOS(b []byte) (name, mac string, ok bool) {
	const (
		head      = 12 + 34 + 10
		entry     = 18
		groupFlag = 0x80
	)
	if len(b) <= head || !bytes.Equal(b[:2], netbiosQuestion[:2]) || b[2]&0x80 == 0 {
		return "", "", false
	}
	count, rest := int(b[head]), b[head+1:]
	if len(rest) < count*entry {
		return "", "", false
	}
	for e := range slices.Chunk(rest[:count*entry], entry) {
		// Suffix 0 of a single node is the computer's name, that of a group is its domain.
		if e[15] == 0 && e[16]&groupFlag == 0 && name == "" {
			name = mdnsname.Clean(string(e[:15]))
		}
	}
	if hw := rest[count*entry:]; len(hw) >= 6 && [6]byte(hw) != [6]byte{} {
		mac = net.HardwareAddr(hw[:6]).String()
	}
	return name, mac, true
}
