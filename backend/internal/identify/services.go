package identify

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/trick77/homeguard/internal/mdnsname"
)

// maxAnswer is of a service that is no web server.
const maxAnswer = 16 << 10

// dial connects to the device. Whatever is done with the connection ends with stepTimeout, or with ctx.
func dial(ctx context.Context, network string, ip netip.Addr, port uint16) (conn net.Conn, done func(), err error) {
	d := net.Dialer{Timeout: stepTimeout}
	conn, err = d.DialContext(ctx, network, netip.AddrPortFrom(ip, port).String())
	if err != nil {
		return nil, nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(stepTimeout))
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	return conn, func() { stop(); _ = conn.Close() }, nil
}

// exchange sends one packet by UDP and returns the first answer, nil for none. The socket is connected: only the device
// itself can answer.
func (r *run) exchange(ctx context.Context, ip netip.Addr, port uint16, question []byte) []byte {
	conn, done, err := dial(ctx, "udp", ip, port)
	if err != nil {
		return nil
	}
	defer done()
	buf := make([]byte, maxAnswer)
	for _, wait := range []time.Duration{askAgain, stepTimeout - askAgain} {
		if _, err := conn.Write(question); err != nil {
			return nil
		}
		_ = conn.SetReadDeadline(time.Now().Add(wait))
		n, err := conn.Read(buf)
		if err == nil {
			r.answered()
			return buf[:n]
		}
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			return nil // refused, or ctx ended
		}
	}
	return nil
}

// banner reads what a service greets with.
func (r *run) banner(ctx context.Context, ip netip.Addr, port uint16) {
	conn, done, err := dial(ctx, "tcp", ip, port)
	if err != nil {
		return
	}
	defer done()
	buf := make([]byte, 512)
	n, _ := conn.Read(buf)
	r.claim(Claim{Source: SourceBanner, Model: greeting(buf[:n])})
}

// greeting is the first line with something to read in it, without Telnet's negotiation.
func greeting(b []byte) string {
	const telnetCommand, subnegotiation, subnegotiationEnd = 0xff, 0xfa, 0xf0
	var text []byte
	for i := 0; i < len(b); i++ {
		if b[i] != telnetCommand {
			text = append(text, b[i])
			continue
		}
		if i+1 < len(b) && b[i+1] == subnegotiation {
			end := bytes.Index(b[i:], []byte{telnetCommand, subnegotiationEnd})
			if end < 0 {
				break
			}
			i += end + 1
			continue
		}
		i += 2 // the command and its option
	}
	for line := range strings.Lines(string(text)) {
		if line = mdnsname.Clean(line); line != "" {
			return line
		}
	}
	return ""
}

// certificate reads whom the device's certificate is for. Nobody checks it: it is a claim like any other.
func (r *run) certificate(ctx context.Context, ip netip.Addr, port uint16) {
	conn, done, err := dial(ctx, "tcp", ip, port)
	if err != nil {
		return
	}
	defer done()
	client := tls.Client(conn, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // see above, nothing is sent
	if err := client.HandshakeContext(ctx); err != nil {
		return
	}
	certs := client.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return
	}
	c := Claim{Source: SourceCert, Name: mdnsname.Clean(certs[0].Subject.CommonName)}
	if len(certs[0].Subject.Organization) > 0 {
		c.Maker = mdnsname.Clean(certs[0].Subject.Organization[0])
	}
	r.claim(c)
}

// page is one that only a certain make of device has. Its keys are paths in the document, see flatten.
type page struct {
	port               uint16 // the well-known one
	path               string
	needs              []string // keys, else it is another device's page
	by                 string   // the maker, when the page does not say
	name, maker, model string
}

var devicePages = []page{
	{80, "/api/0/config", []string{"bridgeid"}, "Philips Hue", "name", "", "modelid"},
	{80, "/shelly", []string{"app", "mac"}, "Shelly", "name", "", "app"},
	{80, "/shelly", []string{"type", "mac", "auth"}, "Shelly", "", "", "type"},
	{80, "/jason_boxinfo.xml", []string{"BoxInfo.Name", "BoxInfo.Serial"}, "AVM", "", "", "BoxInfo.Name"},
	{
		1400, "/xml/device_description.xml", []string{"root.device.modelName"}, "Sonos",
		"root.device.roomName", "", "root.device.modelName",
	},
	{8001, "/api/v2/", []string{"device.modelName"}, "Samsung", "device.name", "", "device.modelName"},
	{
		8008, "/setup/eureka_info?params=name,device_info", []string{"device_info.model_name"}, "",
		"name", "device_info.manufacturer", "device_info.model_name",
	},
	{
		8060, "/", []string{"root.device.modelName"}, "Roku",
		"root.device.friendlyName", "root.device.manufacturer", "root.device.modelName",
	},
}

// pages asks for those the device may have at this port.
func (r *run) pages(ctx context.Context, ip netip.Addr, port uint16) {
	docs := map[string]map[string]string{}
	for _, p := range devicePages {
		if p.port != port {
			continue
		}
		fields, asked := docs[p.path]
		if !asked {
			fields = fetchFields(ctx, ip, port, p.path)
			docs[p.path] = fields
		}
		if c, ok := p.read(fields); ok {
			r.claim(c)
		}
	}
}

func fetchFields(ctx context.Context, ip netip.Addr, port uint16, path string) map[string]string {
	doc, err := fetch(ctx, ip, "http://"+netip.AddrPortFrom(ip, port).String()+path)
	if err != nil || doc.status != http.StatusOK {
		return nil
	}
	return flatten(doc.body)
}

func (p page) read(fields map[string]string) (Claim, bool) {
	for _, key := range p.needs {
		if _, ok := fields[key]; !ok {
			return Claim{}, false
		}
	}
	c := Claim{Source: SourcePage, Name: fields[p.name], Maker: fields[p.maker], Model: fields[p.model]}
	if c.Maker == "" {
		c.Maker = p.by
	}
	return c, true
}

// maxDepth of a document: a path is as long as it is deep, and a device could send one that is nothing but deep.
const maxDepth = 16

// flatten returns the texts of a JSON or XML document by their path, "device.name". Of several with one path the first.
func flatten(doc []byte) map[string]string {
	out := map[string]string{}
	add := func(path, text string) {
		if _, had := out[path]; !had {
			out[path] = mdnsname.Clean(text)
		}
	}
	var v map[string]any
	if json.Unmarshal(doc, &v) == nil {
		var walk func(prefix string, v map[string]any, depth int)
		walk = func(prefix string, v map[string]any, depth int) {
			for key, value := range v {
				switch value := value.(type) {
				case map[string]any:
					if depth < maxDepth {
						walk(prefix+key+".", value, depth+1)
					}
				case string:
					add(prefix+key, value)
				default:
					add(prefix+key, "")
				}
			}
		}
		walk("", v, 1)
		return out
	}
	d := xml.NewDecoder(bytes.NewReader(doc))
	d.CharsetReader = func(_ string, in io.Reader) (io.Reader, error) { return latin1(in) }
	var (
		path []string
		text strings.Builder
	)
	for {
		token, err := d.Token()
		if err != nil {
			return out // what came before it counts
		}
		switch t := token.(type) {
		case xml.StartElement:
			if path = append(path, t.Name.Local); len(path) > maxDepth {
				return out
			}
			text.Reset()
		case xml.CharData:
			text.Write(t)
		case xml.EndElement:
			if s := strings.TrimSpace(text.String()); s != "" {
				add(strings.Join(path, "."), s)
			}
			text.Reset()
			path = path[:len(path)-1] // the decoder has matched it with its start
		}
	}
}

// rtsp asks a camera what serves its stream. It starts none.
func (r *run) rtsp(ctx context.Context, ip netip.Addr, port uint16) {
	conn, done, err := dial(ctx, "tcp", ip, port)
	if err != nil {
		return
	}
	defer done()
	if _, err := io.WriteString(conn, "OPTIONS rtsp://"+netip.AddrPortFrom(ip, port).String()+
		"/ RTSP/1.0\r\nCSeq: 1\r\n\r\n"); err != nil {
		return
	}
	buf := make([]byte, 2048)
	n, _ := conn.Read(buf)
	head := string(buf[:n])
	if !strings.HasPrefix(head, "RTSP/") {
		return
	}
	for line := range strings.Lines(head) {
		if key, value, ok := strings.Cut(line, ":"); ok && strings.EqualFold(key, "Server") {
			r.claim(Claim{Source: SourceRTSP, Model: mdnsname.Clean(value)})
			return
		}
	}
}

const (
	ippModel = "printer-make-and-model"
	ippName  = "printer-info"
)

// ipp asks a printer for its model.
func (r *run) ipp(ctx context.Context, ip netip.Addr, port uint16) {
	at := netip.AddrPortFrom(ip, port).String()
	doc, err := send(ctx, ip, http.MethodPost, "http://"+at+"/ipp/print", "application/ipp", ippQuestion("ipp://"+at+"/ipp/print"))
	if err != nil || doc.status != http.StatusOK {
		return
	}
	if got := ippAttributes(doc.body); got[ippModel] != "" {
		r.claim(Claim{Source: SourceIPP, Name: got[ippName], Model: got[ippModel]})
	}
}

// ippQuestion is Get-Printer-Attributes, RFC 8011 4.2.5.
func ippQuestion(printer string) []byte {
	b := []byte{1, 1, 0, 0x0b, 0, 0, 0, 1, 1} // version, operation, request id, the operation's attributes
	add := func(tag byte, name, value string) {
		b = append(b, tag)
		for _, s := range []string{name, value} {
			b = binary.BigEndian.AppendUint16(b, uint16(len(s))) //nolint:gosec // short constants and an address
			b = append(b, s...)
		}
	}
	add(0x47, "attributes-charset", "utf-8")
	add(0x48, "attributes-natural-language", "en")
	add(0x45, "printer-uri", printer)
	add(0x44, "requested-attributes", ippModel)
	add(0x44, "", ippName)
	return append(b, 3)
}

// ippAttributes reads the attributes of an answer; what is cut off is left out.
func ippAttributes(b []byte) map[string]string {
	out := map[string]string{}
	if len(b) < 8 {
		return out
	}
	b = b[8:]
	next := func() (string, bool) {
		if len(b) < 2 {
			return "", false
		}
		n := int(binary.BigEndian.Uint16(b))
		if len(b) < 2+n {
			return "", false
		}
		s := string(b[2 : 2+n])
		b = b[2+n:]
		return s, true
	}
	for len(b) > 0 {
		tag := b[0]
		b = b[1:]
		if tag < 0x10 { // begins another group
			continue
		}
		name, ok := next()
		if !ok {
			break
		}
		value, ok := next()
		if !ok {
			break
		}
		if name != "" && out[name] == "" {
			out[name] = mdnsname.Clean(value)
		}
	}
	return out
}

// snmpQuestion asks by SNMP version 1 for the system's description, with the community that means "anybody".
var snmpQuestion = slices.Concat(
	[]byte{0x30, 0x29, 2, 1, 0, 4, 6}, []byte("public"),
	[]byte{0xa0, 0x1c, 2, 4, 'h', 'o', 'm', 'g', 2, 1, 0, 2, 1, 0, 0x30, 0x0e, 0x30, 0x0c},
	[]byte{6, 8, 0x2b, 6, 1, 2, 1, 1, 1, 0, 5, 0},
)

func (r *run) snmp(ctx context.Context, ip netip.Addr) {
	if text := snmpDescription(r.exchange(ctx, ip, r.ports.snmp, snmpQuestion)); text != "" {
		r.claim(Claim{Source: SourceSNMP, Model: text})
	}
}

// snmpDescription reads the one value of an answer, "" for none.
func snmpDescription(b []byte) string {
	const integer, text, name, sequence, response = 2, 4, 6, 0x30, 0xa2
	// Each step is the tags ahead of the one to go into: version and community, then the request's ID, the error's
	// status and index, then the name asked for.
	for _, step := range [][]byte{
		{sequence}, {integer, text, response}, {integer, integer, integer, sequence}, {sequence}, {name, text},
	} {
		var value []byte
		for _, want := range step {
			tag, v, rest, ok := berValue(b)
			if !ok || tag != want {
				return ""
			}
			value, b = v, rest
		}
		b = value
	}
	return mdnsname.Clean(string(b))
}

// berValue reads the value b begins with. Not encoding/asn1: that refuses a length with leading zeros, which SNMP allows
// and agents send.
func berValue(b []byte) (tag byte, value, rest []byte, ok bool) {
	if len(b) < 2 {
		return 0, nil, nil, false
	}
	tag, n := b[0], int(b[1])
	b = b[2:]
	if n >= 0x80 {
		size := n - 0x80
		if size == 0 || size > 4 || size > len(b) {
			return 0, nil, nil, false
		}
		n = 0
		for _, c := range b[:size] {
			n = n<<8 | int(c)
		}
		b = b[size:]
	}
	if n < 0 || n > len(b) {
		return 0, nil, nil, false
	}
	return tag, b[:n], b[n:], true
}

// wsdQuestion asks by WS-Discovery what the device is: cameras, printers and Windows computers answer.
const wsdQuestion = `<?xml version="1.0" encoding="utf-8"?>` +
	`<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" ` +
	`xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery"><s:Header>` +
	`<a:MessageID>uuid:5f0c9f1e-6c0b-4c53-9d1b-0a4f6d3c2b11</a:MessageID>` +
	`<a:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</a:To>` +
	`<a:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</a:Action>` +
	`</s:Header><s:Body><d:Probe/></s:Body></s:Envelope>`

// onvifScope is what a camera says of itself: onvif://www.onvif.org/hardware/X1.
var onvifScope = regexp.MustCompile(`onvif://www\.onvif\.org/(name|hardware)/([^\s<]+)`)

func (r *run) wsd(ctx context.Context, ip netip.Addr) {
	if answer := r.exchange(ctx, ip, r.ports.wsd, []byte(wsdQuestion)); answer != nil {
		r.claim(parseWSD(answer))
	}
}

func parseWSD(answer []byte) Claim {
	c := Claim{Source: SourceWSD}
	for _, m := range onvifScope.FindAllSubmatch(answer, -1) {
		text, err := url.PathUnescape(string(m[2]))
		if err != nil {
			continue
		}
		if string(m[1]) == "name" {
			c.Name = mdnsname.Clean(text)
		} else {
			c.Model = mdnsname.Clean(text)
		}
	}
	const types = "Envelope.Body.ProbeMatches.ProbeMatch.Types"
	if c.Model == "" {
		c.Model = flatten(answer)[types]
	}
	return c
}

// coapQuestion is a GET of /.well-known/core, RFC 7252 and 6690.
var coapQuestion = slices.Concat([]byte{0x40, 1, 'h', 'g', 0xbb}, []byte(".well-known"), []byte{4}, []byte("core"))

func (r *run) coap(ctx context.Context, ip netip.Addr) {
	answer := r.exchange(ctx, ip, r.ports.coap, coapQuestion)
	if len(answer) < 4 || !bytes.Equal(answer[2:4], coapQuestion[2:4]) {
		return
	}
	if _, resources, ok := bytes.Cut(answer[4:], []byte{0xff}); ok {
		r.claim(Claim{Source: SourceCoAP, Model: mdnsname.Clean(string(resources))})
	}
}

const kasaQuestion = `{"system":{"get_sysinfo":{}}}`

// kasa asks as the app of TP-Link's older plugs and bulbs does.
func (r *run) kasa(ctx context.Context, ip netip.Addr) {
	fields := flatten(kasaCipher(r.exchange(ctx, ip, r.ports.kasa, kasaCipher([]byte(kasaQuestion), false)), true))
	if model := fields["system.get_sysinfo.model"]; model != "" {
		r.claim(Claim{Source: SourceTPLink, Name: fields["system.get_sysinfo.alias"], Maker: tpLink, Model: model})
	}
}

const tpLink = "TP-Link"

// kasaCipher is what these take for encryption: each byte is combined with the encrypted one before it.
func kasaCipher(b []byte, decrypt bool) []byte {
	out, key := make([]byte, len(b)), byte(171)
	for i, c := range b {
		out[i] = c ^ key
		key = out[i]
		if decrypt {
			key = c
		}
	}
	return out
}

// tapoQuestion is the header of an empty question, with its checksum.
var tapoQuestion, _ = hex.DecodeString("020000010000000000000000463cb5d3")

// tapo asks as the app of TP-Link's newer devices does.
func (r *run) tapo(ctx context.Context, ip netip.Addr) {
	answer := r.exchange(ctx, ip, r.ports.tapo, tapoQuestion)
	if len(answer) <= len(tapoQuestion) {
		return
	}
	fields := flatten(answer[len(tapoQuestion):])
	if model := fields["result.device_model"]; model != "" {
		r.claim(Claim{Source: SourceTPLink, Maker: tpLink, Model: model})
	}
}

// ntlmQuestion begins a login without a name or a password; it goes no further. Its flags: names in Unicode, tell the
// target, NTLM and its second version, tell the version.
var ntlmQuestion = slices.Concat(
	[]byte("NTLMSSP\x00\x01\x00\x00\x00"), []byte{0x05, 0x82, 0x08, 0x02}, make([]byte, 16), []byte{10, 0, 0, 0, 0, 0, 0, 15},
)

// smbPacket is a message of SMB 2 with its length ahead, [MS-SMB2] 2.2.1.
func smbPacket(command uint16, id uint64, body []byte) []byte {
	const head = 64
	b := make([]byte, 4+head, 4+head+len(body))
	binary.BigEndian.PutUint32(b, uint32(head+len(body))) //nolint:gosec // both are ours
	h := b[4:]
	copy(h, "\xfeSMB")
	binary.LittleEndian.PutUint16(h[4:], head)
	binary.LittleEndian.PutUint16(h[12:], command)
	binary.LittleEndian.PutUint16(h[14:], 1) // credits
	binary.LittleEndian.PutUint64(h[24:], id)
	return append(b, body...)
}

// smb asks a Windows computer or a file server for its name and version, which come before any login.
func (r *run) smb(ctx context.Context, ip netip.Addr, port uint16) {
	conn, done, err := dial(ctx, "tcp", ip, port)
	if err != nil {
		return
	}
	defer done()
	const negotiate, sessionSetup = 0, 1
	dialects := make([]byte, 36, 40)
	dialects[0], dialects[2], dialects[4] = 36, 2, 1
	dialects = append(dialects, 0x02, 0x02, 0x10, 0x02) // 2.0.2 and 2.1
	if _, err := conn.Write(smbPacket(negotiate, 0, dialects)); err != nil {
		return
	}
	if _, err := readSMB(conn); err != nil {
		return
	}
	setup := make([]byte, 24, 24+len(ntlmQuestion))
	setup[0], setup[3], setup[12], setup[14] = 25, 1, 64+24, byte(len(ntlmQuestion)) //nolint:gosec // a few dozen
	if _, err := conn.Write(smbPacket(sessionSetup, 1, append(setup, ntlmQuestion...))); err != nil {
		return
	}
	answer, err := readSMB(conn)
	if err != nil {
		return
	}
	if name, version := parseNTLM(answer); name != "" || version != "" {
		r.claim(Claim{Source: SourceSMB, Name: name, Model: version})
	}
}

func readSMB(conn io.Reader) ([]byte, error) {
	var head [4]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(head[:])
	if n > maxAnswer {
		return nil, io.ErrShortBuffer
	}
	b := make([]byte, n)
	_, err := io.ReadFull(conn, b)
	return b, err
}

// parseNTLM finds the challenge in an answer, [MS-NLMP] 2.2.1.2, and reads the computer's name and Windows' version in
// it. Others than Windows give no build.
func parseNTLM(answer []byte) (name, version string) {
	const (
		infoAt, versionAt, head = 40, 48, 56
		computerName            = 1
	)
	at := bytes.Index(answer, []byte("NTLMSSP\x00\x02\x00\x00\x00"))
	if at < 0 || len(answer[at:]) < head {
		return "", ""
	}
	b := answer[at:]
	switch build := binary.LittleEndian.Uint16(b[versionAt+2:]); {
	case b[versionAt] != 10 || build < 10240:
	case build >= 22000:
		version = "Windows 11 or Server"
	default:
		version = "Windows 10 or Server"
	}
	from, size := int(binary.LittleEndian.Uint32(b[infoAt+4:])), int(binary.LittleEndian.Uint16(b[infoAt:]))
	if from > len(b) || size > len(b)-from {
		return "", version
	}
	for info := b[from : from+size]; len(info) >= 4; {
		id, n := binary.LittleEndian.Uint16(info), int(binary.LittleEndian.Uint16(info[2:]))
		if info = info[4:]; n > len(info) {
			break
		}
		if id == computerName {
			units := make([]uint16, n/2)
			for i := range units {
				units[i] = binary.LittleEndian.Uint16(info[2*i:])
			}
			name = mdnsname.Clean(string(utf16.Decode(units)))
		}
		info = info[n:]
	}
	return name, version
}
