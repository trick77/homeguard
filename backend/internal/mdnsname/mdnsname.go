// Package mdnsname asks a device for the name it announces on the local network:
// a multicast DNS question, sent by unicast to the device itself. Unicast,
// because it needs no multicast socket, leaves port 5353 to a responder that may
// already run on the host, and works from the router across routed segments,
// which multicast does not cross.
package mdnsname

import (
	"context"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/miekg/dns"
)

const mdnsPort = 5353

// unicastResponse is the top bit of the question class, RFC 6762 5.4.
const unicastResponse = 1 << 15

// maxPacket is the largest multicast DNS message, RFC 6762 17. The question
// carries no EDNS size, and devices add records nobody asked for: the library's
// 512 bytes would cut such an answer into a malformed one.
const maxPacket = 9000

// maxNameRunes caps what a device can put into the UI.
const maxNameRunes = 80

// timeout is a variable for the tests only.
var timeout = 2 * time.Second

// Lookup returns the name the device at ip announces, as its owner wrote it
// ("Maxs iPhone"). ok is false when it answered without a usable name or is not
// asked at all, err is set when there was no answer. The name is the device's
// own claim.
func Lookup(ctx context.Context, ip netip.Addr) (name string, ok bool, err error) {
	ip = ip.Unmap()
	if !askable(ip) {
		return "", false, nil
	}
	return lookup(ctx, ip, mdnsPort)
}

// askable leaves out what is not one device on the network. Link-local too: it
// needs a zone, and the caller does not know it.
func askable(ip netip.Addr) bool {
	return ip.IsValid() && !ip.IsUnspecified() && !ip.IsLoopback() && !ip.IsMulticast() && !ip.IsLinkLocalUnicast()
}

func lookup(ctx context.Context, ip netip.Addr, port uint16) (name string, ok bool, err error) {
	ip = ip.WithZone("")
	reverse, err := dns.ReverseAddr(ip.String())
	if err != nil {
		return "", false, err
	}
	m, err := Ask(ctx, netip.AddrPortFrom(ip, port), reverse, dns.TypePTR)
	if err != nil {
		return "", false, err
	}
	if m.Rcode != dns.RcodeSuccess {
		return "", false, nil
	}
	for _, rr := range m.Answer {
		p, isPTR := rr.(*dns.PTR)
		if !isPTR || dns.CanonicalName(p.Hdr.Name) != reverse {
			continue
		}
		if name = hostName(p.Ptr); name != "" {
			return name, true, nil
		}
	}
	return "", false, nil
}

// Ask sends one multicast DNS question by unicast to a device, port 5353 on a
// real one, and returns its answer. Whether that address may be asked is the
// caller's business.
func Ask(ctx context.Context, device netip.AddrPort, name string, qtype uint16) (*dns.Msg, error) {
	q := new(dns.Msg).SetQuestion(name, qtype)
	q.RecursionDesired = false
	q.Question[0].Qclass |= unicastResponse

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	client := &dns.Client{Net: "udp", Timeout: timeout, UDPSize: maxPacket}
	// Connected socket: the kernel drops whatever does not come from exactly
	// this address and port, so no other device can answer for this one.
	conn, err := client.DialContext(ctx, device.String())
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	// The library obeys the context's deadline, not its cancellation.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	m, _, err := client.ExchangeWithConnContext(ctx, q, conn)
	if err != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return nil, err
	}
	return m, nil
}

// hostName returns the readable first label of a name under .local, empty when
// target is not one.
func hostName(target string) string {
	labels := dns.SplitDomainName(target)
	if len(labels) < 2 || !strings.EqualFold(labels[len(labels)-1], "local") {
		return ""
	}
	return Text(labels[0])
}

// Text is a label or a TXT string, both in presentation format, as Clean leaves
// it.
func Text(presentation string) string { return Clean(unescape(presentation)) }

// Clean makes what a device sent, any bytes it likes, fit for the UI.
func Clean(text string) string {
	text = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(text, ""))
	text = strings.TrimSpace(text)
	if r := []rune(text); len(r) > maxNameRunes {
		text = strings.TrimSpace(string(r[:maxNameRunes]))
	}
	return text
}

// unescape undoes the presentation format of a label: \DDD is a byte, a
// backslash before anything else is dropped.
func unescape(label string) string {
	b := make([]byte, 0, len(label))
	for i := 0; i < len(label); i++ {
		if label[i] != '\\' {
			b = append(b, label[i])
			continue
		}
		if i+3 < len(label) {
			if n, err := strconv.ParseUint(label[i+1:i+4], 10, 8); err == nil {
				b = append(b, byte(n))
				i += 3
				continue
			}
		}
		if i++; i < len(label) {
			b = append(b, label[i])
		}
	}
	return string(b)
}
