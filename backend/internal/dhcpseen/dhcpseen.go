// Package dhcpseen hears what devices say when they ask the home network's DHCP server for an address: their name, the
// system they run and the options they want, which differ from one system to the next. That tells something of devices
// that answer no question, and of those that make up their MAC address. It only listens, and sends nothing.
package dhcpseen

import (
	"encoding/binary"
	"net"
	"strconv"
	"strings"

	"golang.org/x/net/bpf"

	"github.com/trick77/homeguard/internal/mdnsname"
)

const (
	serverPort   = 67
	snapLen      = 2048
	ethernetHead = 14
)

// Request is what a device said of itself. Any of its texts may be "", all are its own claims.
type Request struct {
	MAC         string // as net.HardwareAddr spells it
	Hostname    string
	VendorClass string // "MSFT 5.0"
	Params      string // the options it asks for, in its order: "1,3,6"
}

// filter lets IPv4 packets to a DHCP server pass, and no later fragment.
var filter = []bpf.Instruction{
	bpf.LoadAbsolute{Off: 12, Size: 2},
	bpf.JumpIf{Cond: bpf.JumpEqual, Val: 0x0800, SkipFalse: 8},
	bpf.LoadAbsolute{Off: ethernetHead + 9, Size: 1},
	bpf.JumpIf{Cond: bpf.JumpEqual, Val: 17, SkipFalse: 6},
	bpf.LoadAbsolute{Off: ethernetHead + 6, Size: 2},
	bpf.JumpIf{Cond: bpf.JumpBitsSet, Val: 0x1fff, SkipTrue: 4},
	bpf.LoadMemShift{Off: ethernetHead},
	bpf.LoadIndirect{Off: ethernetHead + 2, Size: 2},
	bpf.JumpIf{Cond: bpf.JumpEqual, Val: serverPort, SkipFalse: 1},
	bpf.RetConstant{Val: snapLen},
	bpf.RetConstant{Val: 0},
}

// parse reads an Ethernet frame that passed the filter. ok is false for what is no request, cut off or of no use.
func parse(frame []byte) (r Request, ok bool) {
	const (
		udpHead = 8
		fixed   = 240 // up to the options, with the cookie ahead of them
		cookie  = 0x63825363

		padding, hostname, messageType, params, vendorClass, end = 0, 12, 53, 55, 60, 255
		discover, request, inform                                = 1, 3, 8
	)
	if len(frame) < ethernetHead+20 {
		return r, false
	}
	ip := frame[ethernetHead:]
	head := int(ip[0]&0x0f) * 4
	if ip[0]>>4 != 4 || head < 20 || len(ip) < head+udpHead+fixed {
		return r, false
	}
	b := ip[head+udpHead:]
	// From a client, over Ethernet.
	if b[0] != 1 || b[1] != 1 || b[2] != 6 || binary.BigEndian.Uint32(b[236:]) != cookie {
		return r, false
	}
	mac := b[28:34]
	if mac[0]&1 != 0 || [6]byte(mac) == [6]byte{} {
		return r, false
	}
	r.MAC = net.HardwareAddr(mac).String()
	asks := false
	for options := b[fixed:]; len(options) > 0 && options[0] != end; {
		if options[0] == padding {
			options = options[1:]
			continue
		}
		if len(options) < 2 || len(options) < 2+int(options[1]) {
			break
		}
		code, value := options[0], options[2:2+int(options[1])]
		options = options[2+len(value):]
		switch code {
		case hostname:
			r.Hostname = mdnsname.Clean(string(value))
		case vendorClass:
			r.VendorClass = mdnsname.Clean(string(value))
		case params:
			list := make([]string, 0, len(value))
			for _, p := range value {
				list = append(list, strconv.Itoa(int(p)))
			}
			r.Params = strings.Join(list, ",")
		case messageType:
			asks = len(value) == 1 && (value[0] == discover || value[0] == request || value[0] == inform)
		}
	}
	return r, asks && (r.Hostname != "" || r.VendorClass != "" || r.Params != "")
}
