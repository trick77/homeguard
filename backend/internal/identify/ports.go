package identify

import (
	"context"
	"net/netip"
)

// ports are the well-known ones; tests move them.
type ports struct {
	bonjour, ssdp, netbios, web, snmp, wsd, coap, kasa, tapo uint16
	tcp                                                      []tcpPort
}

// tcpPort is a port to try, and what to ask when it is open.
type tcpPort struct {
	Port
	ask []probe
}

// probe asks what is behind an open port. It claims what it learns.
type probe func(r *run, ctx context.Context, ip netip.Addr, port uint16)

var (
	plain  probe = (*run).plainPage
	secure probe = (*run).securePage
)

func (r *run) plainPage(ctx context.Context, ip netip.Addr, port uint16) {
	r.title(ctx, ip, "http", port)
}
func (r *run) securePage(ctx context.Context, ip netip.Addr, port uint16) {
	r.title(ctx, ip, "https", port)
}

func open(port uint16, service string, ask ...probe) tcpPort {
	return tcpPort{Port{port, service}, ask}
}

const (
	webPage       = "Web page"
	webPageSecure = "Web page, encrypted"
	printer       = "Printer"
	cameraStream  = "Camera stream"
)

// realPorts: one without a question is only ever connected to. So are the raw ones of a printer: it prints whatever
// comes in there.
var realPorts = ports{
	bonjour: 5353, ssdp: 1900, netbios: 137, web: 80, snmp: 161, wsd: 3702, coap: 5683, kasa: 9999, tapo: 20002,
	tcp: []tcpPort{
		open(21, "File transfer", (*run).banner),
		open(22, "SSH", (*run).banner),
		open(23, "Telnet", (*run).banner),
		open(53, "DNS"),
		open(80, webPage, (*run).pages),
		open(88, "Kerberos, a Mac or a domain controller"),
		open(111, "Unix file sharing"),
		open(139, "Windows file sharing, old"),
		open(443, webPageSecure, (*run).certificate, secure),
		open(445, "Windows file sharing", (*run).smb),
		open(515, printer),
		open(548, "Apple file sharing"),
		open(554, cameraStream, (*run).rtsp),
		open(631, printer, (*run).ipp),
		open(1080, "Proxy"),
		open(1400, "Sonos", (*run).pages),
		open(1883, "MQTT, smart home"),
		open(2049, "Unix file sharing"),
		open(2323, "Telnet", (*run).banner),
		open(3000, webPage, plain),
		open(3001, "LG TV or a web page"),
		open(3306, "MySQL database"),
		open(3389, "Windows remote desktop", (*run).certificate),
		open(3689, "iTunes sharing"),
		open(4070, "Spotify Connect"),
		open(5000, webPage, plain),
		open(5001, webPageSecure, (*run).certificate, secure),
		open(5060, "Telephone"),
		open(5432, "PostgreSQL database"),
		open(5555, "Android debugging"),
		open(5900, "Screen sharing", (*run).banner),
		open(6053, "ESPHome"),
		open(6466, "Android TV", (*run).certificate),
		open(6668, "Tuya smart home"),
		open(7000, "AirPlay"),
		open(7676, "Samsung TV"),
		open(8000, webPage, plain),
		open(8001, "Samsung TV", (*run).pages),
		open(8006, "Proxmox", (*run).certificate),
		open(8008, "Google Cast", (*run).pages),
		open(8009, "Google Cast"),
		open(8060, "Roku", (*run).pages),
		open(8080, webPage, plain),
		open(8081, webPage, plain),
		open(8123, "Home Assistant", plain),
		open(8200, "Media server", plain),
		open(8443, webPageSecure, (*run).certificate, secure),
		open(8554, cameraStream, (*run).rtsp),
		open(8883, "MQTT, smart home", (*run).certificate),
		open(8888, webPage, plain),
		open(9000, webPage, plain),
		open(9080, "Hisense or Philips TV"),
		open(9090, webPage, plain),
		open(9100, printer),
		open(9197, "Samsung TV"),
		open(9295, "PlayStation"),
		open(10001, "Ubiquiti"),
		open(32400, "Plex", plain),
		open(34567, "Video recorder"),
		open(37777, "Video recorder"),
		open(49152, "UPnP"),
		open(55443, "Yeelight"),
		open(62078, "Apple device"),
	},
}
