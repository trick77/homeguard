package httpapi

import (
	"reflect"
	"testing"
	"time"
)

func TestSilentDevices(t *testing.T) {
	const day = 24 * time.Hour
	f := signedIn(t)
	// The check is all the overview says: the state and the reasons stay as they are.
	want := func(text string) {
		t.Helper()
		c := f.wantOverview("degraded", "No threat list is switched on").check("silent")
		if c.Text != text || (text != "") != (c.State == "warn") {
			t.Errorf("check = %+v, want %q", c, text)
		}
	}
	if got := get[silentBody](f, "silent-devices"); got.Devices == nil || len(got.Devices) != 0 {
		t.Errorf("empty = %+v", got)
	}
	want("")

	f.exec(`INSERT INTO device (id, mac, name, first_seen, last_seen) VALUES (1, '02:00:00:00:00:01', 'tv.lan', ?1, ?1)`,
		at(3*day))
	f.exec(`INSERT INTO device_mac (mac, device_id, first_seen, last_seen, joined)
		VALUES ('02:00:00:00:00:01', 1, ?1, ?1, 'seen')`, at(3*day))
	f.exec(`INSERT INTO neighbour (mac, ip, name, first_seen, last_seen) VALUES
		('00:80:77:00:00:02', '192.168.1.8', 'printer.lan', ?1, ?2), ('02:00:00:00:00:01', '192.168.1.7', '', ?1, ?2)`,
		at(5*day), at(time.Minute))
	asked := t0.Add(-3 * day)
	devices := []silentDevice{
		{
			MAC: "00:80:77:00:00:02", Address: "192.168.1.8", Name: "printer.lan", Vendor: "Brother industries, LTD.",
			LastSeen: t0.Add(-time.Minute),
		},
		{
			MAC: "02:00:00:00:00:01", Address: "192.168.1.7", Name: "tv.lan", RandomMAC: true, AskedAt: &asked,
			LastSeen: t0.Add(-time.Minute),
		},
	}
	if got := get[silentBody](f, "silent-devices").Devices; !reflect.DeepEqual(got, devices) {
		t.Errorf("got  %+v\nwant %+v", got, devices)
	}
	want("Devices: 2 online but not asking")

	f.call("PUT", "silent-devices/00:80:77:00:00:02/expected", "", 204)
	want("Devices: 1 online but not asking")
	f.call("PUT", "silent-devices/02:00:00:00:00:01/expected", "", 204)
	want("")
	f.call("DELETE", "silent-devices/02:00:00:00:00:01/expected", "", 204)
	want("Devices: 1 online but not asking")
}
