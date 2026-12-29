package httpapi

import (
	"slices"
	"testing"
	"time"
)

// What the owner set on a device must stay in reach, however long it was silent.
func TestDevices_configuredStayListed(t *testing.T) {
	f := signedIn(t)
	f.exec(`INSERT INTO policy (id, name) VALUES (7, 'kids')`)
	f.exec(`INSERT INTO device (id, name, first_seen, last_seen, policy_id, name_owner, muted_until) VALUES
		(1, 'plain', ?1, ?1, NULL, 0, NULL),
		(2, 'policy', ?1, ?1, 7, 0, NULL),
		(3, 'named', ?1, ?1, NULL, 1, NULL),
		(4, 'muted', ?1, ?1, NULL, 0, ?2),
		(5, 'mute ended', ?1, ?1, NULL, 0, ?3),
		(11, 'plain, never seen', 0, 0, NULL, 0, NULL),
		(12, 'policy, never seen', 0, 0, 7, 0, NULL),
		(13, 'named, never seen', 0, 0, NULL, 1, NULL),
		(14, 'muted, never seen', 0, 0, NULL, 0, ?2),
		(15, 'mute ended, never seen', 0, 0, NULL, 0, ?3)`,
		at(deviceAge+time.Hour), at(-time.Hour), at(time.Minute))
	var got []int64
	for _, d := range get[devicesBody](f, "devices").Devices {
		got = append(got, d.ID)
	}
	if want := []int64{4, 3, 2, 14, 13, 12}; !slices.Equal(got, want) {
		t.Errorf("listed = %v, want %v", got, want)
	}
}
