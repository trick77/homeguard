package neigh

import (
	"errors"
	"io/fs"
	"net/netip"
	"sync"
	"testing"
	"time"
)

var (
	host = netip.MustParseAddr("192.0.2.1")
	link = netip.MustParseAddr("fe80::1")
)

// fake is a Table's reader and clock; reads are counted.
type fake struct {
	entries map[netip.Addr]string
	err     error
	reads   int
	clock   time.Time
}

func newFake(entries map[netip.Addr]string) (*fake, *Table) {
	f := &fake{entries: entries, clock: time.Unix(1_000_000, 0)}
	return f, &Table{
		read: func() (map[netip.Addr]string, error) {
			f.reads++
			return f.entries, f.err
		},
		now: func() time.Time { return f.clock },
	}
}

func expect(t *testing.T, table *Table, ip netip.Addr, want string) {
	t.Helper()
	if mac, ok := table.Lookup(ip); mac != want || ok != (want != "") {
		t.Errorf("Lookup(%s) = %q, %v, want %q", ip, mac, ok, want)
	}
}

func expectReads(t *testing.T, f *fake, want int) {
	t.Helper()
	if f.reads != want {
		t.Errorf("%d reads, want %d", f.reads, want)
	}
}

func TestLookup_cachesForMaxAge(t *testing.T) {
	f, table := newFake(map[netip.Addr]string{host: "old"})
	expect(t, table, host, "old")
	f.entries = map[netip.Addr]string{host: "new"}

	f.clock = f.clock.Add(maxAge - 1)
	expect(t, table, host, "old")
	expectReads(t, f, 1)

	f.clock = f.clock.Add(1)
	expect(t, table, host, "new")
	expectReads(t, f, 2)
}

func TestLookup_readsAgainEarlyOnAMiss(t *testing.T) {
	f, table := newFake(map[netip.Addr]string{host: "a"})
	expect(t, table, host, "a")
	f.entries = map[netip.Addr]string{host: "a", link: "b"}

	f.clock = f.clock.Add(missAge - 1)
	expect(t, table, link, "")
	expectReads(t, f, 1)

	f.clock = f.clock.Add(1)
	expect(t, table, link, "b")
	expectReads(t, f, 2)

	// An address that never appears costs one read per missAge, not one per query.
	stranger := netip.MustParseAddr("192.0.2.99")
	f.clock = f.clock.Add(missAge)
	expect(t, table, stranger, "")
	expect(t, table, stranger, "")
	expectReads(t, f, 3)
}

func TestLookup_failedReadKeepsEntries(t *testing.T) {
	f, table := newFake(map[netip.Addr]string{host: "old"})
	expect(t, table, host, "old")

	f.entries, f.err = nil, errors.New("denied")
	f.clock = f.clock.Add(maxAge)
	expect(t, table, host, "old")
	expect(t, table, host, "old")
	expectReads(t, f, 2)

	f.entries, f.err = map[netip.Addr]string{host: "new"}, nil
	f.clock = f.clock.Add(maxAge)
	expect(t, table, host, "new")
	expectReads(t, f, 3)
}

func TestLookup_firstReadFails(t *testing.T) {
	f, table := newFake(nil)
	f.err = errors.New("denied")
	expect(t, table, host, "")
	expect(t, table, host, "")
	expectReads(t, f, 1)
}

func TestLookup_mappedAndZonedAddresses(t *testing.T) {
	_, table := newFake(map[netip.Addr]string{host: "a", link: "b"})
	expect(t, table, netip.MustParseAddr("::ffff:192.0.2.1"), "a")
	expect(t, table, link.WithZone("eth0"), "b")
	expect(t, table, netip.Addr{}, "")
}

func TestLookup_concurrentLookupsShareOneRead(t *testing.T) {
	f, table := newFake(map[netip.Addr]string{host: "a"})
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() { expect(t, table, host, "a") })
	}
	wg.Wait()
	expectReads(t, f, 1)
}

// The real reader, on whatever this machine has: empty is fine, and a sandbox
// may deny the access.
func TestReadTable(t *testing.T) {
	entries, err := readTable()
	if err != nil && !errors.Is(err, fs.ErrPermission) {
		t.Fatal(err)
	}
	t.Logf("%d entries", len(entries))
	New().Lookup(host)
}
