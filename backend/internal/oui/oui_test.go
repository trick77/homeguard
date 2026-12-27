package oui

import (
	"regexp"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

func lines(t *testing.T) []string {
	t.Helper()
	if !strings.HasSuffix(table, "\n") {
		t.Fatal("oui.txt does not end with a newline")
	}
	return strings.Split(strings.TrimSuffix(table, "\n"), "\n")
}

func TestTable_form(t *testing.T) {
	form := regexp.MustCompile(`^[0-9A-F]{6}\t\S(.*\S)?$`)
	prev := ""
	for i, line := range lines(t) {
		if !form.MatchString(line) || !utf8.ValidString(line) {
			t.Fatalf("line %d: bad form: %q", i+1, line)
		}
		prefix, name := line[:prefixLen], line[prefixLen+1:]
		if prefix <= prev {
			t.Errorf("line %d: %s after %s: not sorted or not unique", i+1, prefix, prev)
		}
		prev = prefix
		if n := utf8.RuneCountInString(name); n > 64 {
			t.Errorf("line %d: name has %d characters", i+1, n)
		}
		if strings.ContainsFunc(name, unicode.IsControl) || strings.Join(strings.Fields(name), " ") != name {
			t.Errorf("line %d: name not cleaned: %q", i+1, name)
		}
		if name == "IEEE Registration Authority" || name == "Private" {
			t.Errorf("line %d: %q is no vendor", i+1, name)
		}
	}
}

func TestSearch_findsEveryLine(t *testing.T) {
	for _, line := range lines(t) {
		prefix, want, _ := strings.Cut(line, "\t")
		if got, ok := search(table, prefix); !ok || got != want {
			t.Fatalf("search(%s) = %q, %v, want %q", prefix, got, ok, want)
		}
	}
}

func TestSearch(t *testing.T) {
	const text = "000002\tA\n000004\tA much longer name than the others\n000006\tC\n"
	for prefix, want := range map[string]string{
		"000001": "", "000002": "A", "000003": "",
		"000004": "A much longer name than the others",
		"000005": "", "000006": "C", "000007": "",
	} {
		if got, ok := search(text, prefix); got != want || ok != (want != "") {
			t.Errorf("search(%s) = %q, %v, want %q", prefix, got, ok, want)
		}
	}
	if _, ok := search("", "000001"); ok {
		t.Error("found a prefix in an empty table")
	}
}

func TestVendor_wellKnown(t *testing.T) {
	if n := len(lines(t)); n < 30000 {
		t.Fatalf("oui.txt holds %d entries, not the registry: run go run ./internal/oui/gen", n)
	}
	for mac, want := range map[string]string{
		"00:00:0c:01:02:03": "Cisco",
		"00:03:93:01:02:03": "Apple",
		"b8:27:eb:01:02:03": "Raspberry Pi",
	} {
		if got, ok := Vendor(mac); !ok || !strings.Contains(got, want) {
			t.Errorf("Vendor(%s) = %q, %v, want %s", mac, got, ok, want)
		}
	}
}

func TestVendor_inputForms(t *testing.T) {
	want, ok := Vendor("b8:27:eb:01:02:03")
	if !ok {
		t.Fatal("prefix B827EB not found")
	}
	for _, mac := range []string{"B8:27:EB:01:02:03", "b8-27-eb-01-02-03", "B8-27-EB-01-02-03", "b827.eb01.0203"} {
		if got, ok := Vendor(mac); !ok || got != want {
			t.Errorf("Vendor(%s) = %q, %v, want %q", mac, got, ok, want)
		}
	}
}

func TestInvalid(t *testing.T) {
	for _, mac := range []string{
		"", "b8:27:eb", "b8:27:eb:01:02", "b8:27:eb:01:02:zz", "192.168.1.20", "fe80::1",
		"b8:27:eb:01:02:03:04:05", // EUI-64
		"02:27:eb:01:02:03:04:05",
	} {
		if name, ok := Vendor(mac); ok || name != "" {
			t.Errorf("Vendor(%q) = %q, %v, want none", mac, name, ok)
		}
		if Random(mac) {
			t.Errorf("Random(%q) = true", mac)
		}
	}
}

func TestRandom(t *testing.T) {
	for mac, want := range map[string]bool{
		"b8:27:eb:01:02:03": false,
		"00:00:0c:01:02:03": false,
		"01:00:5e:01:02:03": false, // multicast bit only
		"02:00:0c:01:02:03": true,
		"da:a1:19:01:02:03": true,
		"FE-00-00-01-02-03": true,
	} {
		if got := Random(mac); got != want {
			t.Errorf("Random(%s) = %v, want %v", mac, got, want)
		}
	}
}

func TestVendor_locallyAdministeredHasNone(t *testing.T) {
	old := table
	t.Cleanup(func() { table = old })
	table = "02608C\tSome Vendor\n"
	if name, ok := Vendor("02:60:8c:01:02:03"); ok || name != "" {
		t.Errorf("Vendor = %q, %v, want none", name, ok)
	}
}
