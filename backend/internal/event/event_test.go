package event

import (
	"slices"
	"testing"
)

func TestMulti_fansOutInOrderAndSkipsNil(t *testing.T) {
	var got []string
	rec := func(id string) Recorder {
		return Func(func(e Event) { got = append(got, id+":"+e.Name) })
	}

	m := Multi(nil, rec("a"), nil, rec("b"), rec("c"), nil)
	m.Record(Event{Name: "one.example"})
	m.Record(Event{Name: "two.example"})

	want := []string{
		"a:one.example", "b:one.example", "c:one.example",
		"a:two.example", "b:two.example", "c:two.example",
	}
	if !slices.Equal(got, want) {
		t.Errorf("recorded %v, want %v", got, want)
	}
}

func TestMulti_withoutRecordersIsNoOp(t *testing.T) {
	for name, m := range map[string]Recorder{
		"none":     Multi(),
		"only nil": Multi(nil, nil),
	} {
		t.Run(name, func(t *testing.T) {
			if m == nil {
				t.Fatal("Multi returned nil, callers could not record")
			}
			m.Record(Event{Name: "one.example"})
		})
	}
}
