package app_test

import (
	"testing"

	"github.com/n0bra1nce11/Netra/internal/model"
)

// An application's address changes only when the user says so.
func TestAppMoveUserConfirmed(t *testing.T) {
	l := newLab(t)
	l.page(t, "10.77.0.5:18080", "Wiki")
	a := l.approve(t, []string{"10.77.0.5", "10.77.0.6"}, 18080)
	l.scan(t, a)
	app, err := l.SaveApplication(t.Context(), model.Application{Name: "Wiki"})
	if err != nil {
		t.Fatal(err)
	}
	e, _ := l.Endpoints(t.Context(), model.Query{})
	if err := l.Link(t.Context(), app.ID, e.Items[0].ID, "production"); err != nil {
		t.Fatal(err)
	}
	l.net.Close("10.77.0.5:18080")
	l.page(t, "10.77.0.6:18080", "Wiki")
	l.scan(t, a)
	got, err := l.Application(t.Context(), app.ID)
	if err != nil || len(got.Links) != 1 || got.Links[0].EndpointID != e.Items[0].ID {
		t.Fatalf("the application moved by itself: %+v %v", got.Links, err)
	}
	e, _ = l.Endpoints(t.Context(), model.Query{Search: "10.77.0.6"})
	if e.Total != 1 {
		t.Fatalf("%+v", e.Items)
	}
	if err := l.Link(t.Context(), app.ID, e.Items[0].ID, "production"); err != nil {
		t.Fatal(err)
	}
	if got, _ = l.Application(t.Context(), app.ID); len(got.Links) != 2 {
		t.Errorf("%+v", got.Links)
	}
}

// What the user writes stays apart from what was seen.
func TestAnnotationsNotObserved(t *testing.T) {
	l := newLab(t)
	l.page(t, "10.77.0.5:18080", "Wiki")
	r := l.scan(t, l.approve(t, []string{"10.77.0.5"}, 18080))
	before, err := l.Observations(t.Context(), r.ID)
	if err != nil {
		t.Fatal(err)
	}
	d, _ := l.Devices(t.Context(), model.Query{})
	if err := l.AnnotateDevice(t.Context(), d.Items[0].ID, "Printer", true); err != nil {
		t.Fatal(err)
	}
	after, _ := l.Observations(t.Context(), r.ID)
	if len(before) == 0 || len(after) != len(before) {
		t.Errorf("%d observations, then %d", len(before), len(after))
	}
	h, err := l.History(t.Context(), "device:"+d.Items[0].ID)
	if err != nil || len(h) == 0 {
		t.Errorf("the label has no history of its own: %v", err)
	}
	if f, _ := l.Services(t.Context(), model.Query{Search: "Printer"}); f.Total != 0 {
		t.Error("a label became a service")
	}
}
