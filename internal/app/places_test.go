package app_test

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/n0bra1nce11/Netra/internal/model"
	"github.com/n0bra1nce11/Netra/internal/testnet"
)

func (l *lab) approveIn(t *testing.T, c model.PlaceChoice) (model.Approval, error) {
	t.Helper()
	s := model.Scope{Interface: "test0", Targets: []string{"10.77.0.5"}}
	p := model.Profile{Name: "custom", Ports: []uint16{18080}, Methods: model.ActiveMethods}
	plan, err := l.Preview(t.Context(), s, p)
	if err != nil {
		t.Fatal(err)
	}
	return l.Approve(t.Context(), s, p, plan.Digest, model.Acknowledgement{Authorized: true, ValidFor: 2 * time.Hour}, c)
}

// Two sites with the same addresses and a different router.
func TestTwoPlacesWithTheSameAddresses(t *testing.T) {
	l := newLab(t)
	l.page(t, "10.77.0.5:18080", "Build board")
	ctx := t.Context()
	office, err := l.approveIn(t, model.PlaceChoice{Name: " Office "})
	if err != nil {
		t.Fatal(err)
	}
	l.scan(t, office)
	places, here, err := l.Places(ctx)
	if err != nil || len(places) != 1 || places[0].Name != "Office" || !places[0].Connected || places[0].Devices != 1 || places[0].LastRunAt.IsZero() || places[0].Networks[0].Identity.Prefix != "10.77.0.0/24" {
		t.Fatalf("%+v %v", places, err)
	}
	if len(here) != 1 || here[0].PlaceID != places[0].ID || here[0].Identity.Interface != "test0" {
		t.Errorf("%+v", here)
	}

	l.net.Update(func(n *testnet.Net) { n.GateMAC = "02:00:00:00:00:99" })
	if places, here, err = l.Places(ctx); err != nil || places[0].Connected || here[0].PlaceID != "" || here[0].NetworkID == "" {
		t.Errorf("an unknown network counts as the office: %+v %+v %v", places, here, err)
	}
	if _, err := l.approveIn(t, model.PlaceChoice{Name: "office"}); err == nil || !strings.Contains(err.Error(), "name already") {
		t.Errorf("%v", err)
	}
	home, err := l.approveIn(t, model.PlaceChoice{Name: "Home"})
	if err != nil {
		t.Fatal(err)
	}
	l.scan(t, home)
	for _, name := range []string{"Office", "Home"} {
		id, err := l.PlaceID(ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		d, err := l.Devices(ctx, model.Query{PlaceID: id})
		if err != nil || d.Total != 1 {
			t.Errorf("%s: %d devices, %v", name, d.Total, err)
		}
		n, err := l.Networks(ctx, id)
		if err != nil || len(n) != 1 {
			t.Errorf("%s: %+v %v", name, n, err)
		}
		top, err := l.Topology(ctx, id)
		if err != nil || len(top) != 1 || len(top[0].Devices) != 1 {
			t.Errorf("%s: %+v %v", name, top, err)
		}
	}
	if s, err := l.Suggestions(ctx, ""); err != nil || len(s) == 0 { // the same title in both places
		t.Fatalf("%v %v", s, err)
	}
	id, _ := l.PlaceID(ctx, "Home")
	if s, err := l.Suggestions(ctx, id); err != nil || len(s) != 0 {
		t.Errorf("a suggestion reaches into another place: %v %v", s, err)
	}
}

func TestUnidentifiedGatewayIsNoPlace(t *testing.T) {
	l := newLab(t)
	l.scan(t, l.approve(t, []string{"10.77.0.5"}, 18080))
	l.net.Update(func(n *testnet.Net) { n.GateMAC = "" })
	places, here, err := l.Places(t.Context())
	if err != nil || places[0].Connected || len(here) != 1 || here[0].NetworkID != "" {
		t.Errorf("%+v %+v %v", places, here, err)
	}
}

func TestImportIntoAPlace(t *testing.T) {
	l := newLab(t)
	if _, err := l.approveIn(t, model.PlaceChoice{Name: "Office"}); err != nil {
		t.Fatal(err)
	}
	id, _ := l.PlaceID(t.Context(), "office")
	for place, want := range map[string]int{id: 1, "": 1} {
		f, err := os.Open("../adapter/testdata/scan.xml")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := l.Import(t.Context(), f, place); err != nil {
			t.Error(err)
		}
		f.Close()
		if p, err := l.Runs(t.Context(), model.Query{PlaceID: id}); err != nil || p.Total > want {
			t.Errorf("%d %v", p.Total, err)
		}
	}
	f, _ := os.Open("../adapter/testdata/scan.xml")
	defer f.Close()
	if _, err := l.Import(t.Context(), f, "absent"); err == nil {
		t.Error("imported into a place that does not exist")
	}
}
