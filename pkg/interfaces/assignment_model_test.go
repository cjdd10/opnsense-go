package interfaces

import (
	"encoding/json"
	"testing"
)

// opt builds an OPNsense option list with one (or no) selected key.
func opt(selected string, keys ...string) map[string]any {
	m := map[string]any{"": map[string]any{"value": "none", "selected": selected == ""}}
	for _, k := range keys {
		m[k] = map[string]any{"value": k, "selected": k == selected}
	}
	return m
}

// The shape of OPNsense 26.7.6+'s interfaces/assignment/get_item (upstream's
// NetworkInterface model): type4, CIDR ipaddr, and option lists for the
// gateways, track6-interface, dhcprejectfrom, dhcp6-ia-pd-len and
// dhcp6vlanprio. Before this change, reading it failed on dhcprejectfrom.
func TestAssignmentReadsUpstream2676Model(t *testing.T) {
	body, _ := json.Marshal(map[string]any{
		"identifier": "lan", "descr": "LAN", "if": opt("igb1", "igb0", "igb1"), "enable": "1", "lock": "1",
		"type4": opt("staticv4", "staticv4", "dhcp"), "ipaddr": "192.0.2.1/24", "gateway": opt("", "WAN_DHCP"),
		"type6": opt("track6", "dhcp6", "track6"), "gatewayv6": opt(""), "track6-interface": opt("wan", "wan", "lan"),
		"track6-prefix-id": "0x0", "dhcprejectfrom": opt(""), "dhcp6-ia-pd-len": opt("", "0", "1", "8"), "dhcp6vlanprio": opt(""),
	})
	var got Assignment
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("unmarshal 26.7.6+ assignment: %v", err)
	}
	if got.IPv4Type4.String() != "staticv4" || got.IPv4Mode.String() != "" {
		t.Errorf("type4 = %q, type = %q", got.IPv4Type4.String(), got.IPv4Mode.String())
	}
	if got.IPv4Address != "192.0.2.1/24" || got.IPv4Prefix != "" {
		t.Errorf("ipaddr = %q, subnet = %q", got.IPv4Address, got.IPv4Prefix)
	}
	if got.Track6Interface.String() != "wan" || got.IPv4Gateway.String() != "" {
		t.Errorf("track6 = %q, gateway = %q", got.Track6Interface.String(), got.IPv4Gateway.String())
	}
	// "Nothing selected" is OPNsense's empty key, selected: the list reads as
	// [""], which callers treat as empty.
	for _, v := range got.DHCPRejectFrom {
		if v != "" {
			t.Errorf("rejectfrom = %q, want no addresses", got.DHCPRejectFrom)
		}
	}
}

// The older shape (plain strings, type + subnet) still parses.
func TestAssignmentReadsLegacyStrings(t *testing.T) {
	body := `{"identifier":"opt1","if":"vtnet2","type":"static","ipaddr":"192.0.2.1","subnet":"24","gateway":"","track6-interface":"","dhcprejectfrom":"192.0.2.9,192.0.2.8","dhcp6-ia-pd-len":"","dhcp6vlanprio":""}`
	var got Assignment
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatalf("unmarshal legacy assignment: %v", err)
	}
	if got.IPv4Mode.String() != "static" || got.IPv4Prefix != "24" || len(got.DHCPRejectFrom) != 2 {
		t.Errorf("legacy parse = %+v", got)
	}
}

// type4 is never sent when empty, so APIs without it don't receive it.
func TestAssignmentOmitsEmptyType4(t *testing.T) {
	payload, err := json.Marshal(&Assignment{Identifier: "opt1", IPv4Mode: "static"})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	_ = json.Unmarshal(payload, &m)
	if _, sent := m["type4"]; sent {
		t.Fatalf("empty type4 was sent: %s", payload)
	}
}
