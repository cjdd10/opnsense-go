package haproxy

import (
	"encoding/json"
	"testing"

	"github.com/biptec/opnsense-go/pkg/api"
)

func marshalToMap(t *testing.T, v any) map[string]any {
	t.Helper()
	payload, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(payload, &got); err != nil {
		t.Fatal(err)
	}
	return got
}

// Unlinking every error file and turning the forwarding headers off must
// reach OPNsense: these fields are sent even when empty or "0".
func TestBackendSendsForwardingAndEmptyErrorfiles(t *testing.T) {
	got := marshalToMap(t, &Backend{
		Name: "traefik", Mode: api.SelectedMap("http"), Algorithm: api.SelectedMap("source"),
		ForwardFor: "0", ForwardedHeader: "1",
		ForwardedHeaderParameters: api.SelectedMapList{"proto", "for"},
		LinkedErrorfiles:          api.SelectedMapList{},
	})
	for key, want := range map[string]any{
		"forwardFor": "0", "forwardedHeader": "1",
		"forwardedHeaderParameters": "for,proto", "linkedErrorfiles": "",
	} {
		if got[key] != want {
			t.Errorf("%s = %#v, want %#v", key, got[key], want)
		}
	}
}

func TestFrontendSendsEmptyErrorfiles(t *testing.T) {
	got := marshalToMap(t, &Frontend{Name: "external", LinkedErrorfiles: api.SelectedMapList{}})
	if v, ok := got["linkedErrorfiles"]; !ok || v != "" {
		t.Fatalf("linkedErrorfiles = %#v (sent: %v), want empty string sent", v, ok)
	}
}

func TestErrorfileRoundTrip(t *testing.T) {
	got := marshalToMap(t, &Errorfile{Name: "Not FQDN - 403", Code: api.SelectedMap("x403"), Content: "HTTP/1.1 403 Forbidden\r\n\r\n"})
	if got["code"] != "x403" || got["content"] != "HTTP/1.1 403 Forbidden\r\n\r\n" {
		t.Fatalf("payload = %#v", got)
	}
	if _, sent := got["description"]; sent {
		t.Fatalf("empty description should be omitted: %#v", got)
	}

	// OPNsense returns the code as an option list.
	var read Errorfile
	body := `{"name":"Not FQDN - 403","code":{"x200":{"value":"200","selected":0},"x403":{"value":"403","selected":1}},"content":"x"}`
	if err := json.Unmarshal([]byte(body), &read); err != nil {
		t.Fatal(err)
	}
	if read.Code.String() != "x403" {
		t.Fatalf("code = %q, want x403", read.Code.String())
	}
}

func TestACLSendsPathBegOnlyWhenSet(t *testing.T) {
	got := marshalToMap(t, &ACL{Name: "find_acme_challenge", Expression: api.SelectedMap("path_beg"), PathBeg: "/.well-known/acme-challenge/"})
	if got["path_beg"] != "/.well-known/acme-challenge/" {
		t.Fatalf("path_beg = %#v", got["path_beg"])
	}
	if _, sent := got["path_end"]; sent {
		t.Fatalf("unset path_end was sent: %#v", got)
	}
}
