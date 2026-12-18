package tunnels

import "testing"

func TestSpecNormalizeAndValidate(t *testing.T) {
	s := Spec{
		Forti: &Forti{
			Gateway:  "vpn.example.com:443",
			Username: "alice",
			Auth:     "saml",
		},
	}
	s.Normalize()
	if err := s.Validate(Secrets{Password: "secret-pass"}); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if !ValidName("vpn-forti") || ValidName("INVALID NAME") {
		t.Fatal("unexpected ValidName behavior")
	}

	invalid := Spec{}
	if err := invalid.Validate(Secrets{}); err == nil {
		t.Fatal("expected error for empty spec")
	}
}

func TestForwardAliasNormalizeValidateAndSocat(t *testing.T) {
	s := Spec{
		Forwards: []Forward{
			{Alias: "  SQL Server Prod  ", HostPort: 4024, RemoteHost: " 10.0.0.10 ", RemotePort: 1433},
		},
		Forti: &Forti{
			Gateway:  "vpn.example.com:443",
			Username: "alice",
			Auth:     "saml",
		},
	}
	s.Normalize()
	if s.Forwards[0].Alias != "SQL Server Prod" || s.Forwards[0].RemoteHost != "10.0.0.10" {
		t.Fatalf("unexpected Normalize output: %+v", s.Forwards[0])
	}
	if err := s.Validate(Secrets{Password: "secret-pass"}); err != nil {
		t.Fatalf("Validate with alias: %v", err)
	}
	if got := s.SocatForwards(); got != "4024:10.0.0.10:1433" {
		t.Fatalf("SocatForwards changed: got %q", got)
	}

	s.Forwards[0].Alias = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" // 65 chars
	if err := s.Validate(Secrets{Password: "secret-pass"}); err == nil {
		t.Fatal("expected error for alias > 64 chars")
	}
}
