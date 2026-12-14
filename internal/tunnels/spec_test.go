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
