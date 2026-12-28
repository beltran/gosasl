package gosasl

import "testing"

// Examples from RFC 4422, appendix A.2
func TestExternalMechanism(t *testing.T) {
	for _, identity := range []string{"", "fred@example.com"} {
		client := NewSaslClient("localhost", NewExternalMechanism())
		client.GetConfig().AuthorizationID = identity
		// The server sends an empty challenge if it didn't get the initial response
		for name, f := range map[string]func() ([]byte, error){
			"Start": client.Start,
			"Step":  func() ([]byte, error) { return client.Step([]byte{}) },
		} {
			response, err := f()
			if err != nil {
				t.Fatal(err)
			}
			if response == nil || string(response) != identity {
				t.Fatalf("%s should return %q and not nil, got %#v", name, identity, response)
			}
		}
		if !client.Complete() {
			t.Fatal("The negotiation should have completed")
		}
		client.Dispose()
	}
}

func TestExternalEncodeDecode(t *testing.T) {
	client := NewSaslClient("localhost", NewExternalMechanism())
	for name, f := range map[string]func([]byte) ([]byte, error){"Encode": client.Encode, "Decode": client.Decode} {
		out, err := f([]byte("data"))
		if err != nil {
			t.Fatal(err)
		}
		if string(out) != "data" {
			t.Fatalf("%s should return the data unchanged, got %q", name, out)
		}
	}
}
