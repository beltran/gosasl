package gosasl

import "testing"

func TestLoginMechanism(t *testing.T) {
	mechanism := NewLoginMechanism("tim", "tanstaaftanstaaf")
	client := NewSaslClient("localhost", mechanism)
	// The first prompts are the ones in draft-murchison-sasl-login, the second ones
	// are more common. Start also has to work after another negotiation.
	for _, prompts := range [][]string{{"User Name\x00", "Password\x00"}, {"Username:", "Password:"}, {"", ""}} {
		response, err := client.Start()
		if err != nil {
			t.Fatal(err)
		}
		if response != nil {
			t.Fatalf("Start should not produce a response, got %q", response)
		}
		for i, expected := range []string{"tim", "tanstaaftanstaaf"} {
			if client.Complete() {
				t.Fatalf("Client can't be complete before sending %q", expected)
			}
			response, err := client.Step([]byte(prompts[i]))
			if err != nil {
				t.Fatal(err)
			}
			if string(response) != expected {
				t.Fatalf("Response expected was %q, but got %q", expected, response)
			}
		}
		if !client.Complete() {
			t.Fatal("The negotiation should have completed")
		}
		if response, err := client.Step([]byte("Password:")); err == nil {
			t.Fatalf("Expected an error for a third challenge, got %q", response)
		}
	}

	client.Dispose()
	if mechanism.password != "" {
		t.Fatal("Dispose should remove the password")
	}
}

func TestLoginAuthorizationID(t *testing.T) {
	for authorizationID, valid := range map[string]bool{"": true, "tim": true, "fred": false} {
		client := NewSaslClient("localhost", NewLoginMechanism("tim", "tanstaaftanstaaf"))
		client.GetConfig().AuthorizationID = authorizationID
		for name, f := range map[string]func() ([]byte, error){
			"Start": client.Start,
			"Step":  func() ([]byte, error) { return client.Step([]byte("Username:")) },
		} {
			if response, err := f(); (err == nil) != valid || (err != nil && response != nil) {
				t.Fatalf("%s returned %q and the error %v for the AuthorizationID %q", name, response, err, authorizationID)
			}
		}
	}
}
