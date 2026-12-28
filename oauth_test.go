package gosasl

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func decodeBase64(t *testing.T, s string) []byte {
	decoded, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}

// Examples from RFC 7628, section 4.1
func TestOAuthBearerRFCExamples(t *testing.T) {
	for port, expected := range map[int]string{
		143: "bixhPXVzZXJAZXhhbXBsZS5jb20sAWhvc3Q9c2VydmVyLmV4YW1wbGUuY29tAXBvcnQ9MTQzAWF1dGg9QmVhcmVyIHZGOWRmdDRxbVRjMk52YjNSbGNrQmhiSFJoZG1semRHRXVZMjl0Q2c9PQEB",
		587: "bixhPXVzZXJAZXhhbXBsZS5jb20sAWhvc3Q9c2VydmVyLmV4YW1wbGUuY29tAXBvcnQ9NTg3AWF1dGg9QmVhcmVyIHZGOWRmdDRxbVRjMk52YjNSbGNrQmhiSFJoZG1semRHRXVZMjl0Q2c9PQEB",
	} {
		mechanism := NewOAuthBearerMechanism("user@example.com", "vF9dft4qmTc2Nvb3RlckBhbHRhdmlzdGEuY29tCg==")
		mechanism.Host = "server.example.com"
		mechanism.Port = port
		client := NewSaslClient("server.example.com", mechanism)
		response, err := client.Start()
		if err != nil {
			t.Fatal(err)
		}
		if string(response) != string(decodeBase64(t, expected)) {
			t.Fatalf("Response expected was %q, but got %q", decodeBase64(t, expected), response)
		}
		if !client.Complete() {
			t.Fatal("The negotiation should have completed")
		}
	}
}

func TestOAuthBearerOptionalFields(t *testing.T) {
	for _, v := range []struct{ username, authorizationID, expected string }{
		{"", "", "n,,\x01auth=Bearer token\x01\x01"},
		{"user", "", "n,a=user,\x01auth=Bearer token\x01\x01"},
		{"user", "authId", "n,a=authId,\x01auth=Bearer token\x01\x01"},
		{"a=b,c", "", "n,a=a=3Db=2Cc,\x01auth=Bearer token\x01\x01"},
	} {
		client := NewSaslClient("localhost", NewOAuthBearerMechanism(v.username, "token"))
		client.GetConfig().AuthorizationID = v.authorizationID
		response, err := client.Start()
		if err != nil {
			t.Fatal(err)
		}
		if string(response) != v.expected {
			t.Fatalf("Response expected was %q, but got %q", v.expected, response)
		}
	}
}

// Example from the documentation of Gmail
func TestXOAuth2Example(t *testing.T) {
	expected := decodeBase64(t, "dXNlcj1zb21ldXNlckBleGFtcGxlLmNvbQFhdXRoPUJlYXJlciB5YTI5LnZGOWRmdDRxbVRjMk52YjNSbGNrQmhkSFJoZG1semRHRXVZMjl0Q2cBAQ==")
	client := NewSaslClient("localhost", NewXOAuth2Mechanism("someuser@example.com", "ya29.vF9dft4qmTc2Nvb3RlckBhdHRhdmlzdGEuY29tCg"))
	response, err := client.Start()
	if err != nil {
		t.Fatal(err)
	}
	if string(response) != string(expected) {
		t.Fatalf("Response expected was %q, but got %q", expected, response)
	}
	if !client.Complete() {
		t.Fatal("The negotiation should have completed")
	}
}

func TestXOAuth2AuthorizationID(t *testing.T) {
	client := NewSaslClient("localhost", NewXOAuth2Mechanism("user", "token"))
	client.GetConfig().AuthorizationID = "authId"
	response, err := client.Start()
	if err != nil {
		t.Fatal(err)
	}
	if expected := "user=authId\x01auth=Bearer token\x01\x01"; string(response) != expected {
		t.Fatalf("Response expected was %q, but got %q", expected, response)
	}
}

func TestOAuthErrors(t *testing.T) {
	bearer := func() Mechanism { return NewOAuthBearerMechanism("user", "token") }
	xoauth2 := func() Mechanism { return NewXOAuth2Mechanism("user", "token") }
	for _, v := range []struct {
		newMechanism func() Mechanism
		challenge    string
		response     string
		expected     OAuthError
	}{
		// RFC 7628, section 4.3
		{
			bearer,
			`{"status":"invalid_token","scope":"example_scope","openid-configuration":"https://example.com/.well-known/openid-config"}`,
			"\x01",
			OAuthError{Status: "invalid_token", Scope: "example_scope", OpenIDConfiguration: "https://example.com/.well-known/openid-config"},
		},
		// Documentation of Gmail
		{
			xoauth2,
			string(decodeBase64(t, "eyJzdGF0dXMiOiI0MDEiLCJzY2hlbWVzIjoiYmVhcmVyIG1hYyIsInNjb3BlIjoiaHR0cHM6Ly9tYWlsLmdvb2dsZS5jb20vIn0K")),
			"",
			OAuthError{Status: "401", Scope: "https://mail.google.com/"},
		},
		// The rest of the fields are still useful if there is one with another type
		{bearer, `{"status":401,"scope":"example_scope"}`, "\x01", OAuthError{Scope: "example_scope"}},
		{bearer, "not json", "\x01", OAuthError{}},
	} {
		client := NewSaslClient("localhost", v.newMechanism())
		if _, err := client.Start(); err != nil {
			t.Fatal(err)
		}
		response, err := client.Step([]byte(v.challenge))
		var oauthErr *OAuthError
		if !errors.As(err, &oauthErr) {
			t.Fatalf("Expected an OAuthError for %q, but got %v", v.challenge, err)
		}
		if oauthErr.Status != v.expected.Status || oauthErr.Scope != v.expected.Scope || oauthErr.OpenIDConfiguration != v.expected.OpenIDConfiguration {
			t.Fatalf("Expected %+v, but got %+v", v.expected, *oauthErr)
		}
		if expected := "the server rejected the token: " + strings.TrimSpace(v.challenge); err.Error() != expected {
			t.Fatalf("Expected the message %q, but got %q", expected, err)
		}
		if response == nil || string(response) != v.response {
			t.Fatalf("Expected the response %q to end the negotiation, but got %#v", v.response, response)
		}
		if client.Complete() {
			t.Fatal("Client can't be complete if the token was rejected")
		}
	}
}

func TestOAuthSeparatorInFields(t *testing.T) {
	withHost := NewOAuthBearerMechanism("user", "token")
	withHost.Host = "localhost\x01auth=Bearer other"
	withIdentity, withIdentity2 := NewOAuthBearerMechanism("user", "token"), NewXOAuth2Mechanism("user", "token")
	withIdentity.getConfig().AuthorizationID = "authId\x01auth=Bearer other"
	withIdentity2.getConfig().AuthorizationID = "authId\x01auth=Bearer other"
	for _, mechanism := range []Mechanism{
		NewOAuthBearerMechanism("user\x01auth=Bearer other", "token"),
		NewOAuthBearerMechanism("user", "token\x01"),
		withHost,
		withIdentity,
		withIdentity2,
		NewXOAuth2Mechanism("user\x01auth=Bearer other", "token"),
		NewXOAuth2Mechanism("user", "token\x01"),
	} {
		client := NewSaslClient("localhost", mechanism)
		if response, err := client.Start(); err == nil {
			t.Fatalf("Expected an error, but got the response %q", response)
		}
		if client.Complete() {
			t.Fatal("Client can't be complete if there was an error")
		}
	}
}

// If the protocol doesn't have an initial response, the server sends an empty
// challenge to ask for it
func TestOAuthEmptyChallenge(t *testing.T) {
	for _, mechanism := range []Mechanism{NewOAuthBearerMechanism("user", "token"), NewXOAuth2Mechanism("user", "token")} {
		client := NewSaslClient("localhost", mechanism)
		expected, err := client.Start()
		if err != nil {
			t.Fatal(err)
		}
		response, err := client.Step([]byte{})
		if err != nil {
			t.Fatal(err)
		}
		if string(response) != string(expected) {
			t.Fatalf("Response expected was %q, but got %q", expected, response)
		}
	}
}

func TestOAuthDispose(t *testing.T) {
	bearer, xoauth2 := NewOAuthBearerMechanism("user", "token"), NewXOAuth2Mechanism("user", "token")
	NewSaslClient("localhost", bearer).Dispose()
	NewSaslClient("localhost", xoauth2).Dispose()
	if bearer.token != "" || xoauth2.token != "" {
		t.Fatal("Dispose should remove the token")
	}
}
