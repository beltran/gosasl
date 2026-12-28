package gosasl

import (
	"regexp"
	"strings"
	"testing"
)

const (
	scramNonce       = "rOprNGfwEbeRWgbNEkqO"
	scramServerNonce = scramNonce + "%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0"
	scramChallenge   = "r=" + scramServerNonce + ",s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096"
)

func TestScramMechanism(t *testing.T) {
	binding := &ChannelBinding{Type: "tls-exporter", Data: make([]byte, 32)}
	for i := range binding.Data {
		binding.Data[i] = byte(i)
	}
	plusNotOffered := NewScramSHA256Mechanism("user", "pencil")
	plusNotOffered.PlusNotOffered = true

	// There are only examples of SCRAM-SHA-1 and SCRAM-SHA-256 without channel binding
	// in the RFCs. The rest were generated with a script in Python that also produces
	// the ones in the RFCs.
	for _, v := range []struct {
		name            string
		mechanism       *ScramMechanism
		authorizationID string
		nonce           string
		first           string
		challenge       string
		final           string
		serverFinal     string
	}{
		{
			name:        "RFC 5802, section 5",
			mechanism:   NewScramSHA1Mechanism("user", "pencil"),
			nonce:       "fyko+d2lbbFgONRv9qkxdawL",
			first:       "n,,n=user,r=fyko+d2lbbFgONRv9qkxdawL",
			challenge:   "r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,s=QSXCR+Q6sek8bf92,i=4096",
			final:       "c=biws,r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,p=v0X8v3Bz2T0CJGbJQyF0X+HI4Ts=",
			serverFinal: "v=rmF9pqV8S7suAoZWja4dJRkFsKQ=",
		},
		{
			name:        "RFC 7677, section 3",
			mechanism:   NewScramSHA256Mechanism("user", "pencil"),
			nonce:       scramNonce,
			first:       "n,,n=user,r=" + scramNonce,
			challenge:   scramChallenge,
			final:       "c=biws,r=" + scramServerNonce + ",p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=",
			serverFinal: "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=",
		},
		{
			name:        "SCRAM-SHA-512",
			mechanism:   NewScramSHA512Mechanism("user", "pencil"),
			nonce:       scramNonce,
			first:       "n,,n=user,r=" + scramNonce,
			challenge:   scramChallenge,
			final:       "c=biws,r=" + scramServerNonce + ",p=gMGXRcevScNtxZ6/8lQYpGtnsNAc3mGcmNomv+xnoOMw+3R2xNJdMNnzMlTN8PPC6wdp6dybEmDYXYTxwnYPJQ==",
			serverFinal: "v=ZQnYEgWQMFmmsM8aQMF0nDDCy/AgCzkwk8CmMZYcMg0vSVlKDanekLtifDSeVGT4+5ZxXnJq199RVG2rR7N7Zw==",
		},
		{
			name:        "SCRAM-SHA-1-PLUS",
			mechanism:   NewScramSHA1PlusMechanism("user", "pencil", binding),
			nonce:       scramNonce,
			first:       "p=tls-exporter,,n=user,r=" + scramNonce,
			challenge:   scramChallenge,
			final:       "c=cD10bHMtZXhwb3J0ZXIsLAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f,r=" + scramServerNonce + ",p=/QKgZNBHelOsjZPTvucb5s4VtQE=",
			serverFinal: "v=tK3UShY5jkJWC9Q52aNEU6Ba6Is=",
		},
		{
			name:        "SCRAM-SHA-256-PLUS",
			mechanism:   NewScramSHA256PlusMechanism("user", "pencil", binding),
			nonce:       scramNonce,
			first:       "p=tls-exporter,,n=user,r=" + scramNonce,
			challenge:   scramChallenge,
			final:       "c=cD10bHMtZXhwb3J0ZXIsLAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f,r=" + scramServerNonce + ",p=QC6CS20quADQRb3mT99YUH+n3VJxUvzuK0K0E1Vrs2M=",
			serverFinal: "v=2GiAgapEppLVlUXbxUDksL3VgYHzuqiK5tR4mhJGgvs=",
		},
		{
			name:        "SCRAM-SHA-512-PLUS",
			mechanism:   NewScramSHA512PlusMechanism("user", "pencil", binding),
			nonce:       scramNonce,
			first:       "p=tls-exporter,,n=user,r=" + scramNonce,
			challenge:   scramChallenge,
			final:       "c=cD10bHMtZXhwb3J0ZXIsLAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f,r=" + scramServerNonce + ",p=jVaGV/PIJ7hgkpxV9a1jdpzyYkHQH9gW6fn3DbAL2oEA+5w4CCSJjoq8G37bn2FsGaVEMsk4kiHRqMUoN/aiiA==",
			serverFinal: "v=bTvxua5nsJsvSd2bk+1WbSe84MBgjkACQPOqiN7MhTBLYxVX2QUqwET2NLcZEv2CfexR6NbAMluKltOEs5vLYw==",
		},
		{
			name:        "PLUS not offered by the server",
			mechanism:   plusNotOffered,
			nonce:       scramNonce,
			first:       "y,,n=user,r=" + scramNonce,
			challenge:   scramChallenge,
			final:       "c=eSws,r=" + scramServerNonce + ",p=FoqiHTtQEDE8lz1CdaEe3tK4mS+iMDTl77SPyDS53DY=",
			serverFinal: "v=dI4KpiQJwBr1+V+K6U1dA6l6I4I9DUNXWND4pcpRU3U=",
		},
		{
			// The space and the tilde are the first and the last printable characters
			name:            "authorization identity and escaped characters",
			mechanism:       NewScramSHA256Mechanism("us er~,a=", " pen,cil=~"),
			authorizationID: "ad,min=",
			nonce:           scramNonce,
			first:           "n,a=ad=2Cmin=3D,n=us er~=2Ca=3D,r=" + scramNonce,
			challenge:       scramChallenge,
			final:           "c=bixhPWFkPTJDbWluPTNELA==,r=" + scramServerNonce + ",p=CBo7XmnsWAH9teaYMA6d5kL4iFlJu6qYB5rXI+zRzQA=",
			serverFinal:     "v=Dyg8dDU2H6AGAdmeoT9LDF9c/alUhXzIUnrmnGcwjyM=",
		},
	} {
		client := NewSaslClient("localhost", v.mechanism)
		client.GetConfig().AuthorizationID = v.authorizationID
		// Same as Start, but the nonce isn't random
		response, err := v.mechanism.sendUsername(v.nonce)
		if err != nil {
			t.Fatalf("%s: %v", v.name, err)
		}
		if string(response) != v.first {
			t.Fatalf("%s: the first message should be %q, but got %q", v.name, v.first, response)
		}
		response, err = client.Step([]byte(v.challenge))
		if err != nil {
			t.Fatalf("%s: %v", v.name, err)
		}
		if string(response) != v.final {
			t.Fatalf("%s: the final message should be %q, but got %q", v.name, v.final, response)
		}
		if client.Complete() {
			t.Fatalf("%s: client can't be complete until the server is authenticated", v.name)
		}
		response, err = client.Step([]byte(v.serverFinal))
		if err != nil {
			t.Fatalf("%s: %v", v.name, err)
		}
		// Some protocols need it to end the negotiation, it can't be nil
		if response == nil || len(response) != 0 {
			t.Fatalf("%s: response should be empty and not nil, instead: %#v", v.name, response)
		}
		if !client.Complete() {
			t.Fatalf("%s: the negotiation should have completed", v.name)
		}
		if _, err := client.Step([]byte(v.serverFinal)); err == nil {
			t.Fatalf("%s: expected an error for a challenge after the end", v.name)
		}
	}
}

func TestScramStart(t *testing.T) {
	client := NewSaslClient("localhost", NewScramSHA256Mechanism("user", "pencil"))
	expected := regexp.MustCompile(`\An,,n=user,r=[0-9a-f]{32}\z`)
	seen := map[string]bool{}
	// An empty challenge is how the server asks for the first message
	for _, f := range []func() ([]byte, error){
		client.Start,
		client.Start,
		func() ([]byte, error) { return client.Step(nil) },
		func() ([]byte, error) { return client.Step([]byte{}) },
	} {
		response, err := f()
		if err != nil {
			t.Fatal(err)
		}
		if !expected.Match(response) {
			t.Fatalf("Unexpected first message %q", response)
		}
		if seen[string(response)] {
			t.Fatalf("The nonce should be different each time, got %q again", response)
		}
		seen[string(response)] = true
		if client.Complete() {
			t.Fatal("Client can't be complete after the first message")
		}
	}
}

func TestScramInvalidChallenge(t *testing.T) {
	for _, challenge := range []string{
		"garbage",
		",,,",
		"r=" + scramServerNonce,
		"r=" + scramServerNonce + ",s=W22ZaJ0SNY7soEsUEjb6gQ==",
		"r=" + scramServerNonce + ",i=4096,s=W22ZaJ0SNY7soEsUEjb6gQ==",
		"r=" + scramServerNonce + ",s=not base64,i=4096",
		"r=" + scramServerNonce + ",s=W22ZaJ0SNY7soEsUEjb6gQ==,i=many",
		"r=" + scramServerNonce + ",s=W22ZaJ0SNY7soEsUEjb6gQ==,i=-4096",
		// Not enough iterations, and more than the ones that can be calculated
		"r=" + scramServerNonce + ",s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4095",
		"r=" + scramServerNonce + ",s=W22ZaJ0SNY7soEsUEjb6gQ==,i=2147483647",
		// The nonce isn't the one from the client
		"r=other,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096",
		"r=,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096",
		// An extension that is mandatory to support
		"m=extension," + scramChallenge,
		"e=other-error",
	} {
		mechanism := NewScramSHA256Mechanism("user", "pencil")
		client := NewSaslClient("localhost", mechanism)
		if _, err := mechanism.sendUsername(scramNonce); err != nil {
			t.Fatal(err)
		}
		if response, err := client.Step([]byte(challenge)); err == nil || response != nil {
			t.Fatalf("Expected only an error for challenge %q, but got %q", challenge, response)
		}
		if client.Complete() {
			t.Fatal("Client can't be complete after an error")
		}
	}

	// The optional extensions are ignored
	mechanism := NewScramSHA256Mechanism("user", "pencil")
	if _, err := mechanism.sendUsername(scramNonce); err != nil {
		t.Fatal(err)
	}
	if _, err := NewSaslClient("localhost", mechanism).Step([]byte(scramChallenge + ",x=extension")); err != nil {
		t.Fatal(err)
	}
}

func TestScramChallengeBeforeStart(t *testing.T) {
	client := NewSaslClient("localhost", NewScramSHA256Mechanism("user", "pencil"))
	if response, err := client.Step([]byte(scramChallenge)); err == nil {
		t.Fatalf("Expected an error without a first message, but got %q", response)
	}
}

func TestScramServerNotAuthenticated(t *testing.T) {
	for _, challenge := range []string{
		"",
		"garbage",
		"v=",
		"v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G5=",
		"e=invalid-proof",
		"e=invalid-proof,v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=",
	} {
		mechanism := NewScramSHA256Mechanism("user", "pencil")
		client := NewSaslClient("localhost", mechanism)
		if _, err := mechanism.sendUsername(scramNonce); err != nil {
			t.Fatal(err)
		}
		if _, err := client.Step([]byte(scramChallenge)); err != nil {
			t.Fatal(err)
		}
		response, err := client.Step([]byte(challenge))
		if err == nil || response != nil {
			t.Fatalf("Expected only an error for the final message %q, but got %#v", challenge, response)
		}
		if strings.HasPrefix(challenge, "e=") && !strings.Contains(err.Error(), "invalid-proof") {
			t.Fatalf("The error should have the reason given by the server, got %v", err)
		}
		if client.Complete() {
			t.Fatal("Client can't be complete if the server isn't authenticated")
		}
	}
}

func TestScramIterationLimits(t *testing.T) {
	mechanism := NewScramSHA256Mechanism("user", "pencil")
	client := NewSaslClient("localhost", mechanism)
	challenge := []byte("r=" + scramServerNonce + ",s=W22ZaJ0SNY7soEsUEjb6gQ==,i=1000")
	if _, err := mechanism.sendUsername(scramNonce); err != nil {
		t.Fatal(err)
	}
	mechanism.MinIterations, mechanism.MaxIterations = 1, 999
	if _, err := client.Step(challenge); err == nil {
		t.Fatal("Expected an error for more iterations than the maximum")
	}
	mechanism.MaxIterations = 1000
	if _, err := client.Step(challenge); err != nil {
		t.Fatal(err)
	}
}

func TestScramInvalidCredentials(t *testing.T) {
	for _, username := range []string{"", "jos\u00e9", "us\x1fer", "us\x7fer", "us\xffer"} {
		client := NewSaslClient("localhost", NewScramSHA256Mechanism(username, "pencil"))
		if response, err := client.Start(); err == nil {
			t.Fatalf("Expected an error for the username %q, but got %q", username, response)
		}
	}

	for _, password := range []string{"secret\u00f1", "secret\x1f", "secret\x7f", "secret\xff"} {
		client := NewSaslClient("localhost", NewScramSHA256Mechanism("user", password))
		response, err := client.Start()
		if err == nil {
			t.Fatalf("Expected an error for the password %q, but got %q", password, response)
		}
		if strings.Contains(err.Error(), "secret") {
			t.Fatalf("The error can't have the password, got %v", err)
		}
	}
}

func TestScramPlusWithoutChannelBinding(t *testing.T) {
	for _, mechanism := range []*ScramMechanism{
		NewScramSHA1PlusMechanism("user", "pencil", nil),
		NewScramSHA256PlusMechanism("user", "pencil", nil),
		NewScramSHA512PlusMechanism("user", "pencil", nil),
	} {
		if response, err := NewSaslClient("localhost", mechanism).Start(); err == nil {
			t.Fatalf("Expected an error without a channel binding, but got %q", response)
		}
	}
}

func TestScramDispose(t *testing.T) {
	mechanism := NewScramSHA256Mechanism("user", "pencil")
	NewSaslClient("localhost", mechanism).Dispose()
	if mechanism.password != "" {
		t.Fatal("Dispose should remove the password")
	}
}
