//go:build go1.24
// +build go1.24

package gosasl

import "testing"

func TestScramSHA3(t *testing.T) {
	binding := &ChannelBinding{Type: "tls-exporter", Data: make([]byte, 32)}
	for i := range binding.Data {
		binding.Data[i] = byte(i)
	}

	// The draft of these mechanisms doesn't have examples. They were generated with a
	// script in Python that also produces the one in RFC 7677.
	for _, v := range []struct {
		name        string
		mechanism   *ScramMechanism
		first       string
		final       string
		serverFinal string
	}{
		{
			name:        "SCRAM-SHA3-512",
			mechanism:   NewScramSHA3_512Mechanism("user", "pencil"),
			first:       "n,,n=user,r=" + scramNonce,
			final:       "c=biws,r=" + scramServerNonce + ",p=37RsC22bKqUDfdmJ5ojfviHvJllSdNm2pyi9QVvIdOiHyF0wT3YozEvf3gshtz82VmdOVhubuDdqfxM+xQZ5hg==",
			serverFinal: "v=edmhgVenO1ZjN28/CvW/bI1M7pSbZXyvB7z136xUDz/Do6nvzXZoBNJx5pQQ+Vt/7PT3yGAf9Yv6CyHFeT9wIA==",
		},
		{
			name:        "SCRAM-SHA3-512-PLUS",
			mechanism:   NewScramSHA3_512PlusMechanism("user", "pencil", binding),
			first:       "p=tls-exporter,,n=user,r=" + scramNonce,
			final:       "c=cD10bHMtZXhwb3J0ZXIsLAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f,r=" + scramServerNonce + ",p=DOUE2RgMTP/e9660R/rOXAos7JZa15pSdWL6Jfzb0inQWBlVyB+pqe7WvW3cibuUTQmM9EvSAGokmkNwjgCTig==",
			serverFinal: "v=KPtTDxfyeCK/poxJkSctf2yAxl+Zwynv+FYywhs15ovprebaxLzlIrvyBNRRWn25mGUM/5U0jC0935ex10Tf6w==",
		},
	} {
		client := NewSaslClient("localhost", v.mechanism)
		response, err := v.mechanism.sendUsername(scramNonce)
		if err != nil {
			t.Fatalf("%s: %v", v.name, err)
		}
		if string(response) != v.first {
			t.Fatalf("%s: the first message should be %q, but got %q", v.name, v.first, response)
		}
		response, err = client.Step([]byte(scramChallenge))
		if err != nil {
			t.Fatalf("%s: %v", v.name, err)
		}
		if string(response) != v.final {
			t.Fatalf("%s: the final message should be %q, but got %q", v.name, v.final, response)
		}
		if _, err := client.Step([]byte(v.serverFinal)); err != nil {
			t.Fatalf("%s: %v", v.name, err)
		}
		if !client.Complete() {
			t.Fatalf("%s: the negotiation should have completed", v.name)
		}
	}
}
