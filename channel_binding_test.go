package gosasl

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestTLSChannelBinding(t *testing.T) {
	for version, expected := range map[uint16]string{
		tls.VersionTLS12: "tls-unique",
		tls.VersionTLS13: "tls-exporter",
	} {
		// Both ends of the connection should get the same value
		bindings := make(chan *ChannelBinding, 1)
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			binding, err := NewTLSChannelBinding(*r.TLS)
			if err != nil {
				t.Error(err)
			}
			bindings <- binding
		}))
		server.TLS = &tls.Config{MaxVersion: version}
		server.StartTLS()
		defer server.Close()

		var previous []byte
		for i := 0; i < 2; i++ {
			client := server.Client()
			client.CloseIdleConnections()
			response, err := client.Get(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			response.Body.Close()
			actual, err := NewTLSChannelBinding(*response.TLS)
			if err != nil {
				t.Fatal(err)
			}
			serverBinding := <-bindings
			if serverBinding == nil {
				t.Fatal("The server should have a channel binding")
			}
			if actual.Type != expected || serverBinding.Type != expected {
				t.Fatalf("Expected the type %s, but got %s in the client and %s in the server", expected, actual.Type, serverBinding.Type)
			}
			if len(actual.Data) == 0 || !bytes.Equal(actual.Data, serverBinding.Data) {
				t.Fatalf("The client has %x and the server %x for %s", actual.Data, serverBinding.Data, expected)
			}
			if bytes.Equal(actual.Data, previous) {
				t.Fatalf("The %s of two connections should be different", expected)
			}
			previous = actual.Data

			endPoint, err := NewTLSServerEndPointBinding(*response.TLS)
			if err != nil {
				t.Fatal(err)
			}
			hash := sha256.Sum256(server.Certificate().Raw)
			if endPoint.Type != "tls-server-end-point" || !bytes.Equal(endPoint.Data, hash[:]) {
				t.Fatalf("Unexpected channel binding %s with %x", endPoint.Type, endPoint.Data)
			}
		}
	}
}

func TestTLSServerEndPointHash(t *testing.T) {
	raw := []byte("certificate")
	hash256, hash384, hash512 := sha256.Sum256(raw), sha512.Sum384(raw), sha512.Sum512(raw)
	for algorithm, expected := range map[x509.SignatureAlgorithm][]byte{
		x509.MD5WithRSA:       hash256[:],
		x509.SHA1WithRSA:      hash256[:],
		x509.ECDSAWithSHA1:    hash256[:],
		x509.SHA256WithRSA:    hash256[:],
		x509.SHA256WithRSAPSS: hash256[:],
		x509.ECDSAWithSHA256:  hash256[:],
		x509.SHA384WithRSA:    hash384[:],
		x509.SHA384WithRSAPSS: hash384[:],
		x509.ECDSAWithSHA384:  hash384[:],
		x509.SHA512WithRSA:    hash512[:],
		x509.SHA512WithRSAPSS: hash512[:],
		x509.ECDSAWithSHA512:  hash512[:],
		// The hash isn't defined for these ones
		x509.PureEd25519:               nil,
		x509.UnknownSignatureAlgorithm: nil,
	} {
		binding, err := NewTLSServerEndPointBinding(tls.ConnectionState{
			PeerCertificates: []*x509.Certificate{{Raw: raw, SignatureAlgorithm: algorithm}},
		})
		if expected == nil {
			if err == nil {
				t.Fatalf("Expected an error for %s, but got %x", algorithm, binding.Data)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(binding.Data, expected) {
			t.Fatalf("Expected %x for %s, but got %x", expected, algorithm, binding.Data)
		}
	}
}

func TestTLSChannelBindingNotAvailable(t *testing.T) {
	for name, state := range map[string]tls.ConnectionState{
		"without a handshake":     {Version: tls.VersionTLS13},
		"for a resumed session":   {HandshakeComplete: true, Version: tls.VersionTLS12},
		"for an empty connection": {},
	} {
		if binding, err := NewTLSChannelBinding(state); err == nil {
			t.Fatalf("Expected an error %s, but got %v", name, binding)
		}
	}
	if binding, err := NewTLSServerEndPointBinding(tls.ConnectionState{HandshakeComplete: true}); err == nil {
		t.Fatalf("Expected an error without a certificate, but got %v", binding)
	}
}
