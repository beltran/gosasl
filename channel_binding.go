package gosasl

import (
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"fmt"
)

// ChannelBinding identifies a TLS connection. The SCRAM mechanisms that end in PLUS
// use it to make sure that the client and the server are at both ends of the same
// connection, and there is nobody in the middle.
type ChannelBinding struct {
	// Type is the name of the channel binding, for example tls-exporter
	Type string
	// Data is the value for this connection
	Data []byte
}

// NewTLSChannelBinding returns the default ChannelBinding of a connection. This is
// tls-exporter for TLS 1.3 and tls-unique for the previous versions.
func NewTLSChannelBinding(state tls.ConnectionState) (*ChannelBinding, error) {
	if !state.HandshakeComplete {
		return nil, fmt.Errorf("the TLS handshake isn't complete")
	}
	if state.Version < tls.VersionTLS13 {
		if len(state.TLSUnique) == 0 {
			// It isn't secure in some of the resumed connections
			return nil, fmt.Errorf("tls-unique isn't available for this connection")
		}
		return &ChannelBinding{Type: "tls-unique", Data: state.TLSUnique}, nil
	}
	data, err := state.ExportKeyingMaterial("EXPORTER-Channel-Binding", []byte{}, 32)
	if err != nil {
		return nil, err
	}
	return &ChannelBinding{Type: "tls-exporter", Data: data}, nil
}

// NewTLSServerEndPointBinding returns a ChannelBinding with the hash of the
// certificate of the server, known as tls-server-end-point. It's for the servers
// that don't support the default one, for example the ones that are behind a proxy
// that handles TLS.
func NewTLSServerEndPointBinding(state tls.ConnectionState) (*ChannelBinding, error) {
	if len(state.PeerCertificates) == 0 {
		return nil, fmt.Errorf("the server didn't send a certificate")
	}
	certificate := state.PeerCertificates[0]

	// RFC 5929: the hash is the one used in the signature of the certificate, except
	// for MD5 and SHA-1 that are replaced by SHA-256
	var data []byte
	switch certificate.SignatureAlgorithm {
	case x509.MD5WithRSA, x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1,
		x509.SHA256WithRSA, x509.SHA256WithRSAPSS, x509.DSAWithSHA256, x509.ECDSAWithSHA256:
		hash := sha256.Sum256(certificate.Raw)
		data = hash[:]
	case x509.SHA384WithRSA, x509.SHA384WithRSAPSS, x509.ECDSAWithSHA384:
		hash := sha512.Sum384(certificate.Raw)
		data = hash[:]
	case x509.SHA512WithRSA, x509.SHA512WithRSAPSS, x509.ECDSAWithSHA512:
		hash := sha512.Sum512(certificate.Raw)
		data = hash[:]
	default:
		return nil, fmt.Errorf("tls-server-end-point isn't defined for a certificate signed with %s", certificate.SignatureAlgorithm)
	}
	return &ChannelBinding{Type: "tls-server-end-point", Data: data}, nil
}
