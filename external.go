package gosasl

// ExternalMechanism corresponds to EXTERNAL SASL mechanism. The server gets the
// credentials by other means, usually from the certificate that the client sent
// to establish the TLS connection.
type ExternalMechanism struct {
	noSecurityLayer
	mechanismConfig *MechanismConfig
}

// NewExternalMechanism returns a new ExternalMechanism
func NewExternalMechanism() *ExternalMechanism {
	return &ExternalMechanism{
		mechanismConfig: newDefaultConfig("EXTERNAL"),
	}
}

func (m *ExternalMechanism) start() ([]byte, error) {
	return m.step(nil)
}

// step returns the identity to act as. If there isn't any the response is empty
// instead of nil, because it still has to be sent.
func (m *ExternalMechanism) step([]byte) ([]byte, error) {
	m.mechanismConfig.complete = true
	return []byte(m.mechanismConfig.AuthorizationID), nil
}

func (m *ExternalMechanism) dispose() {}

func (m *ExternalMechanism) getConfig() *MechanismConfig {
	return m.mechanismConfig
}
