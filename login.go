package gosasl

import "fmt"

// LoginMechanism corresponds to LOGIN SASL mechanism. It's not secure: it sends the
// password in the clear, so it should only be used with TLS. It's also obsolete, so it
// should only be used if the server doesn't support another mechanism.
//
// It can't act as another user, so an AuthorizationID that isn't the username is an
// error.
type LoginMechanism struct {
	noSecurityLayer
	mechanismConfig *MechanismConfig
	username        string
	password        string
	usernameSent    bool
}

// NewLoginMechanism returns a new LoginMechanism. LOGIN is not secure, it should only
// be used with TLS.
func NewLoginMechanism(username string, password string) *LoginMechanism {
	return &LoginMechanism{
		mechanismConfig: newDefaultConfig("LOGIN"),
		username:        username,
		password:        password,
	}
}

func (m *LoginMechanism) start() ([]byte, error) {
	m.mechanismConfig.complete = false
	m.usernameSent = false
	return nil, m.mechanismConfig.checkAuthorizationID(m.username)
}

// step sends the username and then the password. The challenges are ignored
// because each server uses a different text to ask for them.
func (m *LoginMechanism) step([]byte) ([]byte, error) {
	if m.mechanismConfig.complete {
		return nil, fmt.Errorf("unexpected challenge, the password was already sent")
	}
	if !m.usernameSent {
		if err := m.mechanismConfig.checkAuthorizationID(m.username); err != nil {
			return nil, err
		}
		m.usernameSent = true
		return []byte(m.username), nil
	}
	m.mechanismConfig.complete = true
	return []byte(m.password), nil
}

func (m *LoginMechanism) dispose() {
	m.password = ""
}

func (m *LoginMechanism) getConfig() *MechanismConfig {
	return m.mechanismConfig
}
