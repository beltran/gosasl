package gosasl

import "fmt"

// LoginMechanism corresponds to LOGIN SASL mechanism. It's obsolete, PLAIN should
// be used instead if the server supports it. Both send the password in the clear.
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

// NewLoginMechanism returns a new LoginMechanism
func NewLoginMechanism(username string, password string) *LoginMechanism {
	return &LoginMechanism{
		mechanismConfig: newDefaultConfig("LOGIN"),
		username:        username,
		password:        password,
	}
}

// checkAuthorizationID returns an error if it's another user. There is no way to
// send it, so the server would authenticate the wrong one.
func (m *LoginMechanism) checkAuthorizationID() error {
	id := m.mechanismConfig.AuthorizationID
	if id != "" && id != m.username {
		return fmt.Errorf("LOGIN can't act as another user, but the AuthorizationID is %q", id)
	}
	return nil
}

func (m *LoginMechanism) start() ([]byte, error) {
	m.mechanismConfig.complete = false
	m.usernameSent = false
	return nil, m.checkAuthorizationID()
}

// step sends the username and then the password. The challenges are ignored
// because each server uses a different text to ask for them.
func (m *LoginMechanism) step([]byte) ([]byte, error) {
	if m.mechanismConfig.complete {
		return nil, fmt.Errorf("unexpected challenge, the password was already sent")
	}
	if !m.usernameSent {
		if err := m.checkAuthorizationID(); err != nil {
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
