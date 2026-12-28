package gosasl

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// oauthSeparator goes between the fields of the messages, and there is no way to
// escape it
const oauthSeparator = "\x01"

// OAuthError is returned by Step if the server rejects the token
type OAuthError struct {
	// Status is the error code, for example invalid_token
	Status string `json:"status"`
	// Scope is the one the token needs to access the server. It's optional.
	Scope string `json:"scope"`
	// OpenIDConfiguration is the URL that describes how to get a token. It's optional.
	OpenIDConfiguration string `json:"openid-configuration"`

	message string
}

func newOAuthError(challenge []byte) *OAuthError {
	err := &OAuthError{message: strings.TrimSpace(string(challenge))}
	// If it isn't the expected JSON the message is still useful by itself
	_ = json.Unmarshal(challenge, err)
	return err
}

// Error returns the message as it was sent by the server
func (e *OAuthError) Error() string {
	return "the server rejected the token: " + e.message
}

// checkOAuthFields returns an error if a field would be read by the server as more
// than one
func checkOAuthFields(fields ...string) error {
	for _, field := range fields {
		if strings.Contains(field, oauthSeparator) {
			return fmt.Errorf("the username, the token and the host can't contain the character %q", oauthSeparator)
		}
	}
	return nil
}

// oauthIdentity returns the user to send to the server. There is only one field for
// it, so the AuthorizationID replaces the username.
func oauthIdentity(config *MechanismConfig, username string) string {
	if config.AuthorizationID != "" {
		return config.AuthorizationID
	}
	return username
}

// OAuthBearerMechanism corresponds to OAUTHBEARER SASL mechanism (RFC 7628). The
// token is sent in the clear, so it should only be used with TLS.
//
// If the server rejects the token Step returns an *OAuthError. It also returns the
// response that ends the negotiation, it only has to be sent if the connection is
// going to be used after that.
type OAuthBearerMechanism struct {
	noSecurityLayer
	mechanismConfig *MechanismConfig
	username        string
	token           string

	// Host and Port are the ones of the server the client is connected to. They are
	// optional, and there are servers that reject the token if they are present.
	Host string
	Port int
}

// NewOAuthBearerMechanism returns a new OAuthBearerMechanism. The username can be
// empty if the server only needs the token. If there is an AuthorizationID it's sent
// instead of the username.
func NewOAuthBearerMechanism(username string, token string) *OAuthBearerMechanism {
	return &OAuthBearerMechanism{
		mechanismConfig: newDefaultConfig("OAUTHBEARER"),
		username:        username,
		token:           token,
	}
}

func (m *OAuthBearerMechanism) start() ([]byte, error) {
	return m.step(nil)
}

// step returns the message with the token. An empty challenge only means that the
// server is waiting for it, any other is an error.
func (m *OAuthBearerMechanism) step(challenge []byte) ([]byte, error) {
	m.mechanismConfig.complete = false
	if len(challenge) != 0 {
		return []byte(oauthSeparator), newOAuthError(challenge)
	}

	authID := oauthIdentity(m.mechanismConfig, m.username)
	if err := checkOAuthFields(authID, m.token, m.Host); err != nil {
		return nil, err
	}

	message := gs2Header("n", authID) + oauthSeparator
	if m.Host != "" {
		message += "host=" + m.Host + oauthSeparator
	}
	if m.Port != 0 {
		message += "port=" + strconv.Itoa(m.Port) + oauthSeparator
	}
	message += "auth=Bearer " + m.token + oauthSeparator + oauthSeparator
	m.mechanismConfig.complete = true
	return []byte(message), nil
}

func (m *OAuthBearerMechanism) dispose() {
	m.token = ""
}

func (m *OAuthBearerMechanism) getConfig() *MechanismConfig {
	return m.mechanismConfig
}

// XOAuth2Mechanism corresponds to XOAUTH2 SASL mechanism. It isn't a standard, but
// it's the one that Gmail and Outlook support. The token is sent in the clear, so
// it should only be used with TLS.
//
// The errors are returned in the same way as in OAuthBearerMechanism.
type XOAuth2Mechanism struct {
	noSecurityLayer
	mechanismConfig *MechanismConfig
	username        string
	token           string
}

// NewXOAuth2Mechanism returns a new XOAuth2Mechanism. If there is an AuthorizationID
// it's sent instead of the username.
func NewXOAuth2Mechanism(username string, token string) *XOAuth2Mechanism {
	return &XOAuth2Mechanism{
		mechanismConfig: newDefaultConfig("XOAUTH2"),
		username:        username,
		token:           token,
	}
}

func (m *XOAuth2Mechanism) start() ([]byte, error) {
	return m.step(nil)
}

func (m *XOAuth2Mechanism) step(challenge []byte) ([]byte, error) {
	m.mechanismConfig.complete = false
	if len(challenge) != 0 {
		// Unlike in OAUTHBEARER, the response that ends the negotiation is empty
		return []byte{}, newOAuthError(challenge)
	}
	authID := oauthIdentity(m.mechanismConfig, m.username)
	if err := checkOAuthFields(authID, m.token); err != nil {
		return nil, err
	}

	message := "user=" + authID + oauthSeparator + "auth=Bearer " + m.token + oauthSeparator + oauthSeparator
	m.mechanismConfig.complete = true
	return []byte(message), nil
}

func (m *XOAuth2Mechanism) dispose() {
	m.token = ""
}

func (m *XOAuth2Mechanism) getConfig() *MechanismConfig {
	return m.mechanismConfig
}
