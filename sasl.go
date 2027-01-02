// Package gosasl is the client side of SASL (RFC 4422), the login that protocols like
// SMTP, LDAP or the one of Hive use. Create one of the mechanisms, and then a Client with
// NewSaslClient.
//
// GSSAPI, the mechanism for Kerberos, needs the build tag kerberos.
package gosasl

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
)

var (
	krbSPNHost = regexp.MustCompile(`\A[^/]+/(_HOST)([@/]|\z)`)
)

// DEFAULT_MAX_LENGTH is the max length that will be requested in the negotiation
// It can be set with gssapiMechanism.MaxLength = 1000
const DEFAULT_MAX_LENGTH = 16384000

// AUTH is the flag used for just basic auth, no confidentiality
var AUTH = "auth"

// AUTH_INT is the flag for authentication and integrity
var AUTH_INT = "auth-int"

// AUTH_CONF is the flag for authentication and confidentiality. It's
// the most secure option.
var AUTH_CONF = "auth-conf"

// QOP_TO_FLAG is a map that translates the name of the flag into the actual bit
// It can be used with gssapiMechanism.UserSelectQop = QOP_TO_FLAG[AUTH_CONF] | QOP_TO_FLAG[AUTH_INT]
var QOP_TO_FLAG = map[string]byte{
	AUTH:      1,
	AUTH_INT:  2,
	AUTH_CONF: 4,
}

// QOP is the byte that holds the QOP flags
type QOP []byte

// MechanismConfig is the configuration to use for mechanisms
type MechanismConfig struct {
	name               string
	score              int
	complete           bool
	hasInitialResponse bool
	allowsAnonymous    bool
	usesPlaintext      bool
	activeSafe         bool
	dictionarySafe     bool
	qop                QOP
	// AuthorizationID is the user to act as, if it isn't the one that logs in. It can
	// be set with client.GetConfig().AuthorizationID = "authorizationId"
	AuthorizationID string
}

// checkAuthorizationID returns an error if it's another user. It's for the mechanisms
// that have no way to send it, because the server would authenticate the wrong one.
func (c *MechanismConfig) checkAuthorizationID(username string) error {
	if c.AuthorizationID != "" && c.AuthorizationID != username {
		return fmt.Errorf("%s can't act as another user, but the AuthorizationID is %q", c.name, c.AuthorizationID)
	}
	return nil
}

// Mechanism is the common interface for all mechanisms
type Mechanism interface {
	start() ([]byte, error)
	step(challenge []byte) ([]byte, error)
	encode(outgoing []byte) ([]byte, error)
	decode(incoming []byte) ([]byte, error)
	dispose()
	getConfig() *MechanismConfig
}

// noSecurityLayer is embedded in the mechanisms that only authenticate, the data
// that comes after that is sent unchanged
type noSecurityLayer struct{}

func (noSecurityLayer) encode(outgoing []byte) ([]byte, error) {
	return outgoing, nil
}

func (noSecurityLayer) decode(incoming []byte) ([]byte, error) {
	return incoming, nil
}

// AnonymousMechanism corresponds to NONE/ Anonymous SASL mechanism
type AnonymousMechanism struct {
	config *MechanismConfig
}

// NewAnonymousMechanism returns a new AnonymousMechanism
func NewAnonymousMechanism() *AnonymousMechanism {
	return &AnonymousMechanism{
		config: newDefaultConfig("Anonymous"),
	}
}

func (m *AnonymousMechanism) start() ([]byte, error) {
	return m.step(nil)
}

func (m *AnonymousMechanism) step([]byte) ([]byte, error) {
	m.config.complete = true
	return []byte("Anonymous, None"), nil
}

func (m *AnonymousMechanism) encode(outgoing []byte) ([]byte, error) {
	return outgoing, nil
}

func (m *AnonymousMechanism) decode(incoming []byte) ([]byte, error) {
	return incoming, nil
}

func (m *AnonymousMechanism) dispose() {}

func (m *AnonymousMechanism) getConfig() *MechanismConfig {
	return m.config
}

// PlainMechanism corresponds to PLAIN SASL mechanism. It sends the password in the
// clear, so it should only be used with TLS.
type PlainMechanism struct {
	mechanismConfig *MechanismConfig
	identity        string
	username        string
	password        string
}

// NewPlainMechanism returns a new PlainMechanism
func NewPlainMechanism(username string, password string) *PlainMechanism {
	return &PlainMechanism{
		mechanismConfig: newDefaultConfig("PLAIN"),
		username:        username,
		password:        password,
	}
}

func (m *PlainMechanism) start() ([]byte, error) {
	return m.step(nil)
}

func (m *PlainMechanism) step(challenge []byte) ([]byte, error) {
	var authID string

	if m.mechanismConfig.AuthorizationID != "" {
		authID = m.mechanismConfig.AuthorizationID
	} else {
		authID = m.identity
	}
	NULL := "\x00"
	// It separates the values, so the server would read different ones
	if strings.Contains(authID+m.username+m.password, NULL) {
		return nil, fmt.Errorf("the username, the password and the AuthorizationID can't have a zero byte in PLAIN")
	}
	m.mechanismConfig.complete = true
	return []byte(fmt.Sprintf("%s%s%s%s%s", authID, NULL, m.username, NULL, m.password)), nil
}

func (m *PlainMechanism) encode(outgoing []byte) ([]byte, error) {
	return outgoing, nil
}

func (m *PlainMechanism) decode(incoming []byte) ([]byte, error) {
	return incoming, nil
}

func (m *PlainMechanism) dispose() {
	m.password = ""
}

func (m *PlainMechanism) getConfig() *MechanismConfig {
	return m.mechanismConfig
}

// CramMD5Mechanism corresponds to CRAM-MD5 SASL mechanism
//
// It can't act as another user, so an AuthorizationID that isn't the username is an
// error.
type CramMD5Mechanism struct {
	*PlainMechanism
}

// NewCramMD5Mechanism returns a new CramMD5Mechanism
func NewCramMD5Mechanism(username string, password string) *CramMD5Mechanism {
	plain := NewPlainMechanism(username, password)
	plain.mechanismConfig.name = "CRAM-MD5"
	return &CramMD5Mechanism{
		plain,
	}
}

// start must be defined here: the one promoted from PlainMechanism would call
// PlainMechanism.step and send the password in the clear.
func (m *CramMD5Mechanism) start() ([]byte, error) {
	return m.step(nil)
}

func (m *CramMD5Mechanism) step(challenge []byte) ([]byte, error) {
	if err := m.mechanismConfig.checkAuthorizationID(m.username); err != nil {
		return nil, err
	}
	if challenge == nil {
		return nil, nil
	}
	m.mechanismConfig.complete = true
	hash := hmac.New(md5.New, []byte(m.password))
	// hashed := make([]byte, hash.Size())
	_, err := hash.Write(challenge)
	if err != nil {
		return nil, err
	}
	return []byte(m.username + " " + hex.EncodeToString(hash.Sum(nil))), nil
}

// DigestMD5Mechanism corresponds to DIGEST-MD5 SASL mechanism
type DigestMD5Mechanism struct {
	mechanismConfig *MechanismConfig
	service         string
	identity        string
	username        string
	password        string
	host            string
	nonceCount      int
	cnonce          string
	nonce           string
	keyHash         string
	auth            string
}

// parseChallenge turns the challenge string into a map
func parseChallenge(challenge []byte) (map[string]string, error) {
	s := string(challenge)

	c := make(map[string]string)

	for {
		// Empty elements are allowed in the list of directives
		s = strings.TrimLeft(s, ", \t\r\n")
		sep := strings.IndexAny(s, "=,")
		if sep == -1 {
			return c, nil
		}
		if s[sep] == ',' {
			// Ignore directives without a value
			s = s[sep:]
			continue
		}
		key := strings.TrimSpace(s[:sep])
		s = strings.TrimLeft(s[sep+1:], " \t\r\n")

		if !strings.HasPrefix(s, "\"") {
			end := strings.Index(s, ",")
			if end == -1 {
				end = len(s)
			}
			c[key] = strings.TrimSpace(s[:end])
			s = s[end:]
			continue
		}

		// Quoted value, a backslash escapes the character after it
		var val []byte
		i := 1
		for i < len(s) && s[i] != '"' {
			if s[i] == '\\' && i+1 < len(s) {
				i++
			}
			val = append(val, s[i])
			i++
		}
		if i >= len(s) {
			return nil, fmt.Errorf("malformed challenge: unterminated quoted value")
		}
		c[key] = string(val)
		s = s[i+1:]
	}
}

// quote turns a value into a quoted string. strconv.Quote can't be used because
// it also escapes other characters, and \t is just a t for the server.
func quote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// supportsUTF8 returns true if the server sent the challenge in UTF-8 and accepts
// it in the response. Otherwise both of them are in ISO 8859-1.
func supportsUTF8(c map[string]string) bool {
	return strings.EqualFold(c["charset"], "utf-8")
}

// toLatin1 converts a string to ISO 8859-1. If it has characters that aren't in
// that charset the string is returned unchanged.
func toLatin1(s string) string {
	converted := make([]byte, 0, len(s))
	for _, r := range s {
		if r > 0xff {
			return s
		}
		converted = append(converted, byte(r))
	}
	return string(converted)
}

// NewDigestMD5Mechanism returns a new DigestMD5Mechanism
func NewDigestMD5Mechanism(service string, username string, password string) *DigestMD5Mechanism {
	return &DigestMD5Mechanism{
		mechanismConfig: newDefaultConfig("DIGEST-MD5"),
		service:         service,
		username:        username,
		password:        password,
	}
}

func (m *DigestMD5Mechanism) start() ([]byte, error) {
	return m.step(nil)
}

// newCnonce returns a random client nonce
func newCnonce() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func (m *DigestMD5Mechanism) authenticate(digestUri string, challengeMap map[string]string) error {
	a2String := ":" + digestUri

	if m.getHash(digestUri, a2String, challengeMap) != challengeMap["rspauth"] {
		return fmt.Errorf("authenticate failed")
	}
	return nil
}

func (m *DigestMD5Mechanism) getHash(digestUri string, a2String string, c map[string]string) string {
	// Create a1: HEX(H(H(username:realm:password):nonce:cnonce:authid))
	if m.keyHash == "" {
		// RFC 2831: the username and the password are hashed in ISO 8859-1 when
		// it's possible, even if they are sent in UTF-8. It doesn't say it for the
		// realm, but Java requires it and Cyrus SASL accepts it.
		realm := c["realm"]
		if supportsUTF8(c) {
			realm = toLatin1(realm)
		}
		x := toLatin1(m.username) + ":" + realm + ":" + toLatin1(m.password)
		byteKeyHash := md5.Sum([]byte(x))
		m.keyHash = string(byteKeyHash[:])
	}
	a1String := []string{
		m.keyHash,
		m.nonce,
		m.cnonce,
	}

	if len(m.mechanismConfig.AuthorizationID) != 0 {
		a1String = append(a1String, m.mechanismConfig.AuthorizationID)
	}

	h1 := md5.Sum([]byte(strings.Join(a1String, ":")))
	a1 := hex.EncodeToString(h1[:])

	h2 := md5.Sum([]byte(a2String))
	a2 := hex.EncodeToString(h2[:])

	// Set nonce count nc
	nc := fmt.Sprintf("%08x", m.nonceCount)

	// Create response: H(a1:nonce:nc:cnonce:qop:a2)
	r := strings.ToLower(a1) + ":" + m.nonce + ":" + nc + ":" + m.cnonce + ":" + m.auth + ":" + strings.ToLower(a2)
	hr := md5.Sum([]byte(r))

	// Convert response to hex
	response := strings.ToLower(hex.EncodeToString(hr[:]))
	return string(response)

}

// selectDigestQop chooses the qop among the ones offered by the server. Only
// auth is supported, since encode and decode don't implement a security layer.
func selectDigestQop(c map[string]string) (string, error) {
	offered, ok := c["qop"]
	if !ok {
		// RFC 2831: if the directive is not present it defaults to auth
		return AUTH, nil
	}
	for _, qop := range strings.Split(offered, ",") {
		if strings.TrimSpace(qop) == AUTH {
			return AUTH, nil
		}
	}
	return "", fmt.Errorf("DIGEST-MD5 only supports qop %q, but the server offered %q", AUTH, offered)
}

func (m *DigestMD5Mechanism) step(challenge []byte) ([]byte, error) {
	if challenge == nil {
		return nil, nil
	}

	// Create map of challenge
	c, err := parseChallenge(challenge)
	if err != nil {
		return nil, err
	}
	digestUri := m.service + "/" + m.host

	if _, ok := c["rspauth"]; ok {
		if err := m.authenticate(digestUri, c); err != nil {
			return nil, err
		}
		m.mechanismConfig.complete = true
		// RFC 4422: if the server sends this as a challenge it waits for an empty response
		return []byte{}, nil
	}

	// Another challenge starts the negotiation again
	m.mechanismConfig.complete = false

	// Prepare response variables
	nonce := c["nonce"]
	if nonce == "" {
		return nil, fmt.Errorf("malformed challenge: the nonce is missing")
	}
	if m.nonce != nonce {
		// The nonce count is the number of requests sent with the same nonce
		m.nonce = nonce
		m.nonceCount = 0
	}
	// The key hash depends on the realm sent in the challenge
	m.keyHash = ""
	m.auth, err = selectDigestQop(c)
	if err != nil {
		return nil, err
	}
	if m.nonceCount == 0 {
		m.cnonce, err = newCnonce()
		if err != nil {
			return nil, err
		}
	}
	m.nonceCount++

	// Create a2: HEX(H(AUTHENTICATE:digest-uri-value))
	a2String := "AUTHENTICATE:" + digestUri

	// The username is sent in UTF-8 only if the server supports it
	username, charset := toLatin1(m.username), ""
	if supportsUTF8(c) {
		username, charset = m.username, ",charset=utf-8"
	}

	// Set nonce count nc
	nc := fmt.Sprintf("%08x", m.nonceCount)
	// Create final response sent to server
	resp := "qop=" + m.auth + ",realm=" + quote(c["realm"]) + ",username=" + quote(username) + ",nonce=" + quote(m.nonce) +
		",cnonce=" + quote(m.cnonce) + ",nc=" + nc + ",digest-uri=" + quote(digestUri) + ",response=" + m.getHash(digestUri, a2String, c) + charset
	if authzID := m.mechanismConfig.AuthorizationID; authzID != "" {
		resp += ",authzid=" + quote(authzID)
	}

	return []byte(resp), nil
}

func (m *DigestMD5Mechanism) encode(outgoing []byte) ([]byte, error) {
	return outgoing, nil
}

func (m *DigestMD5Mechanism) decode(incoming []byte) ([]byte, error) {
	return incoming, nil
}

func (m *DigestMD5Mechanism) dispose() {
	m.password = ""
	m.keyHash = ""
}

func (m *DigestMD5Mechanism) getConfig() *MechanismConfig {
	return m.mechanismConfig
}

// Client is the entry point for usage of this library
type Client struct {
	host            string
	authorizationID string
	mechanism       Mechanism
}

func newDefaultConfig(name string) *MechanismConfig {
	return &MechanismConfig{
		name:               name,
		score:              0,
		complete:           false,
		hasInitialResponse: false,
		allowsAnonymous:    true,
		usesPlaintext:      true,
		activeSafe:         false,
		dictionarySafe:     false,
		qop:                nil,
		AuthorizationID:    "",
	}
}

// NewSaslClient creates a new client given a host and a mechanism
func NewSaslClient(host string, mechanism Mechanism) *Client {
	mech, ok := mechanism.(*GSSAPIMechanism)
	if ok {
		mech.host = host
	}
	mechDigest, ok := mechanism.(*DigestMD5Mechanism)
	if ok {
		mechDigest.host = host
	}
	return &Client{
		host:      host,
		mechanism: mechanism,
	}
}

// Start initializes the client and may generate the first response. If it's nil
// there is nothing to send until the server sends a challenge.
func (client *Client) Start() ([]byte, error) {
	return client.mechanism.start()
}

// Step is used for the initial handshake, it returns the response to a challenge.
// It has to be sent even if it's empty, unless the server sent the challenge
// together with the success.
func (client *Client) Step(challenge []byte) ([]byte, error) {
	return client.mechanism.step(challenge)
}

// Complete returns true if the handshake has ended
func (client *Client) Complete() bool {
	return client.mechanism.getConfig().complete
}

// GetConfig returns the configuration of the mechanism
func (client *Client) GetConfig() *MechanismConfig {
	return client.mechanism.getConfig()
}

// Encode is applied on the outgoing bytes to secure them usually
func (client *Client) Encode(outgoing []byte) ([]byte, error) {
	return client.mechanism.encode(outgoing)
}

// Decode is used on the incoming data to produce the usable bytes
func (client *Client) Decode(incoming []byte) ([]byte, error) {
	return client.mechanism.decode(incoming)
}

// Dispose eliminates sensitive information
func (client *Client) Dispose() {
	client.mechanism.dispose()
}
