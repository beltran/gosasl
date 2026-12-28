package gosasl

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"fmt"
	"hash"
	"strconv"
	"strings"
)

// ScramMechanism corresponds to the SCRAM family of SASL mechanisms (RFC 5802). The
// password is never sent, and the server has to prove that it knows it too.
//
// The username and the password can only have printable ASCII characters. Any other
// has to be normalized with SASLprep (RFC 4013), which isn't implemented.
type ScramMechanism struct {
	noSecurityLayer
	mechanismConfig *MechanismConfig
	newHash         func() hash.Hash
	username        string
	password        string
	channelBinding  *ChannelBinding
	nonce           string
	header          string
	firstMessage    string
	serverSignature string

	// MinIterations is the lowest iteration count that is accepted from the server.
	// By default it's 4096, the minimum in RFC 7677. The lower it is, the easier it
	// is to guess the password for someone who sees the messages.
	MinIterations int

	// MaxIterations is the highest iteration count that is accepted from the server.
	// Without a limit it could keep the client busy for as long as it wants.
	MaxIterations int

	// PlusNotOffered should be true if the client can use the PLUS variant of the
	// mechanism, but the server doesn't offer it. If it was offered and someone in
	// the middle removed it, the server will notice and fail the authentication.
	PlusNotOffered bool
}

// NewScramSHA1Mechanism returns a new ScramMechanism for SCRAM-SHA-1
func NewScramSHA1Mechanism(username string, password string) *ScramMechanism {
	return newScramMechanism("SCRAM-SHA-1", sha1.New, username, password, nil)
}

// NewScramSHA1PlusMechanism returns a new ScramMechanism for SCRAM-SHA-1-PLUS
func NewScramSHA1PlusMechanism(username string, password string, binding *ChannelBinding) *ScramMechanism {
	return newScramMechanism("SCRAM-SHA-1-PLUS", sha1.New, username, password, binding)
}

// NewScramSHA256Mechanism returns a new ScramMechanism for SCRAM-SHA-256
func NewScramSHA256Mechanism(username string, password string) *ScramMechanism {
	return newScramMechanism("SCRAM-SHA-256", sha256.New, username, password, nil)
}

// NewScramSHA256PlusMechanism returns a new ScramMechanism for SCRAM-SHA-256-PLUS
func NewScramSHA256PlusMechanism(username string, password string, binding *ChannelBinding) *ScramMechanism {
	return newScramMechanism("SCRAM-SHA-256-PLUS", sha256.New, username, password, binding)
}

// NewScramSHA512Mechanism returns a new ScramMechanism for SCRAM-SHA-512
func NewScramSHA512Mechanism(username string, password string) *ScramMechanism {
	return newScramMechanism("SCRAM-SHA-512", sha512.New, username, password, nil)
}

// NewScramSHA512PlusMechanism returns a new ScramMechanism for SCRAM-SHA-512-PLUS
func NewScramSHA512PlusMechanism(username string, password string, binding *ChannelBinding) *ScramMechanism {
	return newScramMechanism("SCRAM-SHA-512-PLUS", sha512.New, username, password, binding)
}

func newScramMechanism(name string, newHash func() hash.Hash, username string, password string, binding *ChannelBinding) *ScramMechanism {
	return &ScramMechanism{
		mechanismConfig: newDefaultConfig(name),
		newHash:         newHash,
		username:        username,
		password:        password,
		channelBinding:  binding,
		MinIterations:   4096,
		MaxIterations:   10000000,
	}
}

// gs2Header returns the beginning of the first message in SCRAM and OAUTHBEARER.
// The flag tells the server if channel binding is used.
func gs2Header(flag string, authorizationID string) string {
	if authorizationID != "" {
		authorizationID = "a=" + escapeSaslName(authorizationID)
	}
	return flag + "," + authorizationID + ","
}

// escapeSaslName escapes the characters that separate the attributes of a message
func escapeSaslName(name string) string {
	return strings.NewReplacer("=", "=3D", ",", "=2C").Replace(name)
}

// parseScramAttributes returns the values of the attributes that must be at the
// beginning of a message. Their names have only one letter and the order is fixed.
// RFC 5802 says to ignore the ones that come after them, and to fail if there is
// another one before because it's an extension that is mandatory to support.
func parseScramAttributes(message []byte, names string) ([]string, error) {
	attributes := strings.Split(string(message), ",")
	var values []string
	for i, name := range names {
		prefix := string(name) + "="
		if i >= len(attributes) || !strings.HasPrefix(attributes[i], prefix) {
			return nil, fmt.Errorf("malformed challenge: the attribute %q is not in its place", name)
		}
		values = append(values, attributes[i][len(prefix):])
	}
	return values, nil
}

// isPrintableASCII returns true if all the characters are printable ASCII. SASLprep
// doesn't change those, so they can be used without implementing it.
func isPrintableASCII(value string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] < ' ' || value[i] > '~' {
			return false
		}
	}
	return true
}

func (m *ScramMechanism) start() ([]byte, error) {
	nonce, err := newCnonce()
	if err != nil {
		return nil, err
	}
	return m.sendUsername(nonce)
}

func (m *ScramMechanism) step(challenge []byte) ([]byte, error) {
	if m.mechanismConfig.complete {
		return nil, fmt.Errorf("unexpected challenge, the negotiation already ended")
	}
	if len(challenge) == 0 && m.serverSignature == "" {
		// The server is waiting for the first message
		return m.start()
	}
	if values, err := parseScramAttributes(challenge, "e"); err == nil {
		return nil, fmt.Errorf("the server failed the authentication: %q", values[0])
	}
	if m.serverSignature == "" {
		return m.sendProof(challenge)
	}
	if err := m.checkServer(challenge); err != nil {
		return nil, err
	}
	// RFC 4422: if the server sends this as a challenge it waits for an empty response
	return []byte{}, nil
}

// sendUsername returns the first message of the client
func (m *ScramMechanism) sendUsername(nonce string) ([]byte, error) {
	flag := "n"
	if strings.HasSuffix(m.mechanismConfig.name, "-PLUS") {
		if m.channelBinding == nil {
			return nil, fmt.Errorf("%s needs a channel binding", m.mechanismConfig.name)
		}
		flag = "p=" + m.channelBinding.Type
	} else if m.PlusNotOffered {
		flag = "y"
	}

	if m.username == "" {
		return nil, fmt.Errorf("invalid username: it's empty")
	}
	if !isPrintableASCII(m.username) {
		return nil, fmt.Errorf("invalid username: only printable ASCII characters are supported")
	}
	if !isPrintableASCII(m.password) {
		return nil, fmt.Errorf("invalid password: only printable ASCII characters are supported")
	}

	m.mechanismConfig.complete = false
	m.serverSignature = ""
	m.nonce = nonce
	m.header = gs2Header(flag, m.mechanismConfig.AuthorizationID)
	m.firstMessage = "n=" + escapeSaslName(m.username) + ",r=" + nonce
	return []byte(m.header + m.firstMessage), nil
}

// sendProof returns the last message of the client, it proves that it knows the
// password
func (m *ScramMechanism) sendProof(challenge []byte) ([]byte, error) {
	values, err := parseScramAttributes(challenge, "rsi")
	if err != nil {
		return nil, err
	}
	nonce := values[0]
	if m.nonce == "" || !strings.HasPrefix(nonce, m.nonce) {
		return nil, fmt.Errorf("malformed challenge: the nonce doesn't start with the one from the client")
	}
	salt, err := base64.StdEncoding.DecodeString(values[1])
	if err != nil {
		return nil, fmt.Errorf("malformed challenge: invalid salt: %v", err)
	}
	iterations, err := strconv.Atoi(values[2])
	if err != nil {
		return nil, fmt.Errorf("malformed challenge: invalid iteration count: %v", err)
	}
	if iterations < m.MinIterations || iterations > m.MaxIterations {
		return nil, fmt.Errorf("the server asked for %d iterations, but only from %d to %d are accepted", iterations, m.MinIterations, m.MaxIterations)
	}

	binding := []byte(m.header)
	if m.channelBinding != nil {
		binding = append(binding, m.channelBinding.Data...)
	}
	message := "c=" + base64.StdEncoding.EncodeToString(binding) + ",r=" + nonce
	authMessage := m.firstMessage + "," + string(challenge) + "," + message

	saltedPassword := m.saltPassword(salt, iterations)
	clientKey := m.sign(saltedPassword, "Client Key")
	storedKey := m.newHash()
	storedKey.Write(clientKey)
	proof := m.sign(storedKey.Sum(nil), authMessage)
	for i := range proof {
		proof[i] ^= clientKey[i]
	}

	serverSignature := m.sign(m.sign(saltedPassword, "Server Key"), authMessage)
	m.serverSignature = base64.StdEncoding.EncodeToString(serverSignature)
	return []byte(message + ",p=" + base64.StdEncoding.EncodeToString(proof)), nil
}

// checkServer makes sure that the server knows the password too
func (m *ScramMechanism) checkServer(challenge []byte) error {
	values, err := parseScramAttributes(challenge, "v")
	if err != nil {
		return err
	}
	if !hmac.Equal([]byte(values[0]), []byte(m.serverSignature)) {
		return fmt.Errorf("the server failed to prove that it knows the password")
	}
	m.mechanismConfig.complete = true
	return nil
}

// saltPassword is the function Hi in RFC 5802, that is PBKDF2 with only one block
func (m *ScramMechanism) saltPassword(salt []byte, iterations int) []byte {
	mac := hmac.New(m.newHash, []byte(m.password))
	mac.Write(salt)
	mac.Write([]byte{0, 0, 0, 1})
	block := mac.Sum(nil)
	result := append([]byte{}, block...)
	for i := 1; i < iterations; i++ {
		mac.Reset()
		mac.Write(block)
		block = mac.Sum(block[:0])
		for j := range result {
			result[j] ^= block[j]
		}
	}
	return result
}

func (m *ScramMechanism) sign(key []byte, message string) []byte {
	mac := hmac.New(m.newHash, key)
	mac.Write([]byte(message))
	return mac.Sum(nil)
}

func (m *ScramMechanism) dispose() {
	m.password = ""
}

func (m *ScramMechanism) getConfig() *MechanismConfig {
	return m.mechanismConfig
}
