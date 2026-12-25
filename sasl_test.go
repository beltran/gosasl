// +build !kerberos

package gosasl

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestAnonymousMechanism(t *testing.T) {
	mechanism := NewAnonymousMechanism()
	client := NewSaslClient("localhost", mechanism)
	client.Start()
	ret, _ := client.Step(nil)
	if !reflect.DeepEqual(ret, []byte("Anonymous, None")) {
		t.Fatal("Unexpected response from client.process")
	}
	if !client.Complete() {
		t.Fatal("Challenge should have completed")
	}
	client.Dispose()
}

func TestPlainMechanism(t *testing.T) {
	mechanism := NewPlainMechanism("user", "password")
	client := NewSaslClient("localhost", mechanism)
	client.Start()
	response, _ := client.Step([]byte("abcd"))
	if !client.Complete() {
		t.Fatal("Challenge should have completed")
	}

	NULL := "\x00"
	expectedResponse := []byte(fmt.Sprintf("%s%s%s%s", NULL, "user", NULL, "password"))
	if !reflect.DeepEqual(response, expectedResponse) {
		t.Fatal("Unexpected response from client.process")
	}
	client.Dispose()
}

func TestPlainMechanismWithAuthorizationId(t *testing.T) {
	mechanism := NewPlainMechanism("user", "password")
	client := NewSaslClient("localhost", mechanism)
	client.GetConfig().AuthorizationID = "authId"
	client.Start()
	response, _ := client.Step([]byte("abcd"))
	if !client.Complete() {
		t.Fatal("Challenge should have completed")
	}

	NULL := "\x00"
	expectedResponse := []byte(fmt.Sprintf("%s%s%s%s%s", "authId", NULL, "user", NULL, "password"))
	if !reflect.DeepEqual(response, expectedResponse) {
		t.Fatal("Unexpected response from client.process")
	}
	client.Dispose()
}

func TestCramMD5Mechanism(t *testing.T) {
	mechanism := NewCramMD5Mechanism("user", "pass")
	client := NewSaslClient("localhost", mechanism)
	client.Start()
	response, _ := client.Step([]byte("msg"))
	if !client.Complete() {
		t.Fatal("Challenge should have completed")
	}

	var expected = []byte("user b6f058f088b733c17d01a621a9c19dc0")

	if !reflect.DeepEqual(response, expected) {
		t.Fatalf("Response expected was %x, but got %x", expected, response)
	}

	client.Dispose()
}

func mapFromString(s string) map[string]string {
	entries := strings.Split(string(s), ",")
	c := make(map[string]string)
	for _, e := range entries {
		parts := strings.SplitN(e, "=", 2)
		c[parts[0]] = parts[1]
	}
	return c
}

func TestDigestMD5Mechanism(t *testing.T) {
	mechanism := NewDigestMD5Mechanism("imap", "chris", "secret")
	client := NewSaslClient("elwood.innosoft.com", mechanism)
	client.Start()
	challenge := `utf-8,username="chris",realm="elwood.innosoft.com",nonce="OA6MG9tEQGm2hh",nc=00000001,cnonce="OA6MHXh6VqTrRk",digest-uri="imap/elwood.innosoft.com",response=d388dad90d4bbd760a152321f2143af7,qop=auth`
	response, err := client.Step([]byte(challenge))
	if err != nil {
		t.Fatal(err)
	}
	if client.Complete() {
		t.Fatal("Challenge should not have completed")
	}

	var expected = `username="chris",realm="elwood.innosoft.com",qop=auth,nonce="OA6MG9tEQGm2hh",nc=00000001,digest-uri="imap/elwood.innosoft.com"`
	expectedMap := mapFromString(expected)
	actualMap := mapFromString(string(response))
	delete(actualMap, "cnonce")
	delete(actualMap, "response")

	if !reflect.DeepEqual(actualMap, expectedMap) {
		t.Fatalf("Response expected was %s, but got %s", expectedMap, actualMap)
	}

	// The expected rspauth depends on the cnonce, use the one from the example in RFC 2831
	mechanism.cnonce = "OA6MHXh6VqTrRk"
	serverResponse := []byte("rspauth=ea40f60335c427b5527b84dbabcdfffd")
	response, err = client.Step([]byte(serverResponse))
	if err != nil {
		t.Fatal(err)
	}
	if !client.Complete() {
		t.Fatal("Challenge should have completed")
	}
	if response != nil {
		t.Fatalf("Response should be nil, instead: %s", response)
	}

	client.Dispose()
}

func TestCramMD5StartDoesNotSendPassword(t *testing.T) {
	client := NewSaslClient("localhost", NewCramMD5Mechanism("user", "pass"))
	response, err := client.Start()
	if err != nil {
		t.Fatal(err)
	}
	if len(response) != 0 {
		t.Fatalf("Start should not produce a response, got %q", response)
	}
	if client.Complete() {
		t.Fatal("Client can't be complete before answering the challenge")
	}
}

// Example from RFC 2195, section 2
func TestCramMD5RFCExample(t *testing.T) {
	client := NewSaslClient("localhost", NewCramMD5Mechanism("tim", "tanstaaftanstaaf"))
	response, err := client.Step([]byte("<1896.697170952@postoffice.reston.mci.net>"))
	if err != nil {
		t.Fatal(err)
	}
	expected := "tim b913a602c7eda7a495b4e6e7334d3890"
	if string(response) != expected {
		t.Fatalf("Response expected was %q, but got %q", expected, response)
	}
}

func TestAnonymousEncodeDecode(t *testing.T) {
	client := NewSaslClient("localhost", NewAnonymousMechanism())
	for name, f := range map[string]func([]byte) ([]byte, error){"Encode": client.Encode, "Decode": client.Decode} {
		out, err := f([]byte("data"))
		if err != nil {
			t.Fatal(err)
		}
		if string(out) != "data" {
			t.Fatalf("%s should return the data unchanged, got %q", name, out)
		}
	}
}

func TestParseChallenge(t *testing.T) {
	c, err := parseChallenge([]byte(`novalue,realm="a \"b\" \\c", nonce="x=,y" ,,qop="auth,auth-int",other, charset=utf-8,algorithm=md5-sess,last`))
	if err != nil {
		t.Fatal(err)
	}
	expected := map[string]string{
		"realm":     `a "b" \c`,
		"nonce":     "x=,y",
		"qop":       "auth,auth-int",
		"charset":   "utf-8",
		"algorithm": "md5-sess",
	}
	if !reflect.DeepEqual(c, expected) {
		t.Fatalf("Expected %v, but got %v", expected, c)
	}
}

func TestDigestMD5MalformedChallenge(t *testing.T) {
	for _, challenge := range []string{"", "garbage", `nonce="abc`, `nonce="`, `realm="r",qop="auth"`, `realm="r",nonce=""`} {
		client := NewSaslClient("localhost", NewDigestMD5Mechanism("imap", "user", "pass"))
		if _, err := client.Step([]byte(challenge)); err == nil {
			t.Fatalf("Expected an error for challenge %q", challenge)
		}
	}
	// A directive with an empty value is not an error, but it must not panic either
	if _, err := parseChallenge([]byte("realm=")); err != nil {
		t.Fatal(err)
	}
}

func TestDigestMD5WrongRspauth(t *testing.T) {
	client := NewSaslClient("localhost", NewDigestMD5Mechanism("imap", "user", "pass"))
	if _, err := client.Step([]byte(`realm="r",nonce="n",qop="auth"`)); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Step([]byte("rspauth=00000000000000000000000000000000")); err == nil {
		t.Fatal("Expected an error for a wrong rspauth")
	}
	if client.Complete() {
		t.Fatal("Client can't be complete if the server failed to authenticate")
	}
}

func TestDigestMD5SelectsQop(t *testing.T) {
	for _, qop := range []string{"", `,qop="auth"`, `,qop="auth-conf, auth-int, auth"`} {
		client := NewSaslClient("localhost", NewDigestMD5Mechanism("imap", "user", "pass"))
		response, err := client.Step([]byte(`realm="r",nonce="n"` + qop))
		if err != nil {
			t.Fatal(err)
		}
		if actual := mapFromString(string(response))["qop"]; actual != "auth" {
			t.Fatalf("Expected qop auth for challenge %q, but got %q", qop, actual)
		}
	}

	client := NewSaslClient("localhost", NewDigestMD5Mechanism("imap", "user", "pass"))
	if _, err := client.Step([]byte(`realm="r",nonce="n",qop="auth-int,auth-conf"`)); err == nil {
		t.Fatal("Expected an error when the server doesn't offer auth")
	}
}

func TestDigestMD5NewChallenge(t *testing.T) {
	mechanism := NewDigestMD5Mechanism("imap", "user", "pass")
	client := NewSaslClient("localhost", mechanism)
	step := func(challenge string) string {
		response, err := client.Step([]byte(challenge))
		if err != nil {
			t.Fatal(err)
		}
		return mapFromString(string(response))["nc"]
	}

	if nc := step(`realm="r1",nonce="n1",qop="auth"`); nc != "00000001" {
		t.Fatalf("Unexpected nonce count %s", nc)
	}
	keyHash := mechanism.keyHash
	if nc := step(`realm="r1",nonce="n1",qop="auth"`); nc != "00000002" {
		t.Fatalf("The nonce count should increase for the same nonce, got %s", nc)
	}
	if nc := step(`realm="r2",nonce="n2",qop="auth"`); nc != "00000001" {
		t.Fatalf("The nonce count should restart for a new nonce, got %s", nc)
	}
	if mechanism.keyHash == keyHash {
		t.Fatal("The key hash should change with the realm")
	}
}

func TestDigestMD5SendsAuthorizationId(t *testing.T) {
	client := NewSaslClient("localhost", NewDigestMD5Mechanism("imap", "user", "pass"))
	client.GetConfig().AuthorizationID = "authId"
	response, err := client.Step([]byte(`realm="r",nonce="n",qop="auth"`))
	if err != nil {
		t.Fatal(err)
	}
	if authzID := mapFromString(string(response))["authzid"]; authzID != `"authId"` {
		t.Fatalf("Unexpected authzid %s in %s", authzID, response)
	}
}

func TestDigestMD5Dispose(t *testing.T) {
	mechanism := NewDigestMD5Mechanism("imap", "user", "pass")
	client := NewSaslClient("localhost", mechanism)
	if _, err := client.Step([]byte(`realm="r",nonce="n",qop="auth"`)); err != nil {
		t.Fatal(err)
	}
	client.Dispose()
	if mechanism.password != "" || mechanism.keyHash != "" {
		t.Fatal("Dispose should remove the credentials")
	}
}

func TestDigestMD5Quoting(t *testing.T) {
	username, realm, authzID := "DOM\\us\"er\t", "m\xfcnchen", "caf\u00e9\u00a0"
	client := NewSaslClient("localhost", NewDigestMD5Mechanism("imap", username, "pass"))
	client.GetConfig().AuthorizationID = authzID
	response, err := client.Step([]byte(`realm="` + realm + `",nonce="n",qop="auth"`))
	if err != nil {
		t.Fatal(err)
	}
	// The syntax of the response is the same as the one of the challenge
	c, err := parseChallenge(response)
	if err != nil {
		t.Fatal(err)
	}
	if c["username"] != username || c["realm"] != realm || c["authzid"] != authzID {
		t.Fatalf("The values should be the original ones, got %q", c)
	}
	if !strings.Contains(string(response), `username="DOM\\us\"er`+"\t"+`"`) {
		t.Fatalf("The quote and the backslash should be escaped, got %q", response)
	}
}

func TestDigestMD5NotCompleteAfterNewChallenge(t *testing.T) {
	mechanism := NewDigestMD5Mechanism("imap", "user", "pass")
	client := NewSaslClient("localhost", mechanism)
	challenge := []byte(`realm="r",nonce="n",qop="auth"`)
	if _, err := client.Step(challenge); err != nil {
		t.Fatal(err)
	}
	rspauth := mechanism.getHash("imap/localhost", ":imap/localhost", map[string]string{"realm": "r"})
	if _, err := client.Step([]byte("rspauth=" + rspauth)); err != nil {
		t.Fatal(err)
	}
	if !client.Complete() {
		t.Fatal("The negotiation should have completed")
	}
	if _, err := client.Step(challenge); err != nil {
		t.Fatal(err)
	}
	if client.Complete() {
		t.Fatal("Client can't be complete until the server authenticates again")
	}
}
