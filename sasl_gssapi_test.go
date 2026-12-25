// +build kerberos

package gosasl

import (
	"testing"
)

func TestGSSAPIMechanism(t *testing.T) {
	mechanism, err := NewGSSAPIMechanism("hive")

	if err != nil {
		t.Fatal(err)
	}

	client := NewSaslClient("localhost", mechanism)
	client.GetConfig().AuthorizationID = "username"
	client.Start()
	for _, input := range [][]byte{[]byte("Ahjdskahdjkaw12kadlsj"), []byte("0"), nil} {
		client.Step(input)
	}

	if client.Complete() {
		t.Fatal("Client can't be complete")
	}

	client.Dispose()
}

func TestGSSAPIInvalidServiceName(t *testing.T) {
	mechanism, err := NewGSSAPIMechanism("hive")
	if err != nil {
		t.Fatal(err)
	}
	// This used to exit the process
	if err := initClientContext(mechanism.context, "", nil); err == nil {
		t.Fatal("Expected an error for an empty service name")
	}
}

func TestGSSAPIErrorAfterDispose(t *testing.T) {
	mechanism, err := NewGSSAPIMechanism("hive")
	if err != nil {
		t.Fatal(err)
	}
	// An empty context is enough to get an error from the library
	mechanism.context.contextId = mechanism.context.NewCtxId()
	client := NewSaslClient("localhost", mechanism)
	_, err = client.Decode([]byte("data"))
	if err == nil {
		t.Fatal("Expected an error without an established context")
	}
	client.Dispose()
	// This used to crash if no other client had the library loaded
	if err.Error() == "" {
		t.Fatal("Expected a message in the error")
	}
}
