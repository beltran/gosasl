//go:build kerberos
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

func TestGSSAPIWithoutContext(t *testing.T) {
	mechanism, err := NewGSSAPIMechanism("hive")
	if err != nil {
		t.Fatal(err)
	}
	client := NewSaslClient("localhost", mechanism)
	check := func(when string) {
		if _, err := client.Encode([]byte("data")); err != errNoContext {
			t.Fatalf("Unexpected error from Encode %s: %v", when, err)
		}
		if _, err := client.Decode([]byte("data")); err != errNoContext {
			t.Fatalf("Unexpected error from Decode %s: %v", when, err)
		}
	}
	check("before the negotiation")
	mechanism.context.contextId = mechanism.context.NewCtxId()
	client.Dispose()
	check("after Dispose")
}

// Run with -race to detect that the context is used while it's being freed
func TestGSSAPIDisposeWhileInUse(t *testing.T) {
	mechanism, err := NewGSSAPIMechanism("hive")
	if err != nil {
		t.Fatal(err)
	}
	mechanism.context.contextId = mechanism.context.NewCtxId()
	client := NewSaslClient("localhost", mechanism)
	started, done := make(chan bool), make(chan bool)
	go func() {
		defer close(done)
		close(started)
		for err := error(nil); err != errNoContext; {
			_, err = client.Decode([]byte("data"))
		}
	}()
	<-started
	client.Dispose()
	<-done
}
