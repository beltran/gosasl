package gosasl_test

import (
	"errors"
	"log"

	"github.com/beltran/gosasl"
)

// connection sends and receives the messages. Each protocol does it in its own way, so
// it isn't part of gosasl.
type connection interface {
	send(message []byte) error
	// receive also returns true if the server has accepted the login
	receive() (message []byte, accepted bool, err error)
}

// login works with all the mechanisms
func login(server connection, client *gosasl.Client) error {
	response, err := client.Start()
	if err != nil {
		return err
	}
	for {
		if err := server.send(response); err != nil {
			return err
		}
		challenge, accepted, err := server.receive()
		if err != nil {
			return err
		}
		if accepted {
			// The last message of some mechanisms, like SCRAM, can come with the success
			if !client.Complete() && len(challenge) > 0 {
				if _, err := client.Step(challenge); err != nil {
					return err
				}
			}
			if !client.Complete() {
				return errors.New("the server accepted the login before it was complete")
			}
			return nil
		}
		if response, err = client.Step(challenge); err != nil {
			return err
		}
	}
}

func Example() {
	// The connection with hive.example.com
	var server connection

	mechanism, err := gosasl.NewGSSAPIMechanism("hive")
	if err != nil {
		log.Fatal(err)
	}
	client := gosasl.NewSaslClient("hive.example.com", mechanism)
	if err := login(server, client); err != nil {
		log.Fatal(err)
	}

	// GSSAPI can also encrypt the data that is sent after the login
	request, err := client.Encode([]byte("request"))
	if err != nil {
		log.Fatal(err)
	}
	if err := server.send(request); err != nil {
		log.Fatal(err)
	}
	reply, _, err := server.receive()
	if err != nil {
		log.Fatal(err)
	}
	data, err := client.Decode(reply)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("reply: %s", data)

	client.Dispose()
}
