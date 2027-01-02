//go:build go1.24
// +build go1.24

package gosasl

import (
	"crypto/sha3"
	"hash"
)

// NewScramSHA3_512Mechanism returns a new ScramMechanism for SCRAM-SHA3-512. It needs
// Go 1.24, the first version with SHA-3 in the standard library.
func NewScramSHA3_512Mechanism(username string, password string) *ScramMechanism {
	return newScramMechanism("SCRAM-SHA3-512", newSHA3_512, username, password, nil)
}

// NewScramSHA3_512PlusMechanism returns a new ScramMechanism for SCRAM-SHA3-512-PLUS.
// It needs Go 1.24 too.
func NewScramSHA3_512PlusMechanism(username string, password string, binding *ChannelBinding) *ScramMechanism {
	return newScramMechanism("SCRAM-SHA3-512-PLUS", newSHA3_512, username, password, binding)
}

func newSHA3_512() hash.Hash {
	return sha3.New512()
}
