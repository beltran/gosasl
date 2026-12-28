# Go SASL library

[![Tests](https://github.com/beltran/gosasl/actions/workflows/tests.yml/badge.svg?branch=master)](https://github.com/beltran/gosasl/actions/workflows/tests.yml)

gosasl is a library for different SASL mechanisms. Only GSSAPI supports a QOP higher than auth. These are the ones
that are implemented:

| Mechanism | How to create it |
| --- | --- |
| GSSAPI | `NewGSSAPIMechanism(service)` |
| SCRAM-SHA-1 | `NewScramSHA1Mechanism(username, password)` |
| SCRAM-SHA-256 | `NewScramSHA256Mechanism(username, password)` |
| SCRAM-SHA-512 | `NewScramSHA512Mechanism(username, password)` |
| SCRAM-SHA3-512 | `NewScramSHA3_512Mechanism(username, password)`, with Go 1.24 or later |
| SCRAM-SHA-1-PLUS | `NewScramSHA1PlusMechanism(username, password, binding)` |
| SCRAM-SHA-256-PLUS | `NewScramSHA256PlusMechanism(username, password, binding)` |
| SCRAM-SHA-512-PLUS | `NewScramSHA512PlusMechanism(username, password, binding)` |
| SCRAM-SHA3-512-PLUS | `NewScramSHA3_512PlusMechanism(username, password, binding)`, with Go 1.24 or later |
| OAUTHBEARER | `NewOAuthBearerMechanism(username, token)` |
| XOAUTH2 | `NewXOAuth2Mechanism(username, token)` |
| EXTERNAL | `NewExternalMechanism()` |
| DIGEST-MD5 | `NewDigestMD5Mechanism(service, username, password)` |
| CRAM-MD5 | `NewCramMD5Mechanism(username, password)` |
| PLAIN | `NewPlainMechanism(username, password)` |
| LOGIN | `NewLoginMechanism(username, password)` |
| ANONYMOUS | `NewAnonymousMechanism()` |

PLAIN, LOGIN, OAUTHBEARER and XOAUTH2 send the password or the token in the clear, so they should only be used with TLS.
The SCRAM mechanisms only support usernames and passwords with printable ASCII characters.


## Installation
Gosasl can be installed with:
```
go get github.com/beltran/gosasl
```

To add kerberos support gosasl requires header files to build against the GSSAPI C library. They can be installed with:
- Ubuntu: `sudo apt-get install libkrb5-dev`
- MacOS: `brew install homebrew/dupes/heimdal --without-x11`
- Debian: `yum install -y krb5-devel`

Then:
```
go get -tags kerberos github.com/beltran/gosasl
```

## Example Usage

```go
    mechanism, err := NewGSSAPIMechanism("service")
	if err != nil {
		log.Fatal(err)
    }    
    conn = getConnection("somehost")
    client := NewSaslClient("somehost", mechanism)
    response, err := client.Start()
    if err != nil {
		log.Fatal(err)
    }
    conn.sendResponse(response)

    for true {
        status, challenge = conn.getChallenge()
        if status == COMPLETE {
            // The last message of some mechanisms, like SCRAM, can come with the success
            if !client.Complete() && len(challenge) > 0 {
                _, err = client.Step(challenge)
                if err != nil {
                    log.Fatal(err)
                }
            }
            break
        } else if status == OK {
            response, err = client.Step(challenge)
            if err != nil {
                log.Fatal(err)
            }
            conn.sendResponse(response)
        } else {
            log.Fatal("Failed to establish connection")
        }
    }
    if !client.Complete() {
        log.Fatal("SASL negotiation did not complete")
    }

    // begin normal communication
    encoded := conn.fetchData()
    decoded := client.Decode(encoded)
    response = processData(decoded)
    conn.sendData(client.Encode(response))

    client.Dispose()
```

### Channel binding

The SCRAM mechanisms that end in PLUS check that there is nobody in the middle of the TLS connection. For this they
need the state of the connection:

```go
    conn, err := tls.Dial("tcp", "somehost:5223", nil)
    if err != nil {
        log.Fatal(err)
    }
    binding, err := NewTLSChannelBinding(conn.ConnectionState())
    if err != nil {
        log.Fatal(err)
    }
    client := NewSaslClient("somehost", NewScramSHA256PlusMechanism("username", "password", binding))
```

For the servers that only support `tls-server-end-point` use `NewTLSServerEndPointBinding` instead.


This library is inspired by [pure-sasl](https://github.com/thobbs/pure-sasl).
