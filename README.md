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

**LOGIN is not secure:** it sends the password in the clear. It's also obsolete, so use it only with TLS, and only if the
server doesn't support another mechanism.

PLAIN, OAUTHBEARER and XOAUTH2 also send the password or the token in the clear, so they should only be used with TLS.

The SCRAM mechanisms only support usernames and passwords with printable ASCII characters.


## Installation
Gosasl can be installed with:
```
go get github.com/beltran/gosasl
```

### Kerberos

GSSAPI uses the C library of Kerberos, so it needs a C compiler and the tag `kerberos`:
```
go build -tags kerberos
```

In macOS it doesn't need anything else. In Linux it needs a package, both to build the program and to run it:
- Debian and Ubuntu: `sudo apt-get install libkrb5-dev`
- Fedora and Red Hat: `sudo dnf install krb5-devel`

The login uses the ticket created with `kinit`. In Linux it can also use a keytab, without `kinit`, if its path is in the
environment variable `KRB5_CLIENT_KTNAME`:
```
KRB5_CLIENT_KTNAME=/path/to/user.keytab ./program
```
The program can also set it with `os.Setenv`.

The name of the server in Kerberos is `service/host`, with the service of `NewGSSAPIMechanism` and the host of
`NewSaslClient`. If the server is registered with another host, for example because it's in a container, set that host in
the environment variable `SERVICE_HOST_QUALIFIED`.

## Example Usage

`client.Start()` returns the first message for the server, and `client.Step(challenge)` returns the response to each of its
messages. [example_test.go](example_test.go) has a complete example, with a function that works with all the mechanisms.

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
