# pubsign-go

[![Go Conformance CI](https://github.com/pubsign/pubsign-go/actions/workflows/ci.yml/badge.svg)](https://github.com/pubsign/pubsign-go/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

The official zero-dependency Go SDK for [Public Sign (`_pubsign`)](https://pubsign.org) v1 (RFC 9421 Ed25519 HTTP Message Signatures + RFC 9530 Content-Digest + DNS TXT key anchoring).

## Requirements

- Go **1.22+** (standard library only; zero third-party dependencies)

## Installation

```sh
go get github.com/pubsign/pubsign-go
```

## Usage

```go
package main

import (
	"fmt"
	"github.com/pubsign/pubsign-go"
)

func main() {
	res, err := pubsign.Verify(pubsign.VerifyInput{
		Method:  "GET",
		URL:     "https://example.com/.well-known/answers",
		Headers: headers,
		Body:    body,
		DNS:     dnsTxt,
		JWKS:    jwksJSON,
	})
	fmt.Println(res.Valid, err)
}
```

## Testing

```sh
go test ./...
```

## Documentation & Support

- Specification & guides: https://pubsign.org
- Conformance suite: [`conformance/`](conformance/)
- Security disclosures: [Security Policy](https://github.com/pubsign/.github/blob/main/SECURITY.md)

## License

Apache License 2.0. See [LICENSE](LICENSE).
