# `pubsign-go` (Official Go SDK)

Zero-dependency Go 1.22+ reference checker for **Public Sign (`_pubsign`) v1** (IETF `draft-heggie-pubsign-00`, RFC 9421 Ed25519 HTTP Message Signatures, RFC 9530 Content-Digest).

- **Documentation:** [docs.pubsign.org](https://docs.pubsign.org/)
- **Live Checker & Conformance:** [pubsign.org](https://pubsign.org/)
- **Core Spec & Conformance Suite:** [pubsign/pubsign](https://github.com/pubsign/pubsign)
- **Conformance:** Passes all 10/10 Golden Conformance Vectors (`POS-01` to `POS-02`, `NEG-01` to `NEG-08`, including IDNA2008 Punycode homograph protection)
- **License:** [Apache-2.0](https://github.com/pubsign/pubsign-go/blob/main/LICENSE)

## Install

```bash
go get github.com/pubsign/pubsign-go@latest
```

## Quick Start

### Check a Live Domain

```go
package main

import (
	"context"
	"fmt"
	"log"

	pubsign "github.com/pubsign/pubsign-go"
)

func main() {
	res, err := pubsign.CheckLiveDomain(context.Background(), "pubsign.org")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(res.OK, res.DNSSECAd, res.Kid)
}
```

### Offline Cryptographic Check (Zero Network Calls)

```go
res := pubsign.CheckResponse(pubsign.ResponseInput{
	Domain:    "example.com",
	DNSTxt:    dnsTxt,
	JWKSDoc:   jwksDoc,
	Authority: "example.com",
	Path:      "/.well-known/pubsign",
	Headers:   headers,
	Body:      bodyBytes,
})
fmt.Println(res.OK, res.Error)
```

## Run Conformance Tests

```bash
go test -v -race ./...
```
