// Standalone generator for pinned Xray VLESS Rvs request bytes.
//
// Provenance: Xray-core @ 52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120
// proxy/vless/encoding/encoding.go EncodeRequestHeader — Mux/Rvs omit address/port.
//
// Usage: go run scripts/vless_upstream_vectors/gen_rvs_request.go
package main

import (
	"encoding/hex"
	"fmt"
	"os"
)

func main() {
	user := [16]byte{
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
	}
	var wire []byte
	wire = append(wire, 0x00) // version
	wire = append(wire, user[:]...)
	wire = append(wire, 0x00)       // addons length
	wire = append(wire, 0x04)       // RequestCommandRvs
	fmt.Println(hex.EncodeToString(wire))
	if len(wire) != 19 {
		fmt.Fprintf(os.Stderr, "unexpected wire length: %d\n", len(wire))
		os.Exit(1)
	}
}
