package main

import (
	"encoding/hex"
	"fmt"
	"os"
	"strconv"

	reverse "rust-xray-vless-5c-reverse-control-oracle"
	"google.golang.org/protobuf/proto"
)

func main() {
	if len(os.Args) < 3 {
		fatal("usage: oracle marshal <state> <random-hex> | unmarshal <wire-hex>")
	}
	switch os.Args[1] {
	case "marshal":
		if len(os.Args) != 4 {
			fatal("marshal requires state and random hex")
		}
		state, err := strconv.ParseInt(os.Args[2], 10, 32)
		check(err)
		random, err := hex.DecodeString(os.Args[3])
		check(err)
		wire, err := proto.Marshal(&reverse.Control{
			State:  reverse.Control_State(state),
			Random: random,
		})
		check(err)
		fmt.Println(hex.EncodeToString(wire))
	case "unmarshal":
		if len(os.Args) != 3 {
			fatal("unmarshal requires wire hex")
		}
		wire, err := hex.DecodeString(os.Args[2])
		check(err)
		control := new(reverse.Control)
		check(proto.Unmarshal(wire, control))
		fmt.Printf("state=%d random=%s\n", control.GetState(), hex.EncodeToString(control.GetRandom()))
	default:
		fatal("unknown operation")
	}
}

func check(err error) {
	if err != nil {
		fatal(err.Error())
	}
}

func fatal(message string) {
	fmt.Fprintln(os.Stderr, message)
	os.Exit(2)
}
