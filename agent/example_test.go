package agent_test

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"encoding/binary"
	"fmt"
	"io"
	"net"

	"recursiveai.org/go/onecrypto/agent"
	"recursiveai.org/go/onecrypto/sshkey"
)

// standIn plays an ssh-agent holding one key, so that the example needs none.
// A program sets agent.SSHOptions.Socket to agent.SSHSocketFromEnvironment().
func standIn(key ed25519.PrivateKey) agent.Dialer {
	pub, err := sshkey.NewPublicKey(key.Public())
	if err != nil {
		panic(err)
	}
	return func(context.Context) (net.Conn, error) {
		ours, theirs := net.Pipe()
		go func() {
			defer theirs.Close()
			var head [4]byte
			io.ReadFull(theirs, head[:])
			request := make([]byte, binary.BigEndian.Uint32(head[:]))
			io.ReadFull(theirs, request)
			var reply []byte
			if request[0] == 11 {
				reply = binary.BigEndian.AppendUint32([]byte{12}, 1)
				reply = sshkey.AppendString(sshkey.AppendString(reply, pub.Blob), "laptop")
			} else {
				r := sshkey.NewReader(request[1:])
				r.Bytes()
				message, _ := r.Bytes()
				value := ed25519.Sign(key, message)
				reply = sshkey.AppendString([]byte{14},
					sshkey.AppendString(sshkey.AppendString(nil, "ssh-ed25519"), value))
			}
			theirs.Write(sshkey.AppendString(nil, reply))
		}()
		return ours, nil
	}
}

func Example() {
	private := ed25519.NewKeyFromSeed(make([]byte, 32))
	client := agent.NewSSH(agent.SSHOptions{Dial: standIn(private)})

	key, err := client.Key(context.Background(), private.Public())
	if err != nil {
		panic(err)
	}
	// key is a crypto.Signer; the signature is verified before it is returned.
	signature, err := key.Sign(nil, []byte("message"), crypto.Hash(0))
	if err != nil {
		panic(err)
	}
	fmt.Println(key.Comment(), len(signature))
	// Output: laptop 64
}
