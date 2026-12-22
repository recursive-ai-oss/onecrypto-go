package main

// The transport subcommands (draft 5.5).

import (
	"bytes"

	"recursiveai.org/go/onecrypto/internal/pemutil"
	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
)

func init() {
	subcommands["armor"] = subcommand{run: armor}
	subcommands["dearmor"] = subcommand{run: dearmor}
}

// material reads OpenPGP data from standard input, armored or binary, and
// returns it in binary with the block type its first packet calls for.
func (in *invocation) material() (data []byte, blockType string, legacy bool, err error) {
	if len(in.args) != 0 {
		return nil, "", false, fail(exitUnsupportedOption, "unexpected argument %q", in.args[0])
	}
	if data, err = in.data(); err != nil {
		return nil, "", false, err
	}
	if len(data) > 0 && data[0]&0x80 == 0 {
		if pemutil.Text(data) == nil {
			return nil, "", false, fail(exitBadData, "neither OpenPGP packets nor armor")
		}
		a, err := packet.DecodeArmor(data, nil)
		if err != nil {
			return nil, "", false, as(exitBadData, err)
		}
		data = a.Data
	}
	packets, err := packet.Parse(data, policy.Limits{MaxContentSize: maxHeld, MaxPacketSize: maxHeld})
	if err != nil {
		return nil, "", false, as(exitBadData, err)
	}
	if len(packets) == 0 {
		return nil, "", false, fail(exitBadData, "no OpenPGP data")
	}
	switch p := packets[0].Packet.(type) {
	case *packet.SecretKey:
		blockType, legacy = packet.ArmorPrivateKey, p.Version < 6
	case *packet.PublicKey:
		blockType, legacy = packet.ArmorPublicKey, p.Version < 6
	case *packet.Signature:
		blockType, legacy = packet.ArmorSignature, p.Version < 6
		// Signatures followed by anything else start a signed message.
		for _, f := range packets {
			if f.Packet.Tag() != packet.TagSignature {
				blockType = packet.ArmorMessage
			}
		}
	default:
		switch p.Tag() {
		case packet.TagPublicKeySessionKey, packet.TagSymmetricKeySessionKey, packet.TagOnePassSignature,
			packet.TagCompressedData, packet.TagLiteralData, packet.TagSymmetricallyEncrypted,
			packet.TagIntegrityProtected, packet.TagAEADEncrypted, packet.TagMarker:
			blockType = packet.ArmorMessage
		default:
			return nil, "", false, fail(exitBadData, "not the start of OpenPGP data")
		}
	}
	return data, blockType, legacy, nil
}

func armor(in *invocation) error {
	data, blockType, legacy, err := in.material()
	if err != nil {
		return err
	}
	var b bytes.Buffer
	if err := in.write(&b, blockType, legacy, data); err != nil {
		return err
	}
	_, err = in.env.stdout.Write(b.Bytes())
	return err
}

func dearmor(in *invocation) error {
	data, _, _, err := in.material()
	if err != nil {
		return err
	}
	_, err = in.env.stdout.Write(data)
	return err
}
