package legacy_test

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/dsa" //lint:ignore SA1019 the keys this package reads are of this type
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/big"

	"recursiveai.org/go/onecrypto/legacy"
)

func ExampleNewCAST5() {
	// The first test vector of RFC 2144, appendix B.1.
	key, _ := hex.DecodeString("0123456712345678234567893456789a")
	block, err := legacy.NewCAST5(key)
	if err != nil {
		panic(err)
	}
	data, _ := hex.DecodeString("238b4fe5847e44b2")
	block.Decrypt(data, data)
	fmt.Printf("%x\n", data)
	// Output: 0123456789abcdef
}

func ExampleNewIDEA() {
	// The test values of the IDEA proposal.
	key, _ := hex.DecodeString("00010002000300040005000600070008")
	block, err := legacy.NewIDEA(key)
	if err != nil {
		panic(err)
	}
	data, _ := hex.DecodeString("11fbed2b01986de5")
	block.Decrypt(data, data)
	fmt.Printf("%x\n", data)
	// Output: 0000000100020003
}

func ExampleNewTwofish() {
	block, err := legacy.NewTwofish(make([]byte, 16))
	if err != nil {
		panic(err)
	}
	data, _ := hex.DecodeString("9f589f5cf6122c32b6bfec2f2ae8c35a")
	block.Decrypt(data, data)
	fmt.Printf("%x\n", data)
	// Output: 00000000000000000000000000000000
}

func ExampleNewRIPEMD160() {
	h := legacy.NewRIPEMD160()
	h.Write([]byte("abc"))
	fmt.Printf("%x\n", h.Sum(nil))
	// Output: 8eb208f7e05d987a9b044a8e98c6b087f15a0bfc
}

// FromBlock gives a current cipher to the modes of this package.
func ExampleFromBlock() {
	aesBlock, err := aes.NewCipher(make([]byte, 16))
	if err != nil {
		panic(err)
	}
	iv := make([]byte, 16)
	data := []byte("old data")
	//lint:ignore SA1019 this writes the old data the example then reads
	cipher.NewCFBEncrypter(aesBlock, iv).XORKeyStream(data, data)

	stream, err := legacy.NewCFBDecrypter(legacy.FromBlock(aesBlock), iv)
	if err != nil {
		panic(err)
	}
	stream.XORKeyStream(data, data)
	fmt.Println(string(data))
	// Output: old data
}

func ExampleNewOpenPGPCFBDecrypter() {
	// The body of a CAST5 packet written by GnuPG, with its session key.
	key, _ := hex.DecodeString("c7837ceca992c7ed02f765f94da3cc2d")
	data, _ := hex.DecodeString("d8a291a2df43b90e676eb5b9444ee3fca40e8f1d91170dc975a62db68d4c0ba303a0476acc528510efb1d0b49ff5c1c7b57db0341ff5f35e88db4196ba109453206a91693e3ae78659e70afa430c19519a8f1cab4cf363239c8aa2da600583d33fc90d5a57083744e990fc7393fef2bd7fa04fc699a5bf0278b43a")
	block, err := legacy.NewCAST5(key)
	if err != nil {
		panic(err)
	}
	legacy.NewOpenPGPCFBDecrypter(block).XORKeyStream(data, data)

	// After the random prefix of 8+2 bytes comes a literal data packet (tag
	// byte, length, format "b" and the file name "plain").
	fmt.Printf("%x\n", data[legacy.CAST5BlockSize+2:][:9])
	// Output: ac6f6205706c61696e
}

func ExampleUnpadPKCS7() {
	data, err := legacy.UnpadPKCS7([]byte("secret\x02\x02"), 8)
	if err != nil {
		panic(err)
	}
	fmt.Println(string(data))
	// Output: secret
}

func ExampleVerifyDSAASN1() {
	number := func(s string) *big.Int {
		n, _ := new(big.Int).SetString(s, 16)
		return n
	}
	// A key and a signature of the Wycheproof test vectors.
	pub := &dsa.PublicKey{
		Parameters: dsa.Parameters{
			P: number("00faa45850a6f185cff01790524f60c6867461578fcb013cf340fe495b43b46acc759c0d2f61bfaef901f510274298876f3048f41d13697ccb77fb540ed0b3fbc7a60a3c97297310fa929d90837eeb6ed0ee82a36c5f4c9dc4e2ea07d20f27675c48152abdf6f6dba66cfd8f58aed85d77ae8bb367b1348a5f46099d511507ad6575bbf8ec6ba48baa620cdcf1bd2ec7aaafeae6d98d235921203af64814163cdd11424968f5ab77fad662306eea7ee69792f2b5d39d658ab9d927f368e68363ac18178e30409633c4d488fb1fb92d22bca9214a4dfb720f28f4511f9be42e53e7f907d2d41f92bac9ca5e87580082390bbd0c229b2dc7e899aed654f7df062cf9"),
			Q: number("00fefbe4917b5ea7dbb3d5c62dc15bf430d8464813d2431819fe556832c3889d2f"),
			G: number("38971fbfad52d9e8a84a2c17ed90ccff311648100e962c3269be255cab1471507ba40f457f5fb7990f6591b72b146e65213c619275b9b58d7597f41b42c55535592301e35b3a469dd5b204d70ccdd3cd477f65bd0f52eae53578fee143a43ae68b725c3c324fc91a84ecb7489dc67346ad11f3a0afdea009ce53201fa12207aea5b4461ab0ffaa801beab94f648797aa1192be18345b270435ccb4678ce663c7bf35f7a7a3c98fc4907bd12701230469a18e3ae6327acad29dac259bc5f5e912e64fe7ad0364af74ecace858cbf7a36a1dac9f9ddc7665fb7c639019971cc2691e2b586666691914b4f3785ef0d1a83f34a8130ed29724ce443493fceee25aa7"),
		},
		Y: number("669300e7128ef31a126fb015c525596a21bbd43082f8ca6d6f7a9974e4825085d1a50092956cd02016206c572d43eb90146f384454ac7f185f85af8855efcd3b9116c14e4ff859e07b2dad84f91fe23d7c09945368db0ab30fff942741fcfa40f39ea82596370149bf168b79ef3067ba883ee3af6025465a79e96de11bd2f7f6eda740398ef4347ee4551b8571281272f5cb83b0356f37e3ed5a19b084dff5156a3c78f8fdc3ccb5b3db431aa08a280c4a9da780aa4eeca8fb74ed7135b1370121c15328f17e0504ea2e2c68e2e53268f875f17ce3cabd34e77866711c68c711a8ea4fa136a685cd07f5fff584d6c813cf3bffd0d705795998562b9235e61430"),
	}
	message, _ := hex.DecodeString("313233343030")
	signature, _ := hex.DecodeString("3045022100abd2a785a219e884fd96d92b8b29ba2b68e4a693ab9c4a55d98ca24addb271ad02205bf17d17a8d9172cab83df9e56cccce8f282e35bbdbe99eadf8bc20ae9722c6f")
	digest := sha256.Sum256(message)
	fmt.Println(legacy.VerifyDSAASN1(pub, digest[:], signature))
	digest[0] ^= 1
	fmt.Println(legacy.VerifyDSAASN1(pub, digest[:], signature))
	// Output:
	// <nil>
	// legacy: DSA signature does not verify
}
