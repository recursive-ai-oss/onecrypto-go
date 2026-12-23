//go:build !(windows && (amd64 || arm64)) && !(darwin && arm64 && !ios)

package hwkeys

import "crypto/x509"

func findOSKey(*x509.Certificate, *OSKeyOptions) (OSKey, error) {
	return nil, unsupportedOS("keys of the operating system are used on Windows and on macOS (arm64)")
}

func osCertificates(*OSKeyOptions) ([][]byte, error) {
	return nil, unsupportedOS("certificates of the operating system are read on Windows and on macOS (arm64)")
}

func openCNGKey(string, *OSKeyOptions) (OSKey, error) {
	return nil, unsupportedOS("CNG keys exist on Windows only")
}
