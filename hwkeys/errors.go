package hwkeys

import (
	"crypto/rsa"
	"errors"
	"fmt"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/hwkeys/internal/pkcs11"
	"recursiveai.org/go/onecrypto/internal/errs"
)

// Reason says what kind of failure an [Error] is.
type Reason int

// The reasons.
const (
	// ReasonModule: the module could not be loaded or started.
	ReasonModule Reason = iota + 1
	// ReasonToken: the token is absent, was removed, is write-protected, or
	// the session is closed or read-only.
	ReasonToken
	// ReasonPIN: the PIN is wrong, unfit or expired, the login was refused, or
	// a key of the operating system wants a PIN or consent it did not get.
	ReasonPIN
	// ReasonPINLocked: the token has locked the PIN. Nothing here retries a
	// PIN, so that a program does not lock one by itself.
	ReasonPINLocked
	// ReasonKey: no key or several keys match, or the key is not allowed the
	// operation.
	ReasonKey
	// ReasonMechanism: the token does not offer the algorithm or its
	// parameters.
	ReasonMechanism
	// ReasonDevice: any other failure of the module, and every answer of it
	// that breaks the specification.
	ReasonDevice
	// ReasonBadSignature: the token returned a signature that does not verify
	// under the public key. It was withheld.
	ReasonBadSignature
	// ReasonLimit: the token holds or returned more than is read.
	ReasonLimit
)

var reasonText = map[Reason]string{
	ReasonModule: "module failure", ReasonToken: "token or session not usable", ReasonPIN: "PIN refused",
	ReasonPINLocked: "PIN locked", ReasonKey: "no usable key", ReasonMechanism: "algorithm not offered",
	ReasonDevice: "device failure", ReasonBadSignature: "signature does not verify", ReasonLimit: "limit exceeded",
}

func (r Reason) String() string {
	if s, ok := reasonText[r]; ok {
		return s
	}
	return fmt.Sprintf("Reason(%d)", int(r))
}

// Error is a failure of a module, a token or a key in it, or of a key of the
// operating system. errors.Is matches it with the error categories of the
// onecrypto package: ReasonPIN and ReasonPINLocked with ErrPassphrase, ReasonKey with ErrWrongKey,
// ReasonMechanism with ErrUnsupported, ReasonBadSignature with ErrTampered and
// ReasonLimit with ErrLimit.
type Error struct {
	Reason Reason
	// Function is the PKCS #11, CNG or Security function that failed, or "".
	Function string
	// Code is the value the function returned (a CKR_* value, a
	// SECURITY_STATUS or an OSStatus), or 0.
	Code uint64

	detail string
	cause  error
}

func (e *Error) Error() string {
	s := "hwkeys: "
	if e.Function != "" {
		s += e.Function + ": "
	}
	switch {
	case e.detail != "":
		s += e.detail
	case e.Code != 0:
		s += e.Reason.String() + " (" + codeName(e.Code) + ")"
	default:
		s += e.Reason.String()
	}
	if e.cause != nil {
		s += ": " + e.cause.Error()
	}
	return s
}

// Unwrap returns the underlying error, if any.
func (e *Error) Unwrap() error { return e.cause }

// Is reports whether e belongs to the category target.
func (e *Error) Is(target error) bool {
	switch e.Reason {
	case ReasonPIN, ReasonPINLocked:
		return target == onecrypto.ErrPassphrase
	case ReasonKey:
		return target == onecrypto.ErrWrongKey
	case ReasonMechanism:
		return target == onecrypto.ErrUnsupported
	case ReasonBadSignature:
		return target == onecrypto.ErrTampered
	case ReasonLimit:
		return target == onecrypto.ErrLimit
	}
	return false
}

func fail(r Reason, detail string) *Error { return &Error{Reason: r, detail: detail} }

func codeName(code uint64) string {
	names := map[uint64]string{
		pkcs11.CKRGeneralError: "CKR_GENERAL_ERROR", pkcs11.CKRFunctionFailed: "CKR_FUNCTION_FAILED",
		pkcs11.CKRArgumentsBad: "CKR_ARGUMENTS_BAD", pkcs11.CKRDeviceError: "CKR_DEVICE_ERROR",
		pkcs11.CKRDeviceMemory: "CKR_DEVICE_MEMORY", pkcs11.CKRDeviceRemoved: "CKR_DEVICE_REMOVED",
		pkcs11.CKRFunctionNotSupported:    "CKR_FUNCTION_NOT_SUPPORTED",
		pkcs11.CKRKeyHandleInvalid:        "CKR_KEY_HANDLE_INVALID",
		pkcs11.CKRKeyFunctionNotPermitted: "CKR_KEY_FUNCTION_NOT_PERMITTED",
		pkcs11.CKRMechanismInvalid:        "CKR_MECHANISM_INVALID",
		pkcs11.CKRMechanismParamInvalid:   "CKR_MECHANISM_PARAM_INVALID", pkcs11.CKRPINIncorrect: "CKR_PIN_INCORRECT",
		pkcs11.CKRPINInvalid: "CKR_PIN_INVALID", pkcs11.CKRPINLenRange: "CKR_PIN_LEN_RANGE",
		pkcs11.CKRPINExpired: "CKR_PIN_EXPIRED", pkcs11.CKRPINLocked: "CKR_PIN_LOCKED",
		pkcs11.CKRSessionClosed:        "CKR_SESSION_CLOSED",
		pkcs11.CKRSessionHandleInvalid: "CKR_SESSION_HANDLE_INVALID",
		pkcs11.CKRSessionReadOnly:      "CKR_SESSION_READ_ONLY", pkcs11.CKRTokenNotPresent: "CKR_TOKEN_NOT_PRESENT",
		pkcs11.CKRTokenWriteProtected:   "CKR_TOKEN_WRITE_PROTECTED",
		pkcs11.CKRUserAlreadyLoggedIn:   "CKR_USER_ALREADY_LOGGED_IN",
		pkcs11.CKRUserNotLoggedIn:       "CKR_USER_NOT_LOGGED_IN",
		pkcs11.CKRUserPINNotInitialized: "CKR_USER_PIN_NOT_INITIALIZED",
	}
	if n, ok := names[code]; ok {
		return n
	}
	return fmt.Sprintf("return value 0x%x", code)
}

func reasonOf(code uint64) Reason {
	switch code {
	case pkcs11.CKRPINLocked:
		return ReasonPINLocked
	case pkcs11.CKRPINIncorrect, pkcs11.CKRPINInvalid, pkcs11.CKRPINLenRange, pkcs11.CKRPINExpired,
		pkcs11.CKRUserPINNotInitialized:
		return ReasonPIN
	case pkcs11.CKRDeviceRemoved, pkcs11.CKRTokenNotPresent, pkcs11.CKRTokenNotRecognized,
		pkcs11.CKRTokenWriteProtected, pkcs11.CKRSessionClosed, pkcs11.CKRSessionHandleInvalid,
		pkcs11.CKRSessionReadOnly, pkcs11.CKRUserAlreadyLoggedIn:
		return ReasonToken
	case pkcs11.CKRKeyHandleInvalid, pkcs11.CKRKeySizeRange, pkcs11.CKRKeyTypeInconsistent,
		pkcs11.CKRKeyFunctionNotPermitted, pkcs11.CKRObjectHandleInvalid, pkcs11.CKRUserNotLoggedIn:
		return ReasonKey
	case pkcs11.CKRMechanismInvalid, pkcs11.CKRMechanismParamInvalid, pkcs11.CKRCurveNotSupported,
		pkcs11.CKRDomainParamsInvalid:
		return ReasonMechanism
	}
	return ReasonDevice
}

// wrap turns an error of the call layer into an *Error.
func wrap(err error) error {
	var p *pkcs11.Error
	if !errors.As(err, &p) {
		return err
	}
	e := &Error{Function: p.Function, Code: p.RV, Reason: reasonOf(p.RV)}
	if p.Lie != "" {
		e.Reason, e.detail = ReasonDevice, p.Lie
		if p.TooLarge {
			e.Reason = ReasonLimit
		}
	}
	return e
}

// unattempted marks a failure of a private-key operation that happened before
// anything was sent to the key: see onecrypto.ErrKeyUnavailable.
func unattempted(err error) error { return errs.Unattempted(err) }

// decryptionError is what every failure after a ciphertext reached the token
// reads as. It carries nothing of what the token said, which may tell good
// padding from bad.
type decryptionError struct{}

func (decryptionError) Error() string {
	return "hwkeys: decryption failed: wrong key or altered data"
}

func (decryptionError) Unwrap() []error { return []error{rsa.ErrDecryption, onecrypto.ErrDecryption} }

var errDecryption error = decryptionError{}
