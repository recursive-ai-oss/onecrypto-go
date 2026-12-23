package hwkeys

import (
	"crypto/rsa"
	"errors"
	"fmt"
	"io/fs"
	"strconv"
	"strings"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/hwkeys/internal/pkcs11"
	"recursiveai.org/go/onecrypto/internal/errs"
)

// Reason says why an operation on a module, a token or a key failed.
type Reason int

const (
	// Unavailable means the module or the system libraries could not be loaded
	// or started.
	Unavailable Reason = iota + 1
	// TokenAbsent means there is no such token, or no token in the slot, or a
	// keychain file that is not there.
	TokenAbsent
	// TokenRemoved means the token was taken out while it was used.
	TokenRemoved
	// AmbiguousToken means several tokens match.
	AmbiguousToken
	// ReadOnly means the token or the session does not allow changes.
	ReadOnly
	// Closed means the module, the session or the key is closed. A key is
	// closed too once it was destroyed or the token has ended it, as it does
	// when the user logs out. It matches fs.ErrClosed.
	Closed
	// NotLoggedIn means the token wants [Session.Login] first.
	NotLoggedIn
	// AlreadyLoggedIn means a login to a token that is already logged in, by
	// this or another session. The PIN given was not checked.
	AlreadyLoggedIn
	// BadPIN means the PIN is wrong, unfit or expired, none is set, or the
	// login cannot be made this way.
	BadPIN
	// PINLocked means the token has locked the PIN. Nothing here retries a PIN,
	// so that a program does not lock one by itself.
	PINLocked
	// PromptRequired means the system would have to show a window and
	// [OSKeyOptions.AllowPrompt] is not set. It matches [ErrPromptRequired].
	PromptRequired
	// Cancelled means the user, or the reader, gave up on a PIN or a consent.
	Cancelled
	// KeyNotFound means no key matches. It matches [ErrKeyNotFound].
	KeyNotFound
	// AmbiguousKey means several keys match.
	AmbiguousKey
	// NotAllowed means the key does not permit the operation, or wants a PIN
	// before each use, which is not supported.
	NotAllowed
	// BadPublicKey means the public half of a key is missing, contradicts
	// itself or is of another kind.
	BadPublicKey
	// Algorithm means the token, the system or this package cannot do what was
	// asked: an algorithm, a type of key or an option.
	Algorithm
	// Device means any other failure, and every answer of a module that breaks
	// the specification.
	Device
	// BadSignature means a signature that does not verify under the public key
	// was returned. It was withheld.
	BadSignature
	// Limit means there is, or was returned, more than is read.
	Limit
	// Argument means the call was wrong.
	Argument
)

var reasonNames = [...]string{"", "module or system library unavailable", "no such token", "token removed",
	"several tokens match", "the token or session is read-only", "closed", "not logged in", "already logged in",
	"PIN refused", "PIN locked", "the system would have to show a window, which was not allowed", "cancelled",
	"key not found", "several keys match", "the key does not allow this", "public key not usable",
	"algorithm not supported", "device failure", "signature does not verify", "limit exceeded", "invalid argument"}

// String describes the reason.
func (r Reason) String() string {
	if r > 0 && int(r) < len(reasonNames) {
		return reasonNames[r]
	}
	return "reason " + strconv.Itoa(int(r))
}

// ErrKeyNotFound is matched by the error for a key that a token or a store of
// the operating system does not hold, which is an ordinary answer. It matches
// onecrypto.ErrWrongKey too.
var ErrKeyNotFound = errs.New(errs.ErrWrongKey, "hwkeys: key not found")

// ErrPromptRequired is matched by the error of an operation that the system
// would only perform after showing a window, for a PIN or a consent, when
// [OSKeyOptions.AllowPrompt] is not set. It matches onecrypto.ErrPassphrase
// too.
var ErrPromptRequired = errs.New(errs.ErrPassphrase,
	"hwkeys: the system would have to show a window, which was not allowed (set OSKeyOptions.AllowPrompt)")

// ErrStandInSecretRequired is matched by the error of a PKCS #1 v1.5
// decryption of a session key with a key that yields no secret for the
// stand-in: see [RSAKey.Decrypt] and [OSRSAKey.Decrypt]. Set
// [SessionOptions.StandInSecret] or [OSKeyOptions.StandInSecret]. It matches
// onecrypto.ErrPolicy too.
var ErrStandInSecretRequired = errs.New(errs.ErrPolicy,
	"hwkeys: a StandInSecret is needed to decrypt a session key with this key")

// Error is a failure of a module, a token or a key in it, or of a key of the
// operating system. errors.Is matches it with the error categories of the
// onecrypto package:
//
//   - ErrPassphrase: NotLoggedIn, BadPIN, PINLocked, PromptRequired, Cancelled
//   - ErrWrongKey: KeyNotFound, AmbiguousKey, NotAllowed, BadPublicKey
//   - ErrUnsupported: Algorithm
//   - ErrTampered: BadSignature
//   - ErrLimit: Limit
//   - ErrFormat: Argument
//
// Closed matches fs.ErrClosed. The other reasons have no category.
type Error struct {
	Reason Reason
	// Function is the PKCS #11, CNG or Security function that failed, or "".
	Function string
	// Code is the value the function returned (a CKR_* value, a
	// SECURITY_STATUS or an OSStatus), or 0.
	Code uint64
	// Err says more, or is the underlying error. It may be nil.
	Err error
}

// Error describes the failure.
func (e *Error) Error() string {
	s := "hwkeys: "
	if e.Function != "" {
		s += e.Function + ": "
	}
	s += e.Reason.String()
	if e.Code != 0 && strings.HasPrefix(e.Function, "C_") {
		s += " (" + codeName(e.Code) + ")"
	}
	if e.Err != nil {
		s += ": " + e.Err.Error()
	}
	if e.Reason == PromptRequired {
		s += " (set OSKeyOptions.AllowPrompt)"
	}
	return s
}

// Unwrap returns the underlying error, which may be nil.
func (e *Error) Unwrap() error { return e.Err }

// Is reports whether target is a category of the failure.
func (e *Error) Is(target error) bool {
	switch target {
	case onecrypto.ErrPassphrase:
		switch e.Reason {
		case NotLoggedIn, BadPIN, PINLocked, PromptRequired, Cancelled:
			return true
		}
	case onecrypto.ErrWrongKey:
		switch e.Reason {
		case KeyNotFound, AmbiguousKey, NotAllowed, BadPublicKey:
			return true
		}
	case onecrypto.ErrUnsupported:
		return e.Reason == Algorithm
	case onecrypto.ErrTampered:
		return e.Reason == BadSignature
	case onecrypto.ErrLimit:
		return e.Reason == Limit
	case onecrypto.ErrFormat:
		return e.Reason == Argument
	case fs.ErrClosed:
		return e.Reason == Closed
	case ErrKeyNotFound:
		return e.Reason == KeyNotFound
	case ErrPromptRequired:
		return e.Reason == PromptRequired
	}
	return false
}

func fail(r Reason, detail string) *Error { return &Error{Reason: r, Err: errors.New(detail)} }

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
		return PINLocked
	case pkcs11.CKRPINIncorrect, pkcs11.CKRPINInvalid, pkcs11.CKRPINLenRange, pkcs11.CKRPINExpired,
		pkcs11.CKRUserPINNotInitialized:
		return BadPIN
	case pkcs11.CKRFunctionCanceled:
		return Cancelled
	case pkcs11.CKRDeviceRemoved:
		return TokenRemoved
	case pkcs11.CKRTokenNotPresent, pkcs11.CKRTokenNotRecognized:
		return TokenAbsent
	case pkcs11.CKRTokenWriteProtected, pkcs11.CKRSessionReadOnly:
		return ReadOnly
	case pkcs11.CKRSessionClosed, pkcs11.CKRSessionHandleInvalid, pkcs11.CKRKeyHandleInvalid,
		pkcs11.CKRObjectHandleInvalid:
		return Closed
	case pkcs11.CKRUserNotLoggedIn:
		return NotLoggedIn
	case pkcs11.CKRUserAlreadyLoggedIn:
		return AlreadyLoggedIn
	case pkcs11.CKRKeySizeRange, pkcs11.CKRKeyTypeInconsistent, pkcs11.CKRKeyFunctionNotPermitted:
		return NotAllowed
	case pkcs11.CKRMechanismInvalid, pkcs11.CKRMechanismParamInvalid, pkcs11.CKRCurveNotSupported,
		pkcs11.CKRDomainParamsInvalid:
		return Algorithm
	}
	return Device
}

// wrap turns an error of the call layer into an *Error.
func wrap(err error) error {
	var p *pkcs11.Error
	if !errors.As(err, &p) {
		return err
	}
	e := &Error{Function: p.Function, Code: p.RV, Reason: reasonOf(p.RV)}
	if p.Lie != "" {
		e.Reason, e.Err = Device, errors.New(p.Lie)
		if p.TooLarge {
			e.Reason = Limit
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
