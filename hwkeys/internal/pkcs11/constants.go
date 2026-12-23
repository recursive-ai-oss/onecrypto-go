package pkcs11

// Return values (pkcs11t.h). Only those something here tells apart are named.
const (
	CKROK                      = 0x0
	CKRGeneralError            = 0x5
	CKRFunctionFailed          = 0x6
	CKRFunctionCanceled        = 0x50
	CKRArgumentsBad            = 0x7
	cKRAttributeSensitive      = 0x11
	cKRAttributeTypeInvalid    = 0x12
	CKRDataInvalid             = 0x20
	CKRDeviceError             = 0x30
	CKRDeviceMemory            = 0x31
	CKRDeviceRemoved           = 0x32
	CKRFunctionNotSupported    = 0x54
	CKRKeyHandleInvalid        = 0x60
	CKRKeySizeRange            = 0x62
	CKRKeyTypeInconsistent     = 0x63
	CKRKeyFunctionNotPermitted = 0x68
	CKRMechanismInvalid        = 0x70
	CKRMechanismParamInvalid   = 0x71
	CKRObjectHandleInvalid     = 0x82
	CKRPINIncorrect            = 0xa0
	CKRPINInvalid              = 0xa1
	CKRPINLenRange             = 0xa2
	CKRPINExpired              = 0xa3
	CKRPINLocked               = 0xa4
	CKRSessionClosed           = 0xb0
	CKRSessionHandleInvalid    = 0xb3
	CKRSessionReadOnly         = 0xb5
	CKRTokenNotPresent         = 0xe0
	CKRTokenNotRecognized      = 0xe1
	CKRTokenWriteProtected     = 0xe2
	CKRUserAlreadyLoggedIn     = 0x100
	CKRUserNotLoggedIn         = 0x101
	CKRUserPINNotInitialized   = 0x102
	CKRCurveNotSupported       = 0x140
	CKRBufferTooSmall          = 0x150
	CKRDomainParamsInvalid     = 0x130
	CKRCryptokiNotInitialized  = 0x190
	CKRAlreadyInitialized      = 0x191
	CKRAttributeValueInvalid   = 0x13
	CKRTemplateIncomplete      = 0xd0
	CKRTemplateInconsistent    = 0xd1
)

// Object classes, key types and attributes.
const (
	CKOCertificate = 0x1
	CKOPublicKey   = 0x2
	CKOPrivateKey  = 0x3
	CKOSecretKey   = 0x4

	CKKRSA           = 0x0
	CKKEC            = 0x3
	CKKGenericSecret = 0x10
	CKKECEdwards     = 0x40
	CKKECMontgomery  = 0x41

	CKAClass              = 0x0
	CKAToken              = 0x1
	CKAPrivate            = 0x2
	CKALabel              = 0x3
	CKAValue              = 0x11
	CKACertificateType    = 0x80
	CKAIssuer             = 0x81
	CKASerialNumber       = 0x82
	CKAKeyType            = 0x100
	CKASubject            = 0x101
	CKAID                 = 0x102
	CKASensitive          = 0x103
	CKAEncrypt            = 0x104
	CKADecrypt            = 0x105
	CKASign               = 0x108
	CKAVerify             = 0x10a
	CKADerive             = 0x10c
	CKAModulus            = 0x120
	CKAModulusBits        = 0x121
	CKAPublicExponent     = 0x122
	CKAValueLen           = 0x161
	CKAExtractable        = 0x162
	CKAECParams           = 0x180
	CKAECPoint            = 0x181
	CKAAlwaysAuthenticate = 0x202
)

// Mechanisms and their parameters.
const (
	CKMRSAPKCSKeyPairGen   = 0x0
	CKMRSAPKCS             = 0x1
	CKMRSAX509             = 0x3
	CKMRSAPKCSOAEP         = 0x9
	CKMRSAPKCSPSS          = 0xd
	CKMSHA1                = 0x220
	CKMSHA224              = 0x255
	CKMSHA256              = 0x250
	CKMSHA384              = 0x260
	CKMSHA512              = 0x270
	CKMECKeyPairGen        = 0x1040
	CKMECDSA               = 0x1041
	CKMECDH1Derive         = 0x1050
	CKMECEdwardsKeyPairGen = 0x1055
	CKMEdDSA               = 0x1057

	CKGMGF1SHA1   = 0x1
	CKGMGF1SHA256 = 0x2
	CKGMGF1SHA384 = 0x3
	CKGMGF1SHA512 = 0x4
	CKGMGF1SHA224 = 0x5
)

// Flags of slots and tokens.
const (
	CKFTokenPresent                = 0x1
	CKFWriteProtected              = 0x2
	CKFLoginRequired               = 0x4
	CKFUserPINInitialized          = 0x8
	CKFProtectedAuthenticationPath = 0x100
	CKFTokenInitialized            = 0x400
	CKFUserPINLocked               = 0x40000

	cKFOSLockingOK   = 0x2
	cKFRWSession     = 0x2
	cKFSerialSession = 0x4
	cKUUser          = 0x1
	cKDNull          = 0x1
	cKZDataSpecified = 0x1
)
