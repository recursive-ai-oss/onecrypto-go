/* A PKCS #11 module that answers wrongly on request, for tests. LIAR names the
 * lie. Written from the PKCS #11 Specification v3.1; the layouts are those of a
 * 64-bit Unix system. It holds one RSA key (handle 1) with its public values,
 * and one P-256 key (handle 2) with a public key object (handle 3). */
#include <stdlib.h>
#include <string.h>

typedef unsigned long ul;
typedef unsigned char byte;
typedef struct { byte major, minor; } version;
typedef struct { ul type; void *value; ul length; } attribute;
typedef struct { ul type; void *parameter; ul length; } mechanism;
typedef struct { ul hash, mgf, salt; } pss_params;
typedef struct { version v; byte manufacturer[32]; ul flags; byte description[32]; version library; } info;
typedef struct { byte description[64], manufacturer[32]; ul flags; version hw, fw; } slot_info;
typedef struct {
	byte label[32], manufacturer[32], model[16], serial[16];
	ul flags, max_sessions, sessions, max_rw, rw, max_pin, min_pin, public_total, public_free, private_total, private_free;
	version hw, fw;
	byte time[16];
} token_info;
typedef struct { version v; void *f[68]; } function_list;

static int is(const char *lie) {
	const char *now = getenv("LIAR");
	return now && !strcmp(now, lie);
}

static void pad(byte *out, size_t n, const char *s) {
	memset(out, ' ', n);
	memcpy(out, s, strlen(s));
}

static ul initialize(void *args) { return is("initialize-fails") ? 5 : 0; }
static ul finalize(void *reserved) { return 0; }

static ul get_info(info *out) {
	memset(out, 0, sizeof *out);
	out->v.major = 2;
	out->v.minor = 40;
	pad(out->manufacturer, 32, "liar");
	pad(out->description, 32, "liar");
	return 0;
}

static ul list(ul *out, ul *count, ul many) {
	if (!out) {
		*count = many;
		return 0;
	}
	for (ul i = 0; i < *count && i < many; i++) out[i] = i + 1;
	*count = many;
	return 0;
}

static ul slot_list(byte present, ul *out, ul *count) {
	if (is("slot-count-huge")) { *count = 1000000000; return 0; }
	if (is("slot-count-grows") && out) { *count += 100; return 0; }
	if (is("slot-list-always-small") && out) { return 0x150; }
	return list(out, count, 1);
}

static ul get_slot_info(ul slot, slot_info *out) {
	memset(out, 0, sizeof *out);
	out->flags = 1;
	pad(out->description, 64, "slot");
	return 0;
}

static ul get_token_info(ul slot, token_info *out) {
	memset(out, 0, sizeof *out);
	pad(out->label, 32, "liar");
	if (is("strings-unterminated")) {
		memset(out->manufacturer, 0x1b, 32);
		memset(out->model, 0xff, 16);
	}
	out->flags = 0x400 | 0x4 | 0x8;
	out->max_pin = ~0UL;
	out->min_pin = 4;
	return 0;
}

static ul mechanism_list(ul slot, ul *out, ul *count) {
	/* The last one, raw RSA, is offered only where the lie is about it. */
	static const ul offered[] = {1, 0xd, 0x1041, 0x1050, 3};
	ul n = is("raw-vendor-code") ? 5 : 4;
	if (is("mechanism-count-huge")) { *count = 1UL << 40; return 0; }
	if (!out) { *count = n; return 0; }
	memcpy(out, offered, n * sizeof *offered);
	*count = n;
	return 0;
}

static ul open_session(ul slot, ul flags, void *app, void *notify, ul *session) {
	*session = is("no-session-handle") ? 0 : 7;
	return 0;
}
static ul close_session(ul session) { return 0; }
static ul session_info(ul session, ul *out) { out[0] = 1; out[1] = 1; out[2] = 4; out[3] = 0; return 0; }
static ul login(ul session, ul user, byte *pin, ul n) { return is("pin-locked") ? 0xa4 : 0; }
static ul logout(ul session) { return 0; }

static ul wanted_class, wanted_type;
static int find_done;

static ul find_init(ul session, attribute *t, ul n) {
	wanted_class = wanted_type = ~0UL;
	find_done = 0;
	for (ul i = 0; i < n; i++) {
		if (t[i].type == 0) wanted_class = *(ul *)t[i].value;
		if (t[i].type == 0x100) wanted_type = *(ul *)t[i].value;
		if (t[i].type == 3) wanted_type = !memcmp(t[i].value, "ec", 2) ? 3 : 0;
	}
	return 0;
}

static ul find(ul session, ul *out, ul max, ul *count) {
	if (is("find-count-huge")) { *count = 1000; return 0; }
	if (is("label-large")) {
		/* 32 keys, each with a megabyte of label. */
		static int given;
		*count = 0;
		while (given < 32 && *count < max) { out[(*count)++] = 1; given++; }
		return 0;
	}
	if (is("find-never-ends")) { for (ul i = 0; i < max; i++) out[i] = 1; *count = max; return 0; }
	*count = 0;
	if (find_done) return 0;
	find_done = 1;
	if (wanted_class == 3) out[(*count)++] = wanted_type == 3 ? 2 : 1;
	if (wanted_class == 2 && wanted_type == 3) out[(*count)++] = 3;
	if (is("no-object-handle") && *count) out[0] = 0;
	return 0;
}
static ul find_final(ul session) { return 0; }

/* The P-256 base point (FIPS 186), as CKA_EC_POINT holds it. */
static const byte p256_point[] = {0x04, 0x41, 0x04,
	0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2,
	0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96,
	0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16,
	0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5};
static const byte p256_params[] = {0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07};

static ul get_attribute(ul session, ul object, attribute *a, ul n) {
	static byte modulus[256];
	static ul key_type;
	static const byte yes = 1, no = 0, id = 1, exponent[] = {1, 0, 1};
	const void *value = 0;
	ul length = 0;
	memset(modulus, 0xc1, sizeof modulus);
	if (a->type == 3 && is("label-large")) {
		if (a->value) memset(a->value, 0x41, 1 << 20);
		a->length = 1 << 20;
		return 0;
	}
	switch (a->type) {
	case 3: value = object == 1 ? "rsa" : "ec"; length = object == 1 ? 3 : 2; break;
	case 0x102: value = &id; length = 1; break;
	case 0x105: case 0x108: case 0x10c: value = &yes; length = 1; break;
	case 0x202: value = &no; length = 1; break;
	case 0x100: key_type = object == 1 ? 0 : 3; value = &key_type; length = sizeof key_type; break;
	case 0x120:
		if (object != 1) goto absent;
		if (is("modulus-hidden")) { a->length = ~0UL; return 0x11; }
		value = modulus; length = sizeof modulus; break;
	case 0x122: if (object != 1) goto absent; value = exponent; length = 3; break;
	case 0x180: if (object == 1) goto absent; value = p256_params; length = sizeof p256_params; break;
	case 0x181:
		if (object != 3) goto absent;
		value = p256_point; length = sizeof p256_point; break;
	case 0x11: value = modulus; length = is("secret-short") ? 31 : 32; break;
	default: goto absent;
	}
	if (is("attribute-huge")) { a->length = 1UL << 40; return 0; }
	if (!a->value) { a->length = length; return 0; }
	if (is("attribute-grows")) { a->length = length + 1; return 0; }
	if (a->length < length) return 0x150;
	memcpy(a->value, value, length);
	a->length = length;
	return 0;
absent:
	a->length = ~0UL;
	return 0x12;
}

/* The object a signature is asked of: 1 is the RSA key. */
static ul signing;

static ul sign_init(ul session, mechanism *m, ul key) {
	signing = key;
	if (m->type == 0xd) {
		pss_params *p = m->parameter;
		if (m->length != sizeof *p || p->hash != 0x250 || p->mgf != 2 || p->salt != 32) return 7;
	}
	return 0;
}

static ul output(ul size, byte *out, ul *n) {
	if (is("vendor-code")) return 0x80000123UL;
	if (is("too-small")) return 0x150;
	if (is("output-huge")) { *n = 1UL << 40; return 0; }
	if (is("output-longer")) { *n = *n + 1; return 0; }
	if (is("output-short")) size--;
	if (is("output-empty")) size = 0;
	if (is("output-long")) size++;
	if (size > *n) return 0x150;
	memset(out, 0x5a, size);
	*n = size;
	return 0;
}

static ul sign(ul session, byte *data, ul length, byte *out, ul *n) { return output(signing == 1 ? 256 : 64, out, n); }

static ul decrypt_init(ul session, mechanism *m, ul key) { return 0; }

static ul decrypt(ul session, byte *data, ul length, byte *out, ul *n) {
	if (is("padding-code")) return 0x40;
	if (is("length-code")) return 0x41;
	if (is("removed-code")) return 0x32;
	if (is("decrypt-vendor-code") || is("raw-vendor-code")) return 0x80000123UL;
	if (is("decrypt-too-small")) return 0x150;
	if (is("decrypt-huge")) { *n = 1UL << 40; return 0; }
	*n = is("decrypt-long") ? 257 : 256;
	memset(out, 0x5a, *n);
	return 0;
}

static ul destroy(ul session, ul object) { return 0; }

static ul derive(ul session, mechanism *m, ul base, attribute *t, ul n, ul *object) {
	*object = 9;
	return 0;
}

static function_list functions;

ul C_GetFunctionList(function_list **out) {
	functions.v.major = is("version-unknown") ? 9 : 2;
	functions.v.minor = 40;
	void **f = functions.f;
	f[0] = (void *)initialize;
	f[1] = (void *)finalize;
	f[2] = (void *)get_info;
	f[3] = (void *)C_GetFunctionList;
	f[4] = (void *)slot_list;
	f[5] = (void *)get_slot_info;
	f[6] = (void *)get_token_info;
	f[7] = (void *)mechanism_list;
	f[12] = (void *)open_session;
	f[13] = (void *)close_session;
	f[15] = (void *)session_info;
	f[18] = (void *)login;
	f[19] = (void *)logout;
	f[22] = (void *)destroy;
	f[24] = (void *)get_attribute;
	f[26] = (void *)find_init;
	f[27] = (void *)find;
	f[28] = (void *)find_final;
	f[33] = (void *)decrypt_init;
	f[34] = (void *)decrypt;
	f[42] = (void *)sign_init;
	f[43] = is("function-missing") ? 0 : (void *)sign;
	f[62] = (void *)derive;
	*out = is("no-list") ? 0 : &functions;
	return 0;
}
