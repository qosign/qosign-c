#include "py/nlr.h"
#include "py/obj.h"
#include "py/runtime.h"
#include "py/binary.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "p256.h"
#include "p256_ecdsa.h"

// #include "mincrypt.h" // Micropython does not require this; testing purpose

uint8_t* hexstr_to_uint8_array(const char* hexstr)
{
    size_t len = strlen(hexstr);
    size_t final_len = len / 2;
    uint8_t* buf = (uint8_t*) malloc(final_len);
    for (size_t i=0, j=0; j < final_len; i+=2, j++)
        buf[j] = (hexstr[i] % 32 + 9) % 25 * 16 + (hexstr[i+1] % 32 + 9) % 25;
    return buf;
}

p256_int p256_read_hex(const char* hexstr) {
	uint8_t* val = hexstr_to_uint8_array(hexstr);
	p256_int ret;
	p256_from_bin(val, &ret);
	free(val);
	return ret;
}

// Micropython does not use this function; testing purpose
// int verify(const char* key, const char* m, const char* sig) {
// 	size_t len = strlen(key);
// 	size_t seg = len / 2;
// 	char x[seg + 1];
// 	char y[seg + 1];
// 	memcpy(x, &key[0], seg);
// 	memcpy(y, &key[seg], seg);
// 	len = strlen(sig);
// 	seg = len / 2;
// 	char r[seg + 1];
// 	char s[seg + 1];
// 	memcpy(r, &sig[0], seg);
// 	memcpy(s, &sig[seg], seg);
// 	p256_int px = p256_read_hex(x);
// 	p256_int py = p256_read_hex(y);
// 	p256_int pm = p256_read_hex(m);
// 	p256_int pr = p256_read_hex(r);
// 	p256_int ps = p256_read_hex(s);
// 	int ret = p256_ecdsa_verify(&px, &py, &pm, &pr, &ps);
// 	return ret;
// } // verify

// Micropython-compatible code
STATIC mp_obj_t mincrypt_verify(mp_obj_t k, mp_obj_t m, mp_obj_t s) {
	const char* key = mp_obj_str_get_str(k);
	const char* sig = mp_obj_str_get_str(s);

	size_t len = strlen(key);
	size_t seg = len / 2;
	char x[seg + 1];
	char y[seg + 1];
	memcpy(x, &key[0], seg);
	memcpy(y, &key[seg], seg);

	len = strlen(sig);
	seg = len / 2;
	char r[seg + 1];
	char s[seg + 1];
	memcpy(r, &sig[0], seg);
	memcpy(s, &sig[seg], seg);

	p256_int px = p256_read_hex(x);
	p256_int py = p256_read_hex(y);
	p256_int pm = p256_read_hex(mp_obj_str_get_str(m));
	p256_int pr = p256_read_hex(r);
	p256_int ps = p256_read_hex(s);

	return mp_obj_new_int(p256_ecdsa_verify(&px, &py, &pm, &pr, &ps));
}
STATIC MP_DEFINE_CONST_FUN_OBJ_3(mincrypt_verify_obj, mincrypt_verify);

STATIC const mp_rom_map_elem_t mincrypt_globals_table[] = {
    { MP_ROM_QSTR(MP_QSTR___name__), MP_ROM_QSTR(MP_QSTR_mincrypt) },
    { MP_ROM_QSTR(MP_QSTR_verify), MP_ROM_PTR(&mincrypt_verify_obj) },
};

STATIC MP_DEFINE_CONST_DICT (
    mp_module_mincrypt_globals,
    mincrypt_globals_table
);

const mp_obj_module_t mp_module_mincrypt = {
    .base = { &mp_type_module },
    .globals = (mp_obj_dict_t*)&mp_module_mincrypt_globals,
};
