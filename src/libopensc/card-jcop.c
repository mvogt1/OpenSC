/*
 * card-jcop.c
 *
 * Copyright (C) 2003 Chaskiel Grundman <cg2v@andrew.cmu.edu>
 * Copyright (C) 2026 Martin Vogt <mvogt1@gmail.com>
 * 
 * 
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "internal.h"
#include "cardctl.h"
#include "asn1.h"
#include <assert.h>
#include <string.h>
#include <stdlib.h>

static struct sc_card_operations jcop_ops;
static struct sc_card_driver jcop_drv = {
     "ePKI cPKCS-15 Applet",
     "jcop",
     &jcop_ops,
     NULL, 0, NULL
};

typedef struct jcop_private_data_s 
{
     struct sc_file *virtmf;

     int has_change_counter;
     size_t change_counter;

     char name[64];   /* card->name points here: "<JavaCard> ePKI <major>.<minor>" */
} jcop_private_data_t ;
#define DRVDATA(card)   ((jcop_private_data_t *) ((card)->drv_data))

static int jcop_finish(struct sc_card *card)
{
     jcop_private_data_t *drvdata=DRVDATA(card);
     
     if (drvdata) {
	  sc_file_free(drvdata->virtmf);
	  

	  if (card->name == drvdata->name)
	       card->name = NULL;
	  free(drvdata);
	  card->drv_data=NULL;
     }
     
     return 0;
}

static const unsigned char jcop_aid[] = {
          /*                     0x63,0x50,0x4B,0x43,0x53,0x2D,0x31,0x35 */
		0xA0, 0x00, 0x00, 0x00, 'c', 'P', 'K', 'C', 'S', '-', '1', '5' };


static const struct sc_card_operations *iso_ops = NULL;

static const struct sc_atr_table jcop_atrs[] = {
     { "3B:F9:96:00:00:80:31:FE:45:53:43:45:37:20:00:00:20:20:27", NULL, "SmartCafe Expert 7", SC_CARD_TYPE_JCOP_V4_7, 0, NULL },
     { NULL, NULL, NULL, 0, 0, NULL }
};


/*
 * ATR and AID are shared with other cPKCS-15 applets (e.g. IBM BlueZ).
 * The ePKI applet answers the proprietary GET DATA 80 CA 01 82 with 2 bytes.
 * Refuse the applet if the version is below 2.130.
 */
static int jcop_is_epki(struct sc_card *card,u8* buf,size_t buflen)
{
     sc_apdu_t apdu;
     int rv;

     sc_format_apdu(card, &apdu, SC_APDU_CASE_2_SHORT, 0xca, 0x01, 0x82);
     apdu.cla = 0x80;
     apdu.resp = buf;
     apdu.resplen = buflen;
     apdu.le = buflen;
     rv = sc_transmit_apdu(card, &apdu);
     if (rv != SC_SUCCESS)
          return 0;
     if (apdu.sw1 != 0x90 || apdu.sw2 != 0x00 || apdu.resplen != 2)
          return 0;
     /* refuse version below 2.130 */
     if (buf[0] < 0x02 || (buf[0] == 0x02 && buf[1] < 0x82)) {
          sc_log(card->ctx, "ePKI GET DATA : %u.%u < 2.130 (too old)", buf[0], buf[1]);
          return 0;
     }
     sc_log(card->ctx, "ePKI GET DATA : %u.%u >= 2.130 (ok)", buf[0], buf[1]);
     return apdu.resplen;
}

static int jcop_match_card(struct sc_card *card)
{
     int rv, idx;
     u8 rbuf[2]; /* will hold version major.minor*/
     /* static ATR check first: no APDU for unrelated cards */
     idx = _sc_match_atr(card, jcop_atrs, &card->type);
     if (idx < 0)
          return 0;
     rv = iso7816_select_aid(card, jcop_aid, sizeof(jcop_aid), NULL, NULL);
     if (rv != SC_SUCCESS)
          return 0;
     rv = jcop_is_epki(card,rbuf,sizeof(rbuf));
     if (!rv)
          return 0;
     /* static name for now; jcop_init() replaces it with "<JavaCard> ePKI <version>" */
     card->name = jcop_atrs[idx].name;
     return 1; 
}


static sc_file_t* jcop_new_mf(void)
{
	sc_file_t *mf = sc_file_new();

	if (mf) {
		mf->path = *sc_get_mf_path();
		mf->id = 0x3F00;
		mf->type = SC_FILE_TYPE_DF;
		mf->magic = SC_FILE_MAGIC;
	}
	return mf;
}


/*
 * EF 6378 in the application DF has the layout of the minidriver cardcf
 * file: version, PIN freshness, containers freshness and files freshness,
 * the last two as 16 bit little endian counters. Both counters are
 * combined into the change counter, it is read once per session.
 */
static void jcop4_read_change_counter(struct sc_card *card)
{
	jcop_private_data_t *drvdata = DRVDATA(card);
	struct sc_path path;
	u8 buf[6];
	int r;

	sc_format_path("6378", &path);
	path.type = SC_PATH_TYPE_FILE_ID;
	r = sc_select_file(card, &path, NULL);
	if (r == SC_SUCCESS)
		r = sc_read_binary(card, 0, buf, sizeof buf, 0);
	if (r != (int)sizeof buf) {
		sc_log(card->ctx, "No change counter: %d", r);
		return;
	}
	drvdata->change_counter = (size_t)(buf[4] | buf[5] << 8) << 16 |
			(buf[2] | buf[3] << 8);
	drvdata->has_change_counter = 1;
	sc_log(card->ctx, "Change counter: %zu", drvdata->change_counter);
}

static int jcop_init(struct sc_card *card)
{
     jcop_private_data_t *drvdata;
     unsigned long flags;
     int r;

     LOG_FUNC_CALLED(card->ctx);
     r = iso7816_select_aid(card,jcop_aid, sizeof(jcop_aid), NULL, NULL);
	LOG_TEST_RET(card->ctx, r, "Cannot select JCOP application");


     drvdata=malloc(sizeof(jcop_private_data_t));
     if (!drvdata)
          LOG_FUNC_RETURN(card->ctx, SC_ERROR_OUT_OF_MEMORY);
     memset(drvdata, 0, sizeof(jcop_private_data_t));

     drvdata->virtmf=jcop_new_mf();
     if (!drvdata->virtmf) {
          free(drvdata);
          LOG_FUNC_RETURN(card->ctx, SC_ERROR_OUT_OF_MEMORY);
     }
     
     
     card->drv_data = drvdata;
     card->cla = 0x00;

     /* Name: JavaCard from the ATR table plus ePKI applet version.
      * Built here, not in match_card(): OpenSC resets the card after a failed match
      * and calls finish() only after a successful init(). */
     {
          u8 ver[2];
          int idx = _sc_match_atr(card, jcop_atrs, NULL);
          const char *javacard = idx >= 0 ? jcop_atrs[idx].name : "JavaCard";

          if (jcop_is_epki(card, ver, sizeof(ver)))
               snprintf(drvdata->name, sizeof(drvdata->name), "%s ePKI %u.%u",
                        javacard, ver[0], ver[1]);
          else
               snprintf(drvdata->name, sizeof(drvdata->name), "%s ePKI", javacard);
          card->name = drvdata->name;
     }

     /* the card does raw RSA only, padding is done on the host */
     flags = SC_ALGORITHM_RSA_PAD_NONE;
     flags |= SC_ALGORITHM_RSA_HASH_NONE;
     flags |= SC_ALGORITHM_ONBOARD_KEY_GEN;
     _sc_card_add_rsa_alg(card, 512, flags, 0);
     _sc_card_add_rsa_alg(card, 768, flags, 0);
     _sc_card_add_rsa_alg(card, 1024, flags, 0);
     _sc_card_add_rsa_alg(card, 2048, flags, 0);
     /* 4096 needs decipher with 512 byte responses, not supported yet */

     /* State that we have an RNG */
     card->caps |= SC_CARD_CAP_RNG;

     /* ePKI supports extended APDU, but caps it at 256/256 bytes, which means
      * no roundtrip time gain, with bigger single APDUs.
      * As a result using APDU_EXT or not shows no performance differences. */
     card->caps |= SC_CARD_CAP_APDU_EXT;

     /* writes are sent as short APDUs */
     card->max_send_size = 255;
     //card->max_recv_size = 256;

     jcop4_read_change_counter(card);

     LOG_FUNC_RETURN(card->ctx, SC_SUCCESS);
}




/*
 * The applet is selected by AID in init and must stay in its DF:
 * a real SELECT 3F00 leaves it (no FCI, MSE then fails with 6A81),
 * and the application DF 5015 cannot be selected by FID. So 3F00
 * and 5015 are stripped from paths and answered by a virtual MF.
 * The applet has no EF.DIR.
 */
static int jcop4_select_file(struct sc_card *card, const struct sc_path *in_path,
		struct sc_file **file_out)
{
	struct sc_path path = *in_path;

	LOG_FUNC_CALLED(card->ctx);

	if (path.aid.len == sizeof jcop_aid && memcmp(path.aid.value, jcop_aid, sizeof jcop_aid) == 0)
		path.aid.len = 0;

	if (path.type == SC_PATH_TYPE_PATH || path.type == SC_PATH_TYPE_FILE_ID) {
		if (path.len >= 2 && memcmp(path.value, "\x3F\x00", 2) == 0) {
			memmove(path.value, path.value + 2, path.len - 2);
			path.len -= 2;
		}
		if (path.type == SC_PATH_TYPE_PATH && path.len >= 2 &&
				memcmp(path.value, "\x50\x15", 2) == 0) {
			memmove(path.value, path.value + 2, path.len - 2);
			path.len -= 2;
		}
		if (path.len >= 2 && memcmp(path.value, "\x2F\x00", 2) == 0)
			LOG_FUNC_RETURN(card->ctx, SC_ERROR_FILE_NOT_FOUND);
		if (path.len == 0) {
			sc_file_dup(file_out, DRVDATA(card)->virtmf);
			LOG_FUNC_RETURN(card->ctx, SC_SUCCESS);
		}
	}
	LOG_FUNC_RETURN(card->ctx, iso_ops->select_file(card, &path, file_out));
}

static void jcop4_sec_attr_to_acl(struct sc_file *file);


static int jcop_process_fci(struct sc_card *card, struct sc_file *file,
			    const u8 *buf, size_t buflen) {
     struct sc_card_driver *iso_drv = sc_get_iso7816_driver();
     const struct sc_card_operations *iso_ops = iso_drv->ops;
     int r;

     LOG_FUNC_CALLED(card->ctx);

     r=iso_ops->process_fci(card, file, buf, buflen);
     
     if (r < 0)
       LOG_FUNC_RETURN(card->ctx, r);

     /* the ASN tag 0x80 (file size) of a record file does not cover all records */
     if ((file->ef_structure == SC_FILE_EF_LINEAR_VARIABLE ||
		     file->ef_structure == SC_FILE_EF_LINEAR_VARIABLE_TLV) &&
		     file->record_length && file->record_count)
	  file->size = file->record_length * file->record_count;
     if (file->type != SC_FILE_TYPE_DF) {
	  jcop4_sec_attr_to_acl(file);
     } else {
	  /* The DF security attributes (8 bytes) are not decoded yet */
	  sc_file_add_acl_entry(file, SC_AC_OP_SELECT, SC_AC_NONE, 0);
	  sc_file_add_acl_entry(file, SC_AC_OP_LIST_FILES, SC_AC_NONE, 0);
     }
     LOG_FUNC_RETURN(card->ctx, r);
}

/*
 * The security attributes (tag 86) hold one byte per operation:
 * 00 = always, FF = never, otherwise the PKCS#15 authId of the PIN.
 * The applet uses authId 03 for the User PIN (reference 1) and
 * authId 04 for the SO PIN (reference 2).
 */
static const struct {
	u8 auth_id;
	int pin_ref;
} jcop4_pins[] = {
	{ 0x03, 1 },
	{ 0x04, 2 },
};

/* EF security attribute bytes, unknown positions are -1 */
static const int jcop4_ef_ops[] = {
	SC_AC_OP_READ, SC_AC_OP_UPDATE, SC_AC_OP_WRITE, -1, -1, SC_AC_OP_DELETE
};

static void jcop4_add_acl(struct sc_file *file, unsigned int op, u8 auth_id)
{
	size_t i;

	if (auth_id == 0x00) {
		sc_file_add_acl_entry(file, op, SC_AC_NONE, SC_AC_KEY_REF_NONE);
		return;
	}
	if (auth_id == 0xFF) {
		sc_file_add_acl_entry(file, op, SC_AC_NEVER, SC_AC_KEY_REF_NONE);
		return;
	}
	for (i = 0; i < sizeof(jcop4_pins) / sizeof(jcop4_pins[0]); i++) {
		if (jcop4_pins[i].auth_id == auth_id) {
			sc_file_add_acl_entry(file, op, SC_AC_CHV, jcop4_pins[i].pin_ref);
			return;
		}
	}
	sc_file_add_acl_entry(file, op, SC_AC_UNKNOWN, SC_AC_KEY_REF_NONE);
}

static int jcop4_acl_to_auth_id(const struct sc_file *file, unsigned int op)
{
	const struct sc_acl_entry *e = sc_file_get_acl_entry(file, op);
	size_t i;

	if (e == NULL || e->method == SC_AC_NEVER)
		return 0xFF;
	if (e->method == SC_AC_NONE)
		return 0x00;
	if (e->method == SC_AC_CHV) {
		for (i = 0; i < sizeof(jcop4_pins) / sizeof(jcop4_pins[0]); i++)
			if (jcop4_pins[i].pin_ref == (int)e->key_ref)
				return jcop4_pins[i].auth_id;
	}
	return -1;
}

/* map the security attributes (tag 86) of an EF to ACLs */
static void jcop4_sec_attr_to_acl(struct sc_file *file)
{
	size_t i;

	if (file->type == SC_FILE_TYPE_DF ||
			file->sec_attr_len != sizeof(jcop4_ef_ops) / sizeof(jcop4_ef_ops[0]))
		return;
	for (i = 0; i < file->sec_attr_len; i++) {
		if (jcop4_ef_ops[i] >= 0)
			jcop4_add_acl(file, jcop4_ef_ops[i], file->sec_attr[i]);
	}
}

/* map the ACLs of an EF or a key object to the security attributes (tag 86) */
static int jcop4_acl_to_sec_attr(struct sc_file *file)
{
	u8 sec_attr[10];
	size_t len, i;
	int r;

	if (file->type == SC_FILE_TYPE_WORKING_EF) {
		len = sizeof(jcop4_ef_ops) / sizeof(jcop4_ef_ops[0]);
		for (i = 0; i < len; i++) {
			r = 0xFF;
			if (jcop4_ef_ops[i] >= 0)
				r = jcop4_acl_to_auth_id(file, jcop4_ef_ops[i]);
			if (r < 0)
				return SC_ERROR_NOT_SUPPORTED;
			sec_attr[i] = (u8)r;
		}
	} else if (file->type == SC_FILE_TYPE_INTERNAL_EF) {
		r = jcop4_acl_to_auth_id(file, SC_AC_OP_CRYPTO);
		if (r < 0)
			return SC_ERROR_NOT_SUPPORTED;
		/* the meaning of the single bytes is not documented */
		len = sizeof sec_attr;
		memset(sec_attr, 0xFF, len);
		sec_attr[0] = 0x00;
		sec_attr[1] = sec_attr[5] = sec_attr[7] = sec_attr[8] = sec_attr[9] = (u8)r;
	} else {
		return SC_ERROR_NOT_SUPPORTED;
	}
	return sc_file_set_sec_attr(file, sec_attr, len);
}

/*
 * The applet expects a FCP template (62) with the file size in tag 80,
 * the ISO variant (6F, 81) is rejected.
 */
static int jcop4_construct_fci(struct sc_card *card, const sc_file_t *file,
		u8 *out, size_t *outlen)
{
	u8 *p = out;
	u8 buf[2];
	int r;

	if (*outlen < 2)
		return SC_ERROR_BUFFER_TOO_SMALL;
	if (file->size > 0xFFFF)
		return SC_ERROR_INVALID_ARGUMENTS;
	*p++ = 0x62;
	p++;

	buf[0] = (file->size >> 8) & 0xFF;
	buf[1] = file->size & 0xFF;
	r = sc_asn1_put_tag(0x80, buf, 2, p, *outlen - (p - out), &p);
	LOG_TEST_RET(card->ctx, r, "Cannot encode file size");

	if (file->type_attr_len) {
		r = sc_asn1_put_tag(0x82, file->type_attr, file->type_attr_len,
				p, *outlen - (p - out), &p);
	} else if (file->type == SC_FILE_TYPE_WORKING_EF &&
			file->ef_structure == SC_FILE_EF_TRANSPARENT) {
		buf[0] = 0x01;
		r = sc_asn1_put_tag(0x82, buf, 1, p, *outlen - (p - out), &p);
	} else {
		r = SC_ERROR_NOT_SUPPORTED;
	}
	LOG_TEST_RET(card->ctx, r, "Cannot encode file descriptor");

	buf[0] = (file->id >> 8) & 0xFF;
	buf[1] = file->id & 0xFF;
	r = sc_asn1_put_tag(0x83, buf, 2, p, *outlen - (p - out), &p);
	LOG_TEST_RET(card->ctx, r, "Cannot encode file id");

	if (file->sec_attr_len) {
		r = sc_asn1_put_tag(0x86, file->sec_attr, file->sec_attr_len,
				p, *outlen - (p - out), &p);
		LOG_TEST_RET(card->ctx, r, "Cannot encode security attributes");
	}
	if (p - out - 2 > 0x7F)
		return SC_ERROR_INVALID_ARGUMENTS;
	out[1] = (u8)(p - out - 2);

	*outlen = p - out;
	return SC_SUCCESS;
}

/*
 * Create a transparent EF or an RSA key object (internal EF) in the
 * application DF:
 *   EF:  00 E0 00 00  62 [80 size] [82 01] [83 fid] [86 6 bytes]
 *   key: 80 E0 00 07  62 [80 bits] [82 51] [83 fid] [86 10 bytes]
 */
static int jcop4_create_file(struct sc_card *card, struct sc_file *file)
{
	struct sc_apdu apdu;
	u8 sbuf[SC_MAX_APDU_BUFFER_SIZE];
	u8 fdb;
	size_t len;
	int r;

	LOG_FUNC_CALLED(card->ctx);

	if (file->type == SC_FILE_TYPE_WORKING_EF &&
			file->ef_structure != SC_FILE_EF_TRANSPARENT)
		LOG_FUNC_RETURN(card->ctx, SC_ERROR_NOT_SUPPORTED);

	r = jcop4_acl_to_sec_attr(file);
	LOG_TEST_RET(card->ctx, r, "Cannot set security attributes");

	if (file->type == SC_FILE_TYPE_WORKING_EF) {
		r = iso_ops->create_file(card, file);
		LOG_TEST_RET(card->ctx, r, "CREATE FILE failed");
	} else if (file->type == SC_FILE_TYPE_INTERNAL_EF) {
		/* the size of a key object is the key length in bits */
		fdb = 0x51;
		r = sc_file_set_type_attr(file, &fdb, 1);
		LOG_TEST_RET(card->ctx, r, "Cannot set file descriptor");

		len = sizeof sbuf;
		r = card->ops->construct_fci(card, file, sbuf, &len);
		LOG_TEST_RET(card->ctx, r, "construct_fci() failed");

		/* key objects are created with a proprietary command */
		sc_format_apdu(card, &apdu, SC_APDU_CASE_3_SHORT, 0xE0, 0x00, 0x07);
		apdu.cla = 0x80;
		apdu.data = sbuf;
		apdu.datalen = len;
		apdu.lc = len;

		r = sc_transmit_apdu(card, &apdu);
		LOG_TEST_RET(card->ctx, r, "APDU transmit failed");
		r = sc_check_sw(card, apdu.sw1, apdu.sw2);
		LOG_TEST_RET(card->ctx, r, "CREATE FILE failed");
	}

	LOG_FUNC_RETURN(card->ctx, r);
}



static int jcop4_set_security_env(sc_card_t *card,
                                    const sc_security_env_t *env_in,
                                    int se_num)
{
     assert(card != NULL && env_in != NULL);

     struct sc_context* ctx = card->ctx;
	struct sc_card_driver *iso_drv = sc_get_iso7816_driver();
     const struct sc_card_operations *iso_ops = iso_drv->ops;
     const unsigned long flags_required = SC_SEC_ENV_ALG_PRESENT | SC_SEC_ENV_KEY_REF_PRESENT;
     int r;
     // make copy of env, because we change it for SC_SEC_ENV_ALG_REF_PRESENT
     struct sc_security_env env_tmp=*env_in;
     struct sc_security_env* env=&env_tmp;

	LOG_FUNC_CALLED(ctx);

     if (!(env->flags & flags_required)) {
          sc_log(card->ctx, "ERROR: MSE needs ALG_PRESENT and KEY_REF_PRESENT\n");
          LOG_FUNC_RETURN(card->ctx, SC_ERROR_NOT_SUPPORTED );
     }

     if (env->algorithm != SC_ALGORITHM_RSA) {
          sc_log(card->ctx, "ERROR: Only RSA algorithm supported.\n");
          LOG_FUNC_RETURN(card->ctx, SC_ERROR_NOT_SUPPORTED );
     }

     /* This writes { 0x80, 0x01, 0x<algorithm_ref> } in iso7816. */
     env->flags |= SC_SEC_ENV_ALG_REF_PRESENT;

     /* remove SC_SEC_ENV_FILE_REF_PRESENT
      * The applet expect at least {0x80 0x01 0x<algorithm_ref> 0x84 0x<key_ref_len> 0x<key_ref>}
      * But sending additionall 0x81 "file_ref_present", will not result in an error. 
      * Therefore removing this flag is not necessary and the iso7816 implementation can be used. */
     //env->flags ^= SC_SEC_ENV_FILE_REF_PRESENT;

     r = iso_ops->set_security_env(card, env, se_num);
     LOG_FUNC_RETURN(card->ctx, r);

}

static int jcop4_compute_signature(sc_card_t *card,
				  const u8 *data, size_t datalen,
				  u8 *out, size_t outlen)
{
	LOG_FUNC_CALLED(card->ctx);
	/* Card only supports raw RSA (PSO DECIPHER); input is already padded to modulus length. */
	LOG_FUNC_RETURN(card->ctx, card->ops->decipher(card, data, datalen, out, outlen));
}

/*
  Card does not use a padding indicator byte, so we cannot delegate to iso7816_decipher()
*/
static int jcop4_decipher(struct sc_card *card,
			 const u8 * crgram, size_t crgram_len,
			 u8 * out, size_t outlen) {


	sc_apdu_t apdu;
	u8 resp[256];
	int r;

	LOG_FUNC_CALLED(card->ctx);

	sc_format_apdu(card, &apdu, SC_APDU_CASE_4, 0x2A, 0x80, 0x86);
	apdu.data = crgram;
	apdu.datalen = crgram_len;
	apdu.lc = crgram_len;
	/* Without extended APDUs a 2048 bit cryptogram (256 bytes) needs command chaining. */
	if (!(card->caps & SC_CARD_CAP_APDU_EXT))
		apdu.flags |= SC_APDU_FLAGS_CHAINING;

	apdu.resp = resp;
	apdu.resplen = sizeof(resp);
	apdu.le = sizeof(resp);

	
	r = sc_transmit_apdu(card, &apdu);
	LOG_TEST_GOTO_ERR(card->ctx, r, "APDU transmit failed");
	r = sc_check_sw(card, apdu.sw1, apdu.sw2);
	LOG_TEST_GOTO_ERR(card->ctx, r, "PSO DECIPHER failed");

	if (apdu.resplen > outlen) {
		r = SC_ERROR_BUFFER_TOO_SMALL;
		goto err;
	}
	memcpy(out, resp, apdu.resplen);
	r = (int)apdu.resplen;
err:
	sc_mem_clear(resp, sizeof(resp));
	LOG_FUNC_RETURN(card->ctx, r);
}





/*
 * Generate an RSA key in the key object created last and read the
 * public key, which the card returns as DER encoded RSAPublicKey.
 */
static int jcop4_generate_key(struct sc_card *card, struct sc_cardctl_jcop4_genkey *a)
{
	struct sc_apdu apdu;
	u8 sbuf[2];
	u8 rbuf[1024];
	int r;

	LOG_FUNC_CALLED(card->ctx);

	if (a->key_bits == 0 || a->key_bits > 0xFFFF)
		LOG_FUNC_RETURN(card->ctx, SC_ERROR_INVALID_ARGUMENTS);

	sbuf[0] = (a->key_bits >> 8) & 0xFF;
	sbuf[1] = a->key_bits & 0xFF;
	sc_format_apdu(card, &apdu, SC_APDU_CASE_3_SHORT, 0x46, 0x00, 0x00);
	apdu.data = sbuf;
	apdu.datalen = sizeof(sbuf);
	apdu.lc = sizeof(sbuf);

	r = sc_transmit_apdu(card, &apdu);
	LOG_TEST_RET(card->ctx, r, "APDU transmit failed");
	r = sc_check_sw(card, apdu.sw1, apdu.sw2);
	LOG_TEST_RET(card->ctx, r, "GENERATE KEY failed");

	/* P1 = 81: read the public key of the generated key */
	sc_format_apdu(card, &apdu, SC_APDU_CASE_2, 0x46, 0x81, 0x00);
	apdu.resp = rbuf;
	apdu.resplen = sizeof(rbuf);
	apdu.le = sizeof(rbuf);

	r = sc_transmit_apdu(card, &apdu);
	LOG_TEST_RET(card->ctx, r, "APDU transmit failed");
	r = sc_check_sw(card, apdu.sw1, apdu.sw2);
	LOG_TEST_RET(card->ctx, r, "Reading public key failed");

	a->pubkey = malloc(apdu.resplen);
	if (a->pubkey == NULL)
		LOG_FUNC_RETURN(card->ctx, SC_ERROR_OUT_OF_MEMORY);
	memcpy(a->pubkey, rbuf, apdu.resplen);
	a->pubkey_len = apdu.resplen;

	LOG_FUNC_RETURN(card->ctx, SC_SUCCESS);
}

static int jcop4_card_ctl(struct sc_card *card, unsigned long cmd, void *ptr)
{

     jcop_private_data_t *drvdata = DRVDATA(card);

     switch (cmd) {
     case SC_CARDCTL_GET_CHANGE_COUNTER:
		if (!drvdata->has_change_counter)
			return SC_ERROR_NOT_SUPPORTED;
		*(size_t *)ptr = drvdata->change_counter;
		return SC_SUCCESS;
     case SC_CARDCTL_JCOP4_GENERATE_KEY:
          return jcop4_generate_key(card,
                         (struct sc_cardctl_jcop4_genkey *) ptr);
     }

     return SC_ERROR_NOT_SUPPORTED;
}




/* "The PINs are "global" in a PKCS#15 sense, meaning that they remain valid
 *  until card reset! Selecting another applet doesn't invalidate the PINs, 
 *  you need to reset the card." - javacard@zurich.ibm.com, when asked about 
 *  how to invalidate logged in pins.
*/
static int jcop_logout(struct sc_card *card)
{
     return 0; /* Can't */
}


static int
jcop_read_record(struct sc_card *card, unsigned int rec_nr, unsigned int idx,
		u8 *buf, size_t count, unsigned long flags)
{
	struct sc_card_driver *iso_drv = sc_get_iso7816_driver();
	const struct sc_card_operations *iso_ops = iso_drv->ops;
	int r;

	LOG_FUNC_CALLED(card->ctx);

	/* For idx != 0 applet returns (SW1 SW2 == 6A 81) "Function not supported"
	 * Note: The iso7816 implementation can be used and would work fine.
	 * But to avoid an extra APDU roundtrip return "No card support" without calling iso7816.
	 * The error code "No card support" is needed by the caller to advance the rec_nr counter */
	if (idx != 0)
		LOG_FUNC_RETURN(card->ctx, SC_ERROR_NO_CARD_SUPPORT);

	/* incrementing the rec_nr will stop if this returns Record not found (-1202) */
	r = iso_ops->read_record(card, rec_nr, 0, buf, count, flags);
	LOG_FUNC_RETURN(card->ctx, r);
}

static struct sc_card_driver * sc_get_driver(void)
{
     struct sc_card_driver *iso_drv = sc_get_iso7816_driver();

     if (iso_ops == NULL)
		iso_ops = iso_drv->ops;

     jcop_ops = *iso_drv->ops;
     jcop_ops.match_card = jcop_match_card;
     jcop_ops.init = jcop_init;
     jcop_ops.finish = jcop_finish;
     jcop_ops.read_record = jcop_read_record;
     jcop_ops.select_file = jcop4_select_file;
     /* write_binary, update_binary and delete_file are plain ISO 7816 */
     jcop_ops.create_file = jcop4_create_file;
     jcop_ops.construct_fci = jcop4_construct_fci;
     jcop_ops.set_security_env = jcop4_set_security_env;
     jcop_ops.compute_signature = jcop4_compute_signature;
     jcop_ops.decipher = jcop4_decipher;
     jcop_ops.logout = jcop_logout;
     jcop_ops.process_fci = jcop_process_fci;
     jcop_ops.card_ctl = jcop4_card_ctl;
     
     return &jcop_drv;
}

struct sc_card_driver * sc_get_jcop_driver(void)
{
     return sc_get_driver();
}

