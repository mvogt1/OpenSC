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


/**
  * A copy of the manual can be found here (Rev 2.01, 30/06/2003):
  * 
  * [1] https://public.dhe.ibm.com/software/pervasive/info/BlueZ-PKCS15.pdf
  * 
  */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "internal.h"
#include "cardctl.h"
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
#define SELECT_MF 0
#define SELECT_EFDIR 1
#define SELECT_APPDF 2
#define SELECT_EF 3
#define SELECT_UNKNOWN 4

typedef struct jcop_private_data_s 
{
     struct sc_file *virtmf;

     int selected;
     int invalid_senv;
     size_t nfiles;
     u8 *filelist;

     int key_ref;
     int algorithm_flags;
     int algorithm;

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
     fprintf(stderr, "ePKI OK\n");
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
	  return SC_ERROR_OUT_OF_MEMORY;
     memset(drvdata, 0, sizeof(jcop_private_data_t));

     drvdata->virtmf=jcop_new_mf();
     if (!drvdata->virtmf) {
          free(drvdata);
          return SC_ERROR_OUT_OF_MEMORY;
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

     /* card supports host-side padding, but not raw rsa */
     //flags = SC_ALGORITHM_RSA_PAD_PKCS1;
     flags = SC_ALGORITHM_RSA_PAD_NONE;
     flags |= SC_ALGORITHM_RSA_HASH_NONE;
     //flags |= SC_ALGORITHM_RSA_HASH_SHA1;
     //flags |= SC_ALGORITHM_RSA_HASH_MD5;
     /* only supports keygen with 3 and F-4  exponents */
     flags |= SC_ALGORITHM_ONBOARD_KEY_GEN;
     _sc_card_add_rsa_alg(card, 512, flags, 0);
     _sc_card_add_rsa_alg(card, 768, flags, 0);
     _sc_card_add_rsa_alg(card, 1024, flags, 0);
     _sc_card_add_rsa_alg(card, 2048, flags, 0);
     _sc_card_add_rsa_alg(card, 4096, flags, 0);

     /* State that we have an RNG */
     card->caps |= SC_CARD_CAP_RNG;

     /* ePKI supports extended APDU, but caps it at 256/256 bytes, which means
      * no roundtrip time gain, with bigger single APDUs.
      * As a result using APDU_EXT or not shows no performance differences. */
     card->caps |= SC_CARD_CAP_APDU_EXT;

     //card->max_send_size = 256;
     //card->max_recv_size = 256;

     jcop4_read_change_counter(card);

     LOG_FUNC_RETURN(card->ctx, SC_SUCCESS);
}

static int jcop_get_default_key(struct sc_card *card,
                                struct sc_cardctl_default_key *data)
{
	const char *key;

	if (data->method != SC_AC_PRO || data->key_ref > 2)
		return SC_ERROR_NO_DEFAULT_KEY;

	key = "40:41:42:43:44:45:46:47:48:49:4A:4B:4C:4D:4E:4F";
	return sc_hex_to_bin(key, data->key_data, &data->len);
}




static int jcop4_select_file(struct sc_card *card, const struct sc_path *in_path,
		struct sc_file **file_out)
{
	struct sc_path path = *in_path;
     jcop_private_data_t *drvdata=DRVDATA(card);

	LOG_FUNC_CALLED(card->ctx);
	if (path.aid.len == sizeof jcop_aid && 0 == memcmp(path.aid.value, jcop_aid, sizeof jcop_aid)) {
		path.aid.len = 0;
          drvdata->selected = SELECT_APPDF;
	}
     if (path.type == SC_PATH_TYPE_PATH && 
          (path.len >= 4 && (0 == memcmp(path.value, "\x3F\x00\x2F\x00", 4) ) ) ) {
		memmove(path.value, path.value + 4, path.len - 4);
		path.len -= 4;
          drvdata->selected = SELECT_EFDIR;
	}
     if (path.type == SC_PATH_TYPE_PATH && 
          (path.len >= 4 && (0 == memcmp(path.value, "\x3F\x00\x50\x15", 4) ) ) ) {
		memmove(path.value, path.value + 4, path.len - 4);
		path.len -= 4;
          drvdata->selected = SELECT_APPDF;
	}
	if (path.type == SC_PATH_TYPE_PATH && 
          (path.len >= 2 && (0 == memcmp(path.value, "\x3F\x00", 2) ) ) ) {
		memmove(path.value, path.value + 2, path.len - 2);
		path.len -= 2;
          drvdata->selected=SELECT_MF;
	}
	if (path.type == SC_PATH_TYPE_PATH && path.len == 0) {
		/* Selection of MF was requested */
		sc_file_dup(file_out, drvdata->virtmf);
		LOG_FUNC_RETURN(card->ctx, SC_SUCCESS);
	}
     drvdata->selected=SELECT_EF;
	LOG_FUNC_RETURN(card->ctx, iso_ops->select_file(card, &path, file_out));
}

static int sa_to_acl(struct sc_file *file, unsigned int operation, 
		     int nibble) {
     switch (nibble & 0x7) {
     case 0:
	  sc_file_add_acl_entry(file, operation, SC_AC_NONE, SC_AC_KEY_REF_NONE);
	  break;
     case 1:
	  sc_file_add_acl_entry(file, operation, SC_AC_NEVER, SC_AC_KEY_REF_NONE);
	  break;
     case 2:
	  sc_file_add_acl_entry(file, operation, SC_AC_CHV, 1);
	  break;
     case 3:
	  sc_file_add_acl_entry(file, operation, SC_AC_CHV, 2);
	  break;
     case 4:
	  sc_file_add_acl_entry(file, operation, SC_AC_CHV, 3);
	  break;
     case 5:
	  sc_file_add_acl_entry(file, operation, SC_AC_AUT, SC_AC_KEY_REF_NONE);
	  break;
     case 6:
	  sc_file_add_acl_entry(file, operation, SC_AC_PRO, SC_AC_KEY_REF_NONE);
	  break;
     default:
	  sc_file_add_acl_entry(file, operation, SC_AC_UNKNOWN, SC_AC_KEY_REF_NONE);
     }
     return 0;
}


static int jcop_process_fci(struct sc_card *card, struct sc_file *file,
			    const u8 *buf, size_t buflen) {
     jcop_private_data_t *drvdata=DRVDATA(card);
     struct sc_card_driver *iso_drv = sc_get_iso7816_driver();
     const struct sc_card_operations *iso_ops = iso_drv->ops;
     u8 *sa;
     int r;

     LOG_FUNC_CALLED(card->ctx);

     /* The old BlueZ Driver had a note about a bogus length for EF FCI's:
        The FCI for EF's includes a bogus length for the overall structure!
        (and rewrote buflen 19 to 24)

        Example ePKI 0x5032 with buflen 19:
        00000000  80 02 00 d1 82 01 01 83  02 50 32 86 06 00 04 ff  |.........P2.....|
        00000010  ff ff ff 7f 00 00                                 |......|

        Example ePKI 0x540B with buflen 19:
        00000000  80 02 05 16 82 01 01 83  02 54 0b 86 06 00 03 03  |.........T......|
        00000010  ff ff 03 7f 00 00                                 |......|

        => no need to overwrite the buflen.
     */
     //sc_log_hex(card->ctx, "  Process FCI buf:", buf, buflen);


     r=iso_ops->process_fci(card, file, buf, buflen);
     
     if (r < 0)
       LOG_FUNC_RETURN(card->ctx, r);

     /* the ASN tag 0x80 (file size) of a record file does not cover all records */
     if ((file->ef_structure == SC_FILE_EF_LINEAR_VARIABLE ||
		     file->ef_structure == SC_FILE_EF_LINEAR_VARIABLE_TLV) &&
		     file->record_length && file->record_count)
	  file->size = file->record_length * file->record_count;
     if (file->type != SC_FILE_TYPE_DF) {
	  if (drvdata->nfiles) {
	       drvdata->nfiles=-1;
	       free(drvdata->filelist);
	       drvdata->filelist=0;
	  }
	  if(file->sec_attr_len >=3) {
	       /* The security attribute bytes are divided into nibbles and are
		  as follows:
		  READ | MODIFY || SIGN | ENCIPHER || DECIPHER | DELETE 
	       */
	       sa=file->sec_attr;
	       sa_to_acl(file, SC_AC_OP_READ, sa[0] >> 4);
	       sa_to_acl(file, SC_AC_OP_UPDATE, sa[0] & 0xf);
	       /* Files may be locked by anyone who can MODIFY. */
	       /* opensc seems to think LOCK ACs are only on DFs */
	       /* sa_to_acl(file, SC_AC_OP_LOCK, sa[0] & 0xf); */
	       /* there are seperate SIGN, ENCIPHER, and DECIPHER ACs.
		  I use SIGN for SC_AC_OP_CRYPTO unless it is NEVER, in 
		  which case I use DECIPHER */
	       if ((sa[1] & 0xf0) == 0x10)
		    sa_to_acl(file, SC_AC_OP_CRYPTO, sa[1] >> 4);
	       else
		    sa_to_acl(file, SC_AC_OP_CRYPTO, sa[2] >> 4);
	       sa_to_acl(file, SC_AC_OP_ERASE, sa[2] & 0xf);
	  }
     } else {
	  /* No AC information is reported for the AppDF */
	  sc_file_add_acl_entry(file, SC_AC_OP_SELECT, SC_AC_NONE, 0);
	  sc_file_add_acl_entry(file, SC_AC_OP_CREATE, SC_AC_CHV, 3);
	  sc_file_add_acl_entry(file, SC_AC_OP_DELETE, SC_AC_NONE, 0);
	  sc_file_add_acl_entry(file, SC_AC_OP_LIST_FILES, SC_AC_NONE, 0);
	  if (drvdata->nfiles) {
	       drvdata->nfiles=0;
	       free(drvdata->filelist);
	       drvdata->filelist=0;
	  }    
	  /* the format of the poprietary attributes is:
	     4 bytes     unique id
	     1 byte      # files in DF
	     2 bytes     1st File ID
	     2 bytes     2nd File ID
	     ...
	  */
	  if (file->prop_attr_len > 4) {
	       int nfiles;
	       u8 *filelist;
	       nfiles=file->prop_attr[4];
	       if (nfiles) {
		    filelist=malloc(2*nfiles);
		    if (!filelist)
                LOG_FUNC_RETURN(card->ctx, SC_ERROR_OUT_OF_MEMORY);
		    memcpy(filelist, &file->prop_attr[5], 2*nfiles);
		    drvdata->nfiles=nfiles;
		    drvdata->filelist=filelist;
	       }
	  }
     }
     LOG_FUNC_RETURN(card->ctx, r);
}
static int acl_to_ac_nibble(const struct sc_acl_entry *e)
{
        if (e == NULL)
                return -1;
        if (e->next != NULL)    /* FIXME */
                return -1;
        switch (e->method) {
        case SC_AC_NONE:
                return 0x00;
        case SC_AC_NEVER:
                return 0x01;
        case SC_AC_CHV:
                switch (e->key_ref) {
                case 1:
                        return 0x02;
                case 2:
                        return 0x03;
                case 3:
                        return 0x04;
                }
                return -1;
        case SC_AC_AUT:
                return 0x05;
        case SC_AC_PRO:
                return 0x06;
        }
        return -1;
}


static int jcop_create_file(struct sc_card *card, struct sc_file *file) {
     jcop_private_data_t *drvdata=DRVDATA(card);
     unsigned char sec_attr_data[3];
     int ops[6];
     int i, r;
     struct sc_card_driver *iso_drv = sc_get_iso7816_driver();
     const struct sc_card_operations *iso_ops = iso_drv->ops;
     
     if (drvdata->selected == SELECT_MF || drvdata->selected == SELECT_EFDIR )
	  return sc_check_sw(card, 0x69, 0x82);
     
     /* Can't create DFs */
     if (file->type != SC_FILE_TYPE_WORKING_EF)
	  return sc_check_sw(card, 0x6A, 0x80);
     
     ops[0] = SC_AC_OP_READ;      /* read */
     ops[1] = SC_AC_OP_UPDATE;    /* modify */
     ops[2] = SC_AC_OP_CRYPTO;    /* sign */
     ops[3] = -1;                 /* encipher */
     ops[4] = SC_AC_OP_CRYPTO;    /* decipher */
     ops[5] = SC_AC_OP_ERASE;     /* delete */
     memset(sec_attr_data, 0, 3);
     for (i = 0; i < 6; i++) {
	  const struct sc_acl_entry *entry;
	  if (ops[i] == -1) {
	       sec_attr_data[i/2] |= 1 << ((i % 2) ? 0 : 4);
	       continue;
	  }
	  
	  entry = sc_file_get_acl_entry(file, ops[i]);
	  r = acl_to_ac_nibble(entry);
	  sec_attr_data[i/2] |= r << ((i % 2) ? 0 : 4);
     }

     sc_file_set_sec_attr(file, sec_attr_data, 3);
     
     r=iso_ops->create_file(card, file);
     if (r > 0)
          drvdata->selected=SELECT_EF;
     return r;
}



/* We need to trap these functions so that proper errors can be returned
   when one of the virtual files is selected */
static int jcop_write_binary(struct sc_card *card,
			unsigned int idx, const u8 *buf,
			size_t count, unsigned long flags) {
     jcop_private_data_t *drvdata=DRVDATA(card);
     struct sc_card_driver *iso_drv = sc_get_iso7816_driver();
     const struct sc_card_operations *iso_ops = iso_drv->ops;

     if (drvdata->selected == SELECT_MF)
	       return sc_check_sw(card, 0x6A, 0x86);
     if (drvdata->selected == SELECT_EFDIR)
	       return sc_check_sw(card, 0x69, 0x82);

     return iso_ops->write_binary(card, idx, buf, count, flags);
}


static int jcop_update_binary(struct sc_card *card,
			 unsigned int idx, const u8 *buf,
			 size_t count, unsigned long flags) {
     
     jcop_private_data_t *drvdata=DRVDATA(card);
     struct sc_card_driver *iso_drv = sc_get_iso7816_driver();
     const struct sc_card_operations *iso_ops = iso_drv->ops;
     if (drvdata->selected == SELECT_MF)
	       return sc_check_sw(card, 0x69, 0x86);
     if (drvdata->selected == SELECT_EFDIR)
	       return sc_check_sw(card, 0x69, 0x82);

     return iso_ops->update_binary(card, idx, buf, count, flags);
}

static int jcop_delete_file(struct sc_card *card, const struct sc_path *path) {
     jcop_private_data_t *drvdata=DRVDATA(card);
     struct sc_card_driver *iso_drv = sc_get_iso7816_driver();
     const struct sc_card_operations *iso_ops = iso_drv->ops;

     if (drvdata->selected == SELECT_MF || drvdata->selected == SELECT_EFDIR )
          return sc_check_sw(card, 0x69, 0x82);

     return iso_ops->delete_file(card, path);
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

	jcop_private_data_t *drvdata = DRVDATA(card);

	

	LOG_FUNC_CALLED(ctx);

	if (drvdata->selected == SELECT_MF || drvdata->selected == SELECT_EFDIR) {
		drvdata->invalid_senv = 1;
          sc_log(card->ctx, "ERROR: MSE not possible while virtual MF or EF.DIR is selected\n");
          LOG_FUNC_RETURN(card->ctx, SC_ERROR_NOT_SUPPORTED);
	}

     drvdata->key_ref=-1;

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
   
     
     
     drvdata->algorithm=env->algorithm;
     drvdata->algorithm_flags = env->algorithm_flags;
     
   
     r= iso_ops->set_security_env(card,env,se_num);
     if (r == 0) {
         drvdata->invalid_senv = 0; 
     }
     return r;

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





static int jcop_card_ctl(struct sc_card *card, unsigned long cmd, void *ptr)
{
        switch (cmd) {
        case SC_CARDCTL_GET_DEFAULT_KEY:
                return jcop_get_default_key(card,
                                (struct sc_cardctl_default_key *) ptr);
          /*
        case SC_CARDCTL_JCOP_LOCK:
	     // XXX implement me 
	     return SC_ERROR_NOT_SUPPORTED;
        case SC_CARDCTL_JCOP_GENERATE_KEY:
                return jcop_generate_key(card,
                                (struct sc_cardctl_jcop_genkey *) ptr);
          */
        }

        return SC_ERROR_NOT_SUPPORTED;
}

static int jcop4_card_ctl(struct sc_card *card, unsigned long cmd, void *ptr)
{

     jcop_private_data_t *drvdata = DRVDATA(card);

     switch (cmd) {
     case SC_CARDCTL_GET_DEFAULT_KEY:
          return jcop_get_default_key(card,
                         (struct sc_cardctl_default_key *) ptr);
     case SC_CARDCTL_GET_CHANGE_COUNTER:
		if (!drvdata->has_change_counter)
			return SC_ERROR_NOT_SUPPORTED;
		*(size_t *)ptr = drvdata->change_counter;
		return SC_SUCCESS;
               
     /*
     case SC_CARDCTL_JCOP_LOCK:
     // XXX implement me 
     return SC_ERROR_NOT_SUPPORTED;
     case SC_CARDCTL_JCOP_GENERATE_KEY:
               return jcop_generate_key(card,
                              (struct sc_cardctl_jcop_genkey *) ptr);
     */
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

	/* For idx != 0 applet returns (SW1 SW2 == 6A 81) "Function not supported"
	 * Note: The iso7816 implementation can be used and would work fine.
	 * But to avoid an extra APDU roundtrip return "No card support" without calling iso7816.
	 * The error code "No card support" is needed by the caller to advance the rec_nr counter */
	if (idx != 0)
		return SC_ERROR_NO_CARD_SUPPORT;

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
     //jcop_ops.read_binary = jcop_read_binary;
     jcop_ops.write_binary = jcop_write_binary;
     jcop_ops.update_binary = jcop_update_binary;
     jcop_ops.select_file = jcop4_select_file;
     jcop_ops.create_file = jcop_create_file;
     jcop_ops.delete_file = jcop_delete_file;
     //jcop_ops.list_files = jcop_list_files;
     jcop_ops.set_security_env = jcop4_set_security_env;
     jcop_ops.compute_signature = jcop4_compute_signature;
     jcop_ops.decipher = jcop4_decipher;
     jcop_ops.logout = jcop_logout;
     jcop_ops.process_fci = jcop_process_fci;
     jcop_ops.card_ctl = jcop4_card_ctl;
     
     return &jcop_drv;
}

#if 1
struct sc_card_driver * sc_get_jcop_driver(void)
{
     return sc_get_driver();
}
#endif

