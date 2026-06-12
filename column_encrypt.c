#include <unistd.h>

#include "postgres.h"
#include "port/pg_bswap.h"
#include "fmgr.h"
#include "pgstat.h"
#include "utils/guc.h"
#include "utils/palloc.h"
#include "utils/builtins.h"
#include "utils/bytea.h"
#include "tcop/tcopprot.h"
#include "mb/pg_wchar.h"
#include "access/hash.h"
#include "libpq/pqformat.h"
#include "utils/memutils.h"
#include "catalog/pg_collation.h"
#include "utils/array.h"
#include "utils/inval.h"
#include "utils/syscache.h"

/*
 * VARDATA_ANY/SET_VARSIZE and friends were split into varatt.h in PG 16.
 * They are still reachable transitively via postgres.h, but include the
 * header explicitly on PG 16+ so we do not depend on transitive includes
 * being preserved in future major versions (e.g. PG 19 header hygiene).
 */
#if PG_VERSION_NUM >= 160000
#include "varatt.h"
#endif

/*
 * PG 18 introduced PG_MODULE_MAGIC_EXT, which lets a module advertise its
 * name and version via pg_get_loaded_modules(). Fall back to the classic
 * PG_MODULE_MAGIC on older releases.
 */
#ifdef PG_MODULE_MAGIC_EXT
PG_MODULE_MAGIC_EXT(
					.name = "column_encrypt",
					.version = "4.0"
);
#elif defined(PG_MODULE_MAGIC)
PG_MODULE_MAGIC;
#endif							/* END PG_MODULE_MAGIC */

/*
 * Key version header format flag.
 * Bit 15 (0x8000) is set for the new unambiguous format where the version
 * is stored in network byte order. When this bit is set, the low 15 bits
 * contain the version (1-32767). When not set, the header is legacy format
 * (either old network-order or native-order) and requires fallback logic.
 */
#define KEY_VERSION_FLAG_NETWORK	0x8000
#define KEY_VERSION_MASK			0x7FFF

/*
 * secure_memset - volatile memset to prevent compiler from optimizing away
 * memory clearing of sensitive data (e.g. encryption keys).
 */
static void
secure_memset(void *ptr, int c, size_t len)
{
	volatile char *p = (volatile char *) ptr;

	while (len--)
		*p++ = (char) c;
}

/*
 * Cached OIDs of pgcrypto's encrypt() / decrypt(). File scope (not
 * function-local statics) so the syscache invalidation callback below can
 * reset them when pg_proc changes -- otherwise dropping and recreating
 * pgcrypto mid-session would leave us calling a stale OID.
 */
static Oid	pgcrypto_encrypt_fn_oid = InvalidOid;
static Oid	pgcrypto_decrypt_fn_oid = InvalidOid;

/*
 * Invalidate the cached pgcrypto OIDs on any pg_proc change. Cheap (just two
 * stores) and rare relative to encrypt/decrypt traffic, so we re-resolve lazily
 * on the next use instead of trusting an OID that may now point elsewhere.
 */
static void
pgcrypto_oid_cache_reset(Datum arg, int cacheid, uint32 hashvalue)
{
	pgcrypto_encrypt_fn_oid = InvalidOid;
	pgcrypto_decrypt_fn_oid = InvalidOid;
}

/*
 * pgcrypto_encrypt_oid / pgcrypto_decrypt_oid
 *
 * Look up pgcrypto's encrypt() / decrypt() by their full signature at runtime
 * instead of at link time. This avoids an undefined-symbol error when
 * column_encrypt.so is loaded via shared_preload_libraries before any pgcrypto
 * symbols are available. The result is cached and invalidated via
 * pgcrypto_oid_cache_reset().
 */
static Oid
pgcrypto_encrypt_oid(void)
{
	if (!OidIsValid(pgcrypto_encrypt_fn_oid))
		pgcrypto_encrypt_fn_oid = DatumGetObjectId(
												   DirectFunctionCall1(regprocedurein,
																	   CStringGetDatum("encrypt(bytea,bytea,text)")));
	return pgcrypto_encrypt_fn_oid;
}

static Oid
pgcrypto_decrypt_oid(void)
{
	if (!OidIsValid(pgcrypto_decrypt_fn_oid))
		pgcrypto_decrypt_fn_oid = DatumGetObjectId(
												   DirectFunctionCall1(regprocedurein,
																	   CStringGetDatum("decrypt(bytea,bytea,text)")));
	return pgcrypto_decrypt_fn_oid;
}

typedef struct key_detail
{
	int			version;		/* ciphertext key version */
	bytea	   *key;			/* encryption key */
	text	   *algorithm;		/* encryption algorithm */
	struct key_detail *next;	/* linked list of loaded keys */
} key_detail;


/* Function declarations */
void		_PG_init(void);
#if PG_VERSION_NUM < 170000
void		_PG_fini(void);
#endif

bytea	   *pg_col_encrypt(bytea *input_data);
Datum		pg_col_decrypt(key_detail * entry, bytea *encrypted_data);
bytea	   *add_header_to_encrpt_data(bytea *encrypted_data);
bytea	   *rm_header_frm_encrpt_input(bytea *input_data);
bool		binary_comparison(bytea *barg1, bytea *barg2);
int			extract_key_version(bytea *input_data);
void		extract_key_versions_raw(bytea *input_data, int *version, int *native_ver, bool *is_flagged);
bytea	   *decrypt_ciphertext(bytea *input_data);

key_detail *create_key_detail(text *key, text *algorithm, int version);
bool		remove_key_detail(key_detail * entry);
bool		store_key_detail(text *key, text *algorithm, int version);
void		remove_all_key_details(void);
key_detail *find_key_detail(int version);
key_detail *get_current_key_detail(void);
bool		is_key_loaded(void);

PG_FUNCTION_INFO_V1(pgstat_actv_mask);
PG_FUNCTION_INFO_V1(col_enc_text_in);
PG_FUNCTION_INFO_V1(col_enc_text_out);
PG_FUNCTION_INFO_V1(col_enc_bytea_in);
PG_FUNCTION_INFO_V1(col_enc_bytea_out);
PG_FUNCTION_INFO_V1(col_enc_comp_eq_text);
PG_FUNCTION_INFO_V1(col_enc_comp_eq_bytea);
PG_FUNCTION_INFO_V1(bool_enc_text);
PG_FUNCTION_INFO_V1(enc_text_trim);
PG_FUNCTION_INFO_V1(inet_enc_text);
PG_FUNCTION_INFO_V1(xml_enc_text);
PG_FUNCTION_INFO_V1(enc_text_regclass);
PG_FUNCTION_INFO_V1(enc_hash_encrted_data);
PG_FUNCTION_INFO_V1(enc_key_version_text);
PG_FUNCTION_INFO_V1(enc_key_version_bytea);
PG_FUNCTION_INFO_V1(enc_loaded_key_versions);
PG_FUNCTION_INFO_V1(enc_store_key);
PG_FUNCTION_INFO_V1(enc_store_prv_key);
PG_FUNCTION_INFO_V1(enc_rm_key);
PG_FUNCTION_INFO_V1(enc_rm_prv_key);
PG_FUNCTION_INFO_V1(col_enc_recv);
PG_FUNCTION_INFO_V1(col_enc_send);


/* enable encryption/decryption function */
static bool encrypt_enable = true;


/* whether mask mask_query_log query log or not */
static bool mask_key_log = true;

/*
 * whether to mask string literals (single-quoted and dollar-quoted) in query
 * logs. Defaults to on: this extension exists to keep plaintext out of the
 * database, and INSERT/UPDATE statements against encrypted columns would
 * otherwise leak that plaintext into the server log. Operators who prefer full
 * log observability can set encrypt.mask_query_literals = off.
 */
static bool mask_query_literals = true;

/* backup of log_min_error_statement value*/
int			backup_log_min_error_statement = -1;

/* backup of log_min_duration_statemet value */
int			backup_log_min_duration_statement = -1;

/* current encryption key */
static key_detail *loaded_keys = NULL;

/* current key version written into the ciphertext header */
static int	current_key_version = 1;

/* mask log messages */
static void suppress_keylog_hook(ErrorData *);

/* backup the old one */
static emit_log_hook_type prev_emit_log_hook = NULL;

/* protect from recursive call */
static bool being_hook = false;


/*
 * Module load callback
 */
void
_PG_init(void)
{
	/* load hook module */
	prev_emit_log_hook = emit_log_hook;
	emit_log_hook = suppress_keylog_hook;

	/* drop the cached pgcrypto OIDs whenever pg_proc changes */
	CacheRegisterSyscacheCallback(PROCOID, pgcrypto_oid_cache_reset, (Datum) 0);

	DefineCustomBoolVariable("encrypt.mask_key_log",
							 "mask known sensitive key-management function calls in log messages",
							 NULL,
							 &mask_key_log,
							 true,
							 PGC_SUSET,
							 0,
							 NULL,
							 NULL,
							 NULL);

	DefineCustomBoolVariable("encrypt.enable",
							 "column encryption on/off.",
							 NULL,
							 &encrypt_enable,
							 true,
							 PGC_SUSET,
							 0,
							 NULL,
							 NULL,
							 NULL);

	DefineCustomIntVariable("encrypt.key_version",
							"Current encryption key version stored in ciphertext header.",
							NULL,
							&current_key_version,
							1,		/* default */
							1,		/* min */
							32767,	/* max — fits in short */
							PGC_SUSET,
							0,
							NULL,
							NULL,
							NULL);

	DefineCustomBoolVariable("encrypt.mask_query_literals",
							 "Mask string literals (single-quoted and dollar-quoted) in query logs to prevent data leakage.",
							 NULL,
							 &mask_query_literals,
							 true,
							 PGC_SUSET,
							 0,
							 NULL,
							 NULL,
							 NULL);

	/*
	 * Reserve the "encrypt" GUC prefix (PG 15+) so PostgreSQL warns about any
	 * unrecognized encrypt.* setting instead of silently accepting it.
	 */
#if PG_VERSION_NUM >= 150000
	MarkGUCPrefixReserved("encrypt");
#endif
}


/*
 * module unload callback
 *
 * As of PG 17, loadable modules are never unloaded, so _PG_fini is never
 * called. Compile it only for older majors where it could still run.
 */
#if PG_VERSION_NUM < 170000
void
_PG_fini(void)
{
	/* restore emit_log_hook when unload */
	if (emit_log_hook == suppress_keylog_hook)
	{
		emit_log_hook = prev_emit_log_hook;
	}
}
#endif

/* mask cipher key log hook */
/*
 * Function : suppress_keylog_hook
 * ---------------------
 * Mask known sensitive key-management function calls in query text and
 * related log fields.
 *
 * @param    *char ARG[0]        input ErrorData*
 * @return    nothing
 */
/*
 * mask_string_literals - Helper to mask string literals in text
 * Masks single-quoted strings and dollar-quoted strings to prevent
 * sensitive data leakage in logs.
 */
static Datum
mask_string_literals(Datum input_text)
{
	Datum		regex_literal,
				mask_literal,
				flag,
				result,
				temp;

	flag = CStringGetTextDatum("g");

	/* Step 1: Mask single-quoted strings, handling escaped quotes */
	regex_literal = CStringGetTextDatum("'([^']*|'')*'");
	mask_literal = CStringGetTextDatum("'***'");

	result = DirectFunctionCall4Coll(textregexreplace,
									 C_COLLATION_OID,
									 input_text,
									 regex_literal,
									 mask_literal,
									 flag);

	pfree(DatumGetPointer(regex_literal));
	pfree(DatumGetPointer(mask_literal));

	/* Step 2: Mask empty-tag dollar-quoted strings ($$...$$) */
	regex_literal = CStringGetTextDatum("\\$\\$([^$]|\\$[^$])*\\$\\$");
	mask_literal = CStringGetTextDatum("$$***$$");

	temp = result;
	result = DirectFunctionCall4Coll(textregexreplace,
									 C_COLLATION_OID,
									 temp,
									 regex_literal,
									 mask_literal,
									 flag);

	pfree(DatumGetPointer(temp));
	pfree(DatumGetPointer(regex_literal));
	pfree(DatumGetPointer(mask_literal));

	/* Step 3: Mask tagged dollar-quoted strings ($tag$...$tag$) */
	regex_literal = CStringGetTextDatum("\\$([A-Za-z_][A-Za-z0-9_]*)\\$([^$]|\\$[^$])*\\$\\1\\$");
	mask_literal = CStringGetTextDatum("$\\1$***$\\1$");

	temp = result;
	result = DirectFunctionCall4Coll(textregexreplace,
									 C_COLLATION_OID,
									 temp,
									 regex_literal,
									 mask_literal,
									 flag);

	pfree(DatumGetPointer(temp));
	pfree(DatumGetPointer(regex_literal));
	pfree(DatumGetPointer(mask_literal));
	pfree(DatumGetPointer(flag));

	return result;
}

static void
suppress_keylog_hook(ErrorData *edata)
{
	/*
	 * These temporary variables below are allocated in ErrorContext.
	 * PostgreSQL do not reset ErrorContext when elevel is not in ERROR,
	 * FATAL, PANIC. So we must pfree in this case.
	 */
	Datum		convertedMsg,
				replaceMsg_tmp,
				regex = 0,
				regex_param,
				mask = 0,
				flag = 0;
	MemoryContext old_mem_context;

	/* Let earlier hooks mutate ErrorData first so our masking is the last step. */
	if (prev_emit_log_hook)
	{
		prev_emit_log_hook(edata);
	}

	if ((mask_key_log || mask_query_literals) && !(being_hook))
	{
		/* Only allocate regex/mask/flag when mask_key_log is enabled */
		if (mask_key_log)
		{
			/*
			 * Mask sensitive key-management function calls in log messages.
			 * This includes both legacy (v2/v3) and current (v4+) API functions:
			 * - register_cipher_key: legacy key registration
			 * - register_key: v4+ key registration (takes DEK + passphrase)
			 * - load_key_by_version: legacy versioned key loading
			 * - load_key: key loading (takes passphrase)
			 * - enc_store_key, enc_store_prv_key: internal C functions
			 * - blind_index: HMAC-based blind index (takes HMAC secret key)
			 */
			regex = CStringGetTextDatum("((\"?[A-Za-z_][A-Za-z0-9_]*\"?[[:space:]]*\\.[[:space:]]*)*\"?(register_cipher_key|register_key|load_key_by_version|load_key|enc_store_key|enc_store_prv_key|blind_index)\"?[[:space:]]*\\([^\\)]*\\))");
			mask = CStringGetTextDatum("column_encrypt_sensitive_call(*****)");
			flag = CStringGetTextDatum("gi");
		}

		/* protect from recursive call */
		being_hook = true;

		/*
		 * Masking calls into the regex engine, which can throw (e.g. on OOM).
		 * Unguarded, such a throw would leave being_hook == true for the rest
		 * of the session -- silently disabling all further masking -- and leak
		 * the regex/mask/flag Datums. Guard the whole body so we always reset
		 * being_hook and free those Datums before propagating the error.
		 */
		PG_TRY();
		{
		/* mask STATEMENT error messages */
		if (debug_query_string)
		{
			char	   *orig_query = (char *) debug_query_string;

			replaceMsg_tmp = CStringGetTextDatum(debug_query_string);

			/* First, mask key management function calls if enabled */
			if (mask_key_log)
			{
				convertedMsg = DirectFunctionCall4Coll(textregexreplace,
													   C_COLLATION_OID,
													   replaceMsg_tmp,
													   regex,
													   mask,
													   flag);
				pfree(DatumGetPointer(replaceMsg_tmp));
				replaceMsg_tmp = convertedMsg;
			}

			/* Then, mask all string literals if enabled */
			if (mask_query_literals)
			{
				convertedMsg = mask_string_literals(replaceMsg_tmp);
				pfree(DatumGetPointer(replaceMsg_tmp));
				replaceMsg_tmp = convertedMsg;
			}

			old_mem_context = MemoryContextSwitchTo(MessageContext);
			debug_query_string = TextDatumGetCString(replaceMsg_tmp);
			MemoryContextSwitchTo(old_mem_context);

			/*
			 * The original query buffer is now orphaned but still holds the
			 * unmasked secret. Wipe it (do not free -- it is not ours to free)
			 * so the secret does not linger until MessageContext is reset.
			 * This keeps STATEMENT consistent with the message/detail/context
			 * branches, which already secure_memset before reassigning.
			 */
			secure_memset(orig_query, 0, strlen(orig_query) + 1);
			if (replaceMsg_tmp)
			{
				pfree(DatumGetPointer(replaceMsg_tmp));
			}
		}

		/* mask normal log messages */
		if (edata->message)
		{
			replaceMsg_tmp = CStringGetTextDatum(edata->message);

			if (mask_key_log)
			{
				convertedMsg = DirectFunctionCall4Coll(textregexreplace,
													   C_COLLATION_OID,
													   replaceMsg_tmp,
													   regex,
													   mask,
													   flag);
				pfree(DatumGetPointer(replaceMsg_tmp));
				replaceMsg_tmp = convertedMsg;
			}

			if (mask_query_literals)
			{
				convertedMsg = mask_string_literals(replaceMsg_tmp);
				pfree(DatumGetPointer(replaceMsg_tmp));
				replaceMsg_tmp = convertedMsg;
			}

			/* do not leave anything relate to key info in memory */
			secure_memset(edata->message, 0, strlen(edata->message) + 1);
			pfree(edata->message);
			edata->message = TextDatumGetCString(replaceMsg_tmp);
			if (replaceMsg_tmp)
			{
				pfree(DatumGetPointer(replaceMsg_tmp));
			}
		}

		/*
		 * mask DETAIL error message edata->detail_log never include any query
		 * message. so we just mask only edata->detail.
		 */
		if (edata->detail)
		{
			replaceMsg_tmp = CStringGetTextDatum(edata->detail);

			if (mask_key_log)
			{
				convertedMsg = DirectFunctionCall4Coll(textregexreplace,
													   C_COLLATION_OID,
													   replaceMsg_tmp,
													   regex,
													   mask,
													   flag);
				pfree(DatumGetPointer(replaceMsg_tmp));

				/*
				 * The following must be execute only in extension protocol. But
				 * can not judge whether extension protocol or not
				 */
				regex_param = CStringGetTextDatum("parameters: .+");
				replaceMsg_tmp = DirectFunctionCall4Coll(textregexreplace,
														 C_COLLATION_OID,
														 convertedMsg,
														 regex_param,
														 mask,
														 flag);
				pfree(DatumGetPointer(convertedMsg));
				pfree(DatumGetPointer(regex_param));
			}

			if (mask_query_literals)
			{
				convertedMsg = mask_string_literals(replaceMsg_tmp);
				pfree(DatumGetPointer(replaceMsg_tmp));
				replaceMsg_tmp = convertedMsg;
			}

			/* do not leave anything relate to key info in memory */
			secure_memset(edata->detail, 0, strlen(edata->detail) + 1);
			pfree(edata->detail);
			edata->detail = TextDatumGetCString(replaceMsg_tmp);
			if (replaceMsg_tmp)
			{
				pfree(DatumGetPointer(replaceMsg_tmp));
			}
		}

		/*
		 * QUERY error message if a sql in function failed, then the query is
		 * printed as QUERY message.
		 */
		if (edata->internalquery)
		{
			replaceMsg_tmp = CStringGetTextDatum(edata->internalquery);

			if (mask_key_log)
			{
				convertedMsg = DirectFunctionCall4Coll(textregexreplace,
													   C_COLLATION_OID,
													   replaceMsg_tmp,
													   regex,
													   mask,
													   flag);
				pfree(DatumGetPointer(replaceMsg_tmp));
				replaceMsg_tmp = convertedMsg;
			}

			if (mask_query_literals)
			{
				convertedMsg = mask_string_literals(replaceMsg_tmp);
				pfree(DatumGetPointer(replaceMsg_tmp));
				replaceMsg_tmp = convertedMsg;
			}

			/* do not leave anything relate to key info in memory */
			secure_memset(edata->internalquery, 0, strlen(edata->internalquery) + 1);
			pfree(edata->internalquery);
			edata->internalquery = TextDatumGetCString(replaceMsg_tmp);
			if (replaceMsg_tmp)
			{
				pfree(DatumGetPointer(replaceMsg_tmp));
			}
		}

		/*
		 * QUERY context message cipher key is included in edata->context
		 * messages. So it must be masked
		 */
		if (edata->context)
		{
			replaceMsg_tmp = CStringGetTextDatum(edata->context);

			if (mask_key_log)
			{
				convertedMsg = DirectFunctionCall4Coll(textregexreplace,
													   C_COLLATION_OID,
													   replaceMsg_tmp,
													   regex,
													   mask,
													   flag);
				pfree(DatumGetPointer(replaceMsg_tmp));
				replaceMsg_tmp = convertedMsg;
			}

			if (mask_query_literals)
			{
				convertedMsg = mask_string_literals(replaceMsg_tmp);
				pfree(DatumGetPointer(replaceMsg_tmp));
				replaceMsg_tmp = convertedMsg;
			}

			/* do not leave anything relate to key info in memory */
			secure_memset(edata->context, 0, strlen(edata->context) + 1);
			pfree(edata->context);
			edata->context = TextDatumGetCString(replaceMsg_tmp);
			if (replaceMsg_tmp)
			{
				pfree(DatumGetPointer(replaceMsg_tmp));
			}
		}
		}
		PG_CATCH();
		{
			/*
			 * Fail closed: reset the recursion guard and release the regex
			 * Datums so a transient masking failure cannot permanently disable
			 * masking or leak memory, then re-propagate the original error.
			 */
			being_hook = false;
			if (regex)
				pfree(DatumGetPointer(regex));
			if (mask)
				pfree(DatumGetPointer(mask));
			if (flag)
				pfree(DatumGetPointer(flag));
			PG_RE_THROW();
		}
		PG_END_TRY();

		if (regex)
			pfree(DatumGetPointer(regex));
		if (mask)
			pfree(DatumGetPointer(mask));
		if (flag)
			pfree(DatumGetPointer(flag));
		/* protect from recursive call */
		being_hook = false;
	}
}

/*
 * Function : pgstat_actv_mask
 * ---------------------
 * masked pg_stat_activity's query column to specify text.
 *
 * @param    nothing
 * @return    nothing
 */

Datum
pgstat_actv_mask(PG_FUNCTION_ARGS)
{
	elog(DEBUG2, "EDB-ENC002 masking pg_stat_activity's query.");
	pgstat_report_activity(STATE_RUNNING, "<query masking...>");

	PG_RETURN_VOID();
}

/*
 * Function : col_enc_text_in
 * ---------------------
 * returns ciphertext of input data(text)
 *
 * @param    *char ARG[0]        input data(plaintext)
 * @return    ciphertext of input data
 */


Datum
col_enc_text_in(PG_FUNCTION_ARGS)
{
	char	   *input_text = PG_GETARG_CSTRING(0);	/* input plain text
													 * parameter */
	bytea	   *encrypted_data = NULL;	/* encryption data */
	bytea	   *result = NULL;	/* header + encyrpted_data  */
	bytea	   *plain_data = NULL;

	/* if encrypt_enable is true, encrypting plain text and return */
	if (encrypt_enable)
	{
		plain_data = (bytea *) DatumGetPointer(DirectFunctionCall1(textin, CStringGetDatum(input_text)));
		encrypted_data = pg_col_encrypt(plain_data);
		pfree(plain_data);

		/* add header(dummy) to encrypted data */
		result = add_header_to_encrpt_data(encrypted_data);
		pfree(encrypted_data);

		PG_RETURN_BYTEA_P(result);
	}
	/* if encrypt_enable is not true return plain text */
	else
	{
		PG_RETURN_DATUM(DirectFunctionCall1(byteain, CStringGetDatum(input_text)));
	}
}


/*
 * Function : col_enc_text_out
 * ---------------------
 * returns plaintext of input data
 *
 * @param    *char ARG[0]    input data(ciphertext)
 * @return    plaintext of input data(text)
 */

Datum
col_enc_text_out(PG_FUNCTION_ARGS)
{
	bytea	   *input_data = PG_GETARG_BYTEA_PP(0); /* pointer of input
													 * ciphertext  */
	Datum		result;
	bytea	   *plain_data = NULL;

	/* if encrypt_enable is true, decrypt input data and return */
	if (encrypt_enable)
	{
		plain_data = decrypt_ciphertext(input_data);
		result = DirectFunctionCall1(textout, PointerGetDatum(plain_data));
		pfree(plain_data);
	}
	/* if encrypt_enable is false return ciphertext */
	else
	{
		result = DirectFunctionCall1(byteaout, PointerGetDatum(input_data));
	}

	PG_FREE_IF_COPY(input_data, 0);

	PG_RETURN_DATUM(result);
}


/*
 * Function : col_enc_bytea_in
 * ---------------------
 * returns ciphertext of input data(binary)
 *
 * @param    *char ARG[0]    input data(plaintext)
 * @return    ciphertext of input data
 */


Datum
col_enc_bytea_in(PG_FUNCTION_ARGS)
{
	char	   *input_text = PG_GETARG_CSTRING(0);	/* input plain text
													 * parameter */
	bytea	   *encrypted_data = NULL;	/* encryption data */
	bytea	   *result = NULL;	/* header + encrypted_data */
	bytea	   *plain_data = NULL;

	/* if encrypt_enable is true, encrypting plain text and return */
	if (encrypt_enable)
	{
		/* get key and encryption algorithm and encrypt data */
		plain_data = (bytea *) DatumGetPointer(DirectFunctionCall1(byteain, CStringGetDatum(input_text)));
		encrypted_data = pg_col_encrypt(plain_data);
		pfree(plain_data);
		/* add header information to encrypted data */
		result = add_header_to_encrpt_data(encrypted_data);
		pfree(encrypted_data);
		PG_RETURN_BYTEA_P(result);
	}
	/* if encrypt_enable is not true return plain text */
	else
	{
		PG_RETURN_DATUM(DirectFunctionCall1(byteain, CStringGetDatum(input_text)));
	}
}


/*
 * Function : col_enc_bytea_out
 * ---------------------
 * returns plaintext of input data
 *
 * @param    *char ARG[0]        input data(ciphertext)
 * @return    plaintext of input data(binary)
 */


Datum
col_enc_bytea_out(PG_FUNCTION_ARGS)
{
	bytea	   *input_data = PG_GETARG_BYTEA_PP(0); /* pointer of input
													 * ciphertext  */
	Datum		result;
	bytea	   *plain_data = NULL;

	/* if encrypt_enable is true, decrypt input data and return */
	if (encrypt_enable)
	{
		plain_data = decrypt_ciphertext(input_data);
		result = DirectFunctionCall1(byteaout, PointerGetDatum(plain_data));
		pfree(plain_data);
	}
	/* if encrypt_enable is false return ciphertext */
	else
	{
		result = DirectFunctionCall1(byteaout, PointerGetDatum(input_data));
	}

	PG_FREE_IF_COPY(input_data, 0);
	PG_RETURN_DATUM(result);
}

/*
 * Function : col_enc_comp_eq_text
 * ---------------------
 * return true if two input ciphertext are equal
 *
 * @param    *bytea ARG[0]    input data1(cipher text)
 * @param    *bytea ARG[1]    input data2(cipher text)
 * @return    true ARG[0] and ARG[1] are equal
 */

Datum
col_enc_comp_eq_text(PG_FUNCTION_ARGS)
{
	bytea	   *barg1 = PG_GETARG_BYTEA_PP(0);
	bytea	   *barg2 = PG_GETARG_BYTEA_PP(1);
	bytea	   *plain1 = NULL;
	bytea	   *plain2 = NULL;
	bool		result;

	if (encrypt_enable)
	{
		plain1 = decrypt_ciphertext(barg1);
		plain2 = decrypt_ciphertext(barg2);
		result = binary_comparison(plain1, plain2);
		pfree(plain1);
		pfree(plain2);
	}
	else
	{
		result = binary_comparison(barg1, barg2);
	}

	PG_FREE_IF_COPY(barg1, 0);
	PG_FREE_IF_COPY(barg2, 1);

	PG_RETURN_BOOL(result);
}

/*
 * Function : col_enc_comp_eq_bytea
 * ---------------------
 * return true if two binary input ciphertext are equal
 *
 * @param    *bytea ARG[0]    input data1(cipher text)
 * @param    *bytea ARG[1]    input data2(cipher text)
 * @return    true if it is true ARG[0] and ARG[1] are equal
 */


Datum
col_enc_comp_eq_bytea(PG_FUNCTION_ARGS)
{
	bytea	   *barg1 = PG_GETARG_BYTEA_PP(0);
	bytea	   *barg2 = PG_GETARG_BYTEA_PP(1);
	bytea	   *plain1 = NULL;
	bytea	   *plain2 = NULL;
	bool		result;

	if (encrypt_enable)
	{
		plain1 = decrypt_ciphertext(barg1);
		plain2 = decrypt_ciphertext(barg2);
		result = binary_comparison(plain1, plain2);
		pfree(plain1);
		pfree(plain2);
	}
	else
	{
		result = binary_comparison(barg1, barg2);
	}

	PG_FREE_IF_COPY(barg1, 0);
	PG_FREE_IF_COPY(barg2, 1);

	PG_RETURN_BOOL(result);
}

/*
 * bool_enc_text  - cast function for bool => encrypted text
 *
 * We need this because it's different from the behavior of boolout();
 * this function follows the SQL-spec result (except for producing lower case)
 */

Datum
bool_enc_text(PG_FUNCTION_ARGS)
{
	bool		arg1 = PG_GETARG_BOOL(0);
	const char *str;

	if (arg1)
	{
		str = "true";
	}
	else
	{
		str = "false";
	}

	PG_RETURN_DATUM(DirectFunctionCall1(col_enc_text_in, CStringGetDatum(str)));
}


/*
 * enc_text_trim   - cast function for encrypted text for rtrim
 *
 * We need this because it's different from the behavior of boolout();
 * this function follows the SQL-spec result (except for producing lower case)
 */

Datum
enc_text_trim(PG_FUNCTION_ARGS)
{
	text	   *str = (text *) DatumGetPointer(DirectFunctionCall1(rtrim1, PG_GETARG_DATUM(0)));

	PG_RETURN_DATUM(DirectFunctionCall1(col_enc_text_in, CStringGetDatum(text_to_cstring(str))));
}

/*
 *              inet_text_trim   - cast function for inet => encrypted_text
 */

Datum
inet_enc_text(PG_FUNCTION_ARGS)
{
	text	   *str = (text *) DatumGetPointer(DirectFunctionCall1(network_show, PG_GETARG_DATUM(0)));

	PG_RETURN_DATUM(DirectFunctionCall1(col_enc_text_in, CStringGetDatum(text_to_cstring(str))));
}

/*
 *  xml_text_trim   - cast function for xml => encrypted_text
 */


Datum
xml_enc_text(PG_FUNCTION_ARGS)
{
	text	   *str = (text *) PG_GETARG_TEXT_PP(0);

	PG_RETURN_DATUM(DirectFunctionCall1(col_enc_text_in, CStringGetDatum(text_to_cstring(str))));
}

/*
 * enc_text_regclass: convert text to regclass
 *
 */

Datum
enc_text_regclass(PG_FUNCTION_ARGS)
{
	char	   *str = NULL;

	str = (char *) DatumGetCString(DirectFunctionCall1(col_enc_text_out, PG_GETARG_DATUM(0)));

	PG_RETURN_DATUM(DirectFunctionCall1(text_regclass, PointerGetDatum(cstring_to_text((str)))));
}

/*
 * Function : enc_hash_encrted_data
 * ---------------------------------
 * return hash value of input cipher text(text/binary)
 *
 * @param    varlena ARG[0]    value for create hash
 * @return    hash value of input data
 */


Datum
enc_hash_encrted_data(PG_FUNCTION_ARGS)
{
	bytea	   *cipher = PG_GETARG_BYTEA_PP(0);
	bytea	   *plain = NULL;

	Datum		result;

	if (encrypt_enable)
	{
		plain = decrypt_ciphertext(cipher);
		result = hash_any((unsigned char *) VARDATA_ANY(plain),
					  VARSIZE_ANY_EXHDR(plain));
		pfree(plain);
	}
	else
	{
		result = hash_any((unsigned char *) VARDATA_ANY(cipher),
					  VARSIZE_ANY_EXHDR(cipher));
	}

	PG_FREE_IF_COPY(cipher, 0);

	return result;
}

Datum
enc_key_version_text(PG_FUNCTION_ARGS)
{
	bytea	   *cipher = PG_GETARG_BYTEA_PP(0);
	int			key_version = extract_key_version(cipher);

	PG_FREE_IF_COPY(cipher, 0);
	PG_RETURN_INT32(key_version);
}

Datum
enc_key_version_bytea(PG_FUNCTION_ARGS)
{
	bytea	   *cipher = PG_GETARG_BYTEA_PP(0);
	int			key_version = extract_key_version(cipher);

	PG_FREE_IF_COPY(cipher, 0);
	PG_RETURN_INT32(key_version);
}

Datum
enc_loaded_key_versions(PG_FUNCTION_ARGS)
{
	key_detail  *entry = loaded_keys;
	Datum	   *values;
	int			count = 0;
	int			i = 0;
	ArrayType  *result;

	while (entry != NULL)
	{
		count++;
		entry = entry->next;
	}

	if (count == 0)
		PG_RETURN_ARRAYTYPE_P(construct_empty_array(INT4OID));

	values = (Datum *) palloc(sizeof(Datum) * count);
	entry = loaded_keys;
	while (entry != NULL)
	{
		values[i++] = Int32GetDatum(entry->version);
		entry = entry->next;
	}

	result = construct_array_builtin(values, count, INT4OID);
	pfree(values);

	PG_RETURN_ARRAYTYPE_P(result);
}


/*
 * Function : create_key_detail
 * -----------------------------
 * returns key details
 *
 * @param    varlena ARG[0]    value for create hash
 * @return    hash value of input data
 */

key_detail *
create_key_detail(text *key, text *algorithm, int version)
{
	key_detail *entry;
	MemoryContext old_mem_context;

	/* cipher key must be stored in TopMemoryContext */
	old_mem_context = MemoryContextSwitchTo(TopMemoryContext);
	entry = (key_detail *) palloc(sizeof(key_detail));
	entry->version = version;
	entry->next = NULL;

	entry->key = (bytea *) palloc(VARSIZE(key));
	memcpy((char *) entry->key, (char *) key, VARSIZE(key));

	entry->algorithm = (text *) palloc(VARSIZE(algorithm));
	memcpy((char *) entry->algorithm, (char *) algorithm, VARSIZE(algorithm));

	MemoryContextSwitchTo(old_mem_context);

	return entry;
}

/*
 * Function: remove_key_details
 * -----------------------------
 * Returns: boolean
 * @argument: Key_detail
 *
 * Remove key detail from session memory
 */
bool
remove_key_detail(key_detail * entry)
{
	if (entry != NULL)
	{
		if (entry->key != NULL)
		{
			/* remove all info related to in memory */
			secure_memset(entry->key, 0, VARSIZE(entry->key));
			pfree(entry->key);
		}
		if (entry->algorithm != NULL)
		{
			secure_memset(entry->algorithm, 0, VARSIZE(entry->algorithm));
			pfree(entry->algorithm);
		}
		pfree(entry);
		return true;
	}
	return false;
}

bool
store_key_detail(text *key, text *algorithm, int version)
{
	key_detail  *entry = loaded_keys;
	key_detail  *prev = NULL;

	while (entry != NULL)
	{
		if (entry->version == version)
		{
			key_detail *replacement = create_key_detail(key, algorithm, version);

			replacement->next = entry->next;
			if (prev == NULL)
				loaded_keys = replacement;
			else
				prev->next = replacement;
			remove_key_detail(entry);
			return true;
		}
		prev = entry;
		entry = entry->next;
	}

	entry = create_key_detail(key, algorithm, version);
	entry->next = loaded_keys;
	loaded_keys = entry;
	return true;
}

void
remove_all_key_details(void)
{
	key_detail  *entry = loaded_keys;

	while (entry != NULL)
	{
		key_detail  *next = entry->next;

		remove_key_detail(entry);
		entry = next;
	}
	loaded_keys = NULL;
}

key_detail *
find_key_detail(int version)
{
	key_detail  *entry = loaded_keys;

	while (entry != NULL)
	{
		if (entry->version == version)
			return entry;
		entry = entry->next;
	}

	return NULL;
}

key_detail *
get_current_key_detail(void)
{
	return find_key_detail(current_key_version);
}

/*
 * Function : enc_store_key
 * -------------------------------
 * register current_key_detail
 *
 * @param    *text ARG[0]    encryption key
 * @param    *text ARG[1]    encryption algorithm
 */

Datum
enc_store_key(PG_FUNCTION_ARGS)
{
	text	   *key = PG_GETARG_TEXT_P(0);	/* encryption key */
	text	   *algorithm = PG_GETARG_TEXT_P(1);	/* encryption algorithm */

	PG_RETURN_BOOL(store_key_detail(key, algorithm, current_key_version));
}

/*
 * Function : enc_store_prv_key
 * -----------------------------------------
 * Deprecated compatibility alias for enc_store_key().
 * Stores the provided key under the current encrypt.key_version;
 * it no longer writes to a distinct "previous" slot.
 *
 * @param    *text ARG[0]    encryption key
 * @param    *text ARG[1]    encryption algorithm
 * @return   true when the key is stored in the session keyring
 *
 */


Datum
enc_store_prv_key(PG_FUNCTION_ARGS)
{
	text	   *key = PG_GETARG_TEXT_P(0);	/* encryption key */
	text	   *algorithm = PG_GETARG_TEXT_P(1);	/* encryption algorithm */

	PG_RETURN_BOOL(store_key_detail(key, algorithm, current_key_version));
}


/* Function : enc_rm_key
 * --------------------------------
 * drop cipher key information from memory
 */

Datum
enc_rm_key(PG_FUNCTION_ARGS)
{
	if (loaded_keys != NULL)
	{
		remove_all_key_details();
		PG_RETURN_BOOL(true);
	}
	PG_RETURN_BOOL(false);
}


/*
 * Function : enc_rm_prv_key
 * ---------------------
 * clear of old key information
 * @return false if old key is already set
 */

Datum
enc_rm_prv_key(PG_FUNCTION_ARGS)
{
	return enc_rm_key(fcinfo);
}


/*
 * Function: is_key_loaded
 * return true, if encryption key is set
 */
bool
is_key_loaded(void)
{
	return loaded_keys != NULL;
}


/* encrypt input_data using lastest key and return */
bytea *
pg_col_encrypt(bytea *input_data)
{
	bytea	   *encrypted_data;
	key_detail  *entry = get_current_key_detail();

	if (entry == NULL)
	{
		ereport(ERROR, (errcode(ERRCODE_IO_ERROR),
						errmsg("cannot encrypt data, because key version %d was not loaded",
							   current_key_version)));
		return NULL;  /* unreachable, but satisfies static analyzers */
	}
	encrypted_data = (bytea *) DatumGetPointer(OidFunctionCall3(
													pgcrypto_encrypt_oid(),
													PointerGetDatum(input_data),
													PointerGetDatum(entry->key),
													PointerGetDatum(entry->algorithm)));
	return encrypted_data;
}

/* decrypt encrypted_data using entry and return */
Datum
pg_col_decrypt(key_detail * entry, bytea *encrypted_data)
{
	Datum		result;

	if (entry == NULL)
	{
		ereport(ERROR, (errcode(ERRCODE_IO_ERROR),
						errmsg("cannot decrypt data, because no key was loaded for the ciphertext version")));
		return (Datum) 0;  /* unreachable, but satisfies static analyzers */
	}
	result = OidFunctionCall3(pgcrypto_decrypt_oid(),
							  PointerGetDatum(encrypted_data),
							  PointerGetDatum(entry->key),
							  PointerGetDatum(entry->algorithm));
	return result;
}

/* add 2-byte network-order (big-endian) version header to encrypted data */
bytea *
add_header_to_encrpt_data(bytea *encrypted_data)
{
	bytea	   *result = NULL;
	uint16_t	key_ver_net;

	result = (bytea *) palloc(VARSIZE(encrypted_data) + sizeof(uint16_t));

	/*
	 * Add key version header with network-order flag (bit 15) set.
	 * This makes new ciphertext unambiguous - the flag indicates the version
	 * is in network byte order in the low 15 bits.
	 */
	SET_VARSIZE(result, VARSIZE(encrypted_data) + sizeof(uint16_t));
	key_ver_net = pg_hton16((uint16_t) (KEY_VERSION_FLAG_NETWORK | current_key_version));
	memcpy(VARDATA(result), &key_ver_net, sizeof(uint16_t));
	memcpy((VARDATA(result) + sizeof(uint16_t)), VARDATA_ANY(encrypted_data),
		   VARSIZE_ANY_EXHDR(encrypted_data));
	return result;
}

/* remove header from input data */
bytea *
rm_header_frm_encrpt_input(bytea *input_data)
{
	bytea	   *encrypted_data = NULL;
	int			payload_len;

	if (VARSIZE_ANY_EXHDR(input_data) <= (int) sizeof(uint16_t))
	{
		ereport(ERROR, (errcode(ERRCODE_INVALID_BINARY_REPRESENTATION),
						errmsg("encrypted value is malformed: missing ciphertext payload")));
	}

	payload_len = VARSIZE_ANY_EXHDR(input_data) - sizeof(uint16_t);

	/* remove version from input data */
	encrypted_data = (bytea *) palloc(
									  payload_len + VARHDRSZ);
	SET_VARSIZE(encrypted_data,
				payload_len + VARHDRSZ);
	memcpy(VARDATA(encrypted_data), (VARDATA_ANY(input_data) + sizeof(uint16_t)),
		   payload_len);
	return encrypted_data;
}

/*
 * Extract key version from ciphertext header, detecting format automatically.
 *
 * Returns:
 *   - is_flagged: true if the new flagged format (unambiguous), false if legacy
 *   - version: the key version (1-32767), or -1 if invalid
 *   - native_ver: for legacy format, the native byte order interpretation (-1 if flagged or invalid)
 *
 * New format (flagged): High bit set, version in low 15 bits, network byte order.
 * Legacy format: Either old network-order (v3.0) or native-order (pre-v3.0).
 */
void
extract_key_versions_raw(bytea *input_data, int *version, int *native_ver, bool *is_flagged)
{
	uint16_t	key_ver_raw;
	uint16_t	header_val;

	if (VARSIZE_ANY_EXHDR(input_data) < (int) sizeof(uint16_t))
	{
		ereport(ERROR, (errcode(ERRCODE_INVALID_BINARY_REPRESENTATION),
						errmsg("encrypted value is malformed: missing key version header")));
	}

	memcpy(&key_ver_raw, VARDATA_ANY(input_data), sizeof(uint16_t));
	header_val = pg_ntoh16(key_ver_raw);

	if (header_val & KEY_VERSION_FLAG_NETWORK)
	{
		/*
		 * New flagged format: high bit indicates network byte order,
		 * version is in the low 15 bits. This is unambiguous.
		 */
		int ver = (int) (header_val & KEY_VERSION_MASK);
		*is_flagged = true;
		*version = (ver > 0 && ver <= 32767) ? ver : -1;
		*native_ver = -1;  /* no fallback needed for flagged format */
	}
	else
	{
		/*
		 * Legacy format without flag bit. Could be:
		 * - v3.0 network byte order (header_val is the version)
		 * - Pre-v3.0 native byte order (key_ver_raw is the version)
		 * Return both interpretations for fallback logic.
		 */
		int net_ver = (int) header_val;
		int nat_ver = (int) key_ver_raw;

		*is_flagged = false;
		*version = (net_ver > 0 && net_ver <= 32767) ? net_ver : -1;
		*native_ver = (nat_ver > 0 && nat_ver <= 32767 && nat_ver != net_ver) ? nat_ver : -1;
	}
}

/*
 * Extract key version from ciphertext header for user-facing functions.
 * For flagged format, returns the unambiguous version.
 * For legacy format, prefers network byte order but falls back to native.
 */
int
extract_key_version(bytea *input_data)
{
	int			version;
	int			native_ver;
	bool		is_flagged;

	extract_key_versions_raw(input_data, &version, &native_ver, &is_flagged);

	/* Flagged format is unambiguous */
	if (is_flagged)
	{
		if (version > 0)
			return version;
		ereport(ERROR, (errcode(ERRCODE_INVALID_BINARY_REPRESENTATION),
						errmsg("encrypted value uses an invalid key version (must be 1-32767)")));
	}

	/* Legacy format: prefer primary interpretation if valid */
	if (version > 0)
		return version;

	/* Fall back to native byte order for legacy data */
	if (native_ver > 0)
		return native_ver;

	/* Neither interpretation is valid */
	ereport(ERROR, (errcode(ERRCODE_INVALID_BINARY_REPRESENTATION),
					errmsg("encrypted value uses an invalid key version (must be 1-32767)")));
	return -1;  /* unreachable, but satisfies static analyzers */
}

bytea *
decrypt_ciphertext(bytea *input_data)
{
	/* cppcheck-suppress variableScope ; static must persist across calls */
	static bool legacy_warning_emitted = false;
	/* cppcheck-suppress variableScope ; static must persist across calls */
	static bool ambiguous_warning_emitted = false;
	int			version;
	int			native_ver;
	bool		is_flagged;
	key_detail  *entry = NULL;
	key_detail  *native_entry = NULL;
	bytea	   *encrypted_data;
	bytea	   *plain_data;

	extract_key_versions_raw(input_data, &version, &native_ver, &is_flagged);

	if (is_flagged)
	{
		/*
		 * New flagged format: version is unambiguous (high bit indicates
		 * network byte order). No fallback logic needed.
		 */
		if (version <= 0)
		{
			ereport(ERROR, (errcode(ERRCODE_INVALID_BINARY_REPRESENTATION),
							errmsg("encrypted value uses an invalid key version (must be 1-32767)")));
		}

		entry = find_key_detail(version);
		if (entry == NULL)
		{
			ereport(ERROR, (errcode(ERRCODE_IO_ERROR),
							errmsg("cannot decrypt data, because no key was loaded for version %d", version)));
		}

		encrypted_data = rm_header_frm_encrpt_input(input_data);
		plain_data = DatumGetByteaPP(pg_col_decrypt(entry, encrypted_data));
		pfree(encrypted_data);
		return plain_data;
	}

	/*
	 * Legacy format (no flag bit): could be v3.0 network-order or pre-v3.0
	 * native-order. Look up keys for both interpretations.
	 */
	if (version > 0)
		entry = find_key_detail(version);
	if (native_ver > 0)
		native_entry = find_key_detail(native_ver);

	encrypted_data = rm_header_frm_encrpt_input(input_data);

	/*
	 * Decryption strategy for legacy format:
	 * 1. If only native key available: use it (pre-v3.0 data)
	 * 2. If only network key available: use it (v3.0 data)
	 * 3. If both keys available: prefer network interpretation (v3.0 is more
	 *    recent), but warn about the ambiguity. Re-encrypt data to resolve.
	 * 4. If neither key available: report error with version info
	 */
	if (entry == NULL && native_entry != NULL)
	{
		/* Only native key available - definitely pre-v3.0 legacy data */
		if (!legacy_warning_emitted)
		{
			legacy_warning_emitted = true;
			ereport(WARNING,
					(errmsg("decrypting data with legacy native byte order key version; consider re-encrypting data")));
		}
		plain_data = DatumGetByteaPP(pg_col_decrypt(native_entry, encrypted_data));
	}
	else if (entry != NULL && native_entry != NULL)
	{
		/*
		 * Both keys available - ambiguous legacy data. Prefer network
		 * interpretation (v3.0 format) but warn about potential mismatch.
		 * User should re-encrypt data to get unambiguous flagged format.
		 * Only warn once per session to avoid log spam during rotations.
		 */
		if (!ambiguous_warning_emitted)
		{
			ambiguous_warning_emitted = true;
			ereport(WARNING,
					(errmsg("legacy ciphertext format is ambiguous (could be version %d or %d); "
							"re-encrypt data to resolve", version, native_ver)));
		}
		plain_data = DatumGetByteaPP(pg_col_decrypt(entry, encrypted_data));
	}
	else if (entry != NULL)
	{
		/* Only network key available - v3.0 format data */
		plain_data = DatumGetByteaPP(pg_col_decrypt(entry, encrypted_data));
	}
	else
	{
		/* No key available for either interpretation */
		pfree(encrypted_data);
		if (version > 0)
			ereport(ERROR, (errcode(ERRCODE_IO_ERROR),
							errmsg("cannot decrypt data, because no key was loaded for version %d", version)));
		else if (native_ver > 0)
			ereport(ERROR, (errcode(ERRCODE_IO_ERROR),
							errmsg("cannot decrypt data, because no key was loaded for version %d", native_ver)));
		else
			ereport(ERROR, (errcode(ERRCODE_INVALID_BINARY_REPRESENTATION),
							errmsg("encrypted value uses an invalid key version (must be 1-32767)")));
		return NULL;  /* unreachable, but satisfies static analyzers */
	}

	pfree(encrypted_data);
	return plain_data;
}


/*
 * Following contents are from PostgreSQL 10.0 backend.
 * copied from PostgreSQL 10.0(backend/utils/adt/varlena.c)
 *        bytearecv            - converts external binary format to bytea
 */
Datum
col_enc_recv(PG_FUNCTION_ARGS)
{
	ereport(ERROR,
			(errcode(ERRCODE_FEATURE_NOT_SUPPORTED),
			 errmsg("binary protocol is not supported for encrypted types")));
	PG_RETURN_NULL();
}

/*
 * col_enc_send                       - converts bytea to binary format
 *
 * This is a special case: just copy the input...
 */
Datum
col_enc_send(PG_FUNCTION_ARGS)
{
	ereport(ERROR,
			(errcode(ERRCODE_FEATURE_NOT_SUPPORTED),
			 errmsg("binary protocol is not supported for encrypted types")));
	PG_RETURN_NULL();
}



/* return true , if binary arg1 and arg2 are equal */
bool
binary_comparison(bytea *barg1, bytea *barg2)
{
	int			len1 = VARSIZE_ANY_EXHDR(barg1);
	int			len2 = VARSIZE_ANY_EXHDR(barg2);
	bool		result;

	/* return false, if length of barg1 and barg2 are different */
	if (len1 != len2)
	{
		result = false;
	}
	else
	{
		result = (memcmp(VARDATA_ANY(barg1), VARDATA_ANY(barg2), len1) == 0);
	}
	return result;
}
