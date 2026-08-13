/*
 * libtab plain-text cell wire codec.
 *
 * Native ndb values can be unquoted tokens or double-quoted strings, but
 * libndb's parser has no escape for a literal double quote and cannot carry
 * embedded newlines.  Libtab keeps ordinary values readable, and uses a
 * private base64 tag only for values native ndb cannot represent safely.
 */

#include "tab_internal.h"

static const char WirePrefix[] = "__libtab_text64_v1:";
static const char WireMagic[] = "libtab-text-v1:";

static int
has_prefix(const char *s, const char *prefix)
{
	int n;

	if(s == nil || prefix == nil)
		return 0;
	n = strlen(prefix);
	return strncmp((char*)s, (char*)prefix, n) == 0;
}

int
tab_text_needs_encoding(const char *val)
{
	const unsigned char *p;

	if(val == nil)
		return 0;
	if(strcmp((char*)val, "nil") == 0)
		return 1;
	if(has_prefix(val, WirePrefix))
		return 1;
	for(p = (const unsigned char*)val; *p != 0; p++){
		if(*p == '"' || *p == '\n' || *p == '\r' || *p < ' ' || *p == 0x7f)
			return 1;
	}
	return 0;
}

int
tab_text_needs_quote(const char *val)
{
	const unsigned char *p;

	if(val == nil || val[0] == 0)
		return 0;
	if(val[0] == '#')
		return 1;
	for(p = (const unsigned char*)val; *p != 0; p++){
		if(*p == ' ' || *p == '\t')
			return 1;
	}
	return 0;
}

char *
tab_text_wire_encode(const char *val)
{
	unsigned char *raw;
	char *b64, *out;
	int magiclen, vallen, rawlen, prefixlen, b64len;

	if(val == nil)
		val = "";
	magiclen = strlen(WireMagic);
	vallen = strlen((char*)val);
	rawlen = magiclen + vallen;
	raw = malloc(rawlen > 0 ? rawlen : 1);
	if(raw == nil){
		tab_seterror("tab_text_wire_encode: out of memory");
		return nil;
	}
	memcpy(raw, WireMagic, magiclen);
	memcpy(raw + magiclen, val, vallen);

	b64 = tab_b64_encode(raw, rawlen);
	free(raw);
	if(b64 == nil)
		return nil;

	prefixlen = strlen(WirePrefix);
	b64len = strlen(b64);
	out = malloc(prefixlen + b64len + 1);
	if(out == nil){
		free(b64);
		tab_seterror("tab_text_wire_encode: out of memory");
		return nil;
	}
	memcpy(out, WirePrefix, prefixlen);
	memcpy(out + prefixlen, b64, b64len + 1);
	free(b64);
	return out;
}

int
tab_text_decode_tuple(Ndbtuple *t)
{
	unsigned char *raw;
	char *decoded;
	int prefixlen, magiclen, rawlen, textlen, i;

	if(t == nil || t->val == nil)
		return 0;
	if(strcmp(t->val, "nil") == 0){
		tab_tuple_mark_nil(t, 1);
		return 0;
	}
	tab_tuple_mark_nil(t, 0);

	if(!has_prefix(t->val, WirePrefix))
		return 0;

	prefixlen = strlen(WirePrefix);
	magiclen = strlen(WireMagic);
	raw = tab_b64_decode(t->val + prefixlen, &rawlen);
	if(raw == nil){
		tab_seterror("tab_open: malformed encoded text cell");
		return -1;
	}
	if(rawlen < magiclen || memcmp(raw, WireMagic, magiclen) != 0){
		free(raw);
		tab_seterror("tab_open: encoded text cell has bad magic");
		return -1;
	}
	for(i = magiclen; i < rawlen; i++){
		if(raw[i] == 0){
			free(raw);
			tab_seterror("tab_open: encoded text cell contains NUL");
			return -1;
		}
	}

	textlen = rawlen - magiclen;
	decoded = malloc(textlen + 1);
	if(decoded == nil){
		free(raw);
		tab_seterror("tab_open: out of memory decoding text cell");
		return -1;
	}
	memcpy(decoded, raw + magiclen, textlen);
	decoded[textlen] = 0;
	free(raw);

	ndbsetval(t, decoded, textlen);
	free(decoded);
	tab_tuple_mark_nil(t, 0);
	return 0;
}
