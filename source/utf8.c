/*
 * utf8.c: display width of UTF-8 text.
 * Distributed under the same terms as the rest of BitchX.
 * See the COPYRIGHT file.
 *
 * Only well-formed UTF-8 in a UTF-8 LC_CTYPE counts by wcwidth(), in a
 * private locale object.  Outside the editor zero-width counts one.
 * Stands alone: wcwidth() needs _XOPEN_SOURCE.
 */

#define _XOPEN_SOURCE 700

#include "defs.h"
#include <locale.h>
#include <langinfo.h>
#include <string.h>
#include <wchar.h>

#include "utf8.h"

#ifdef LC_CTYPE_MASK
static locale_t utf8_ctype(void)
{
	static int checked = 0;
	static locale_t loc = (locale_t)0;

	if (!checked)
	{
		checked = 1;
		loc = newlocale(LC_CTYPE_MASK, "", (locale_t)0);
		if (loc && strcmp(nl_langinfo_l(CODESET, loc), "UTF-8"))
		{
			freelocale(loc);
			loc = (locale_t)0;
		}
	}
	return loc;
}
#endif

/*
 * A well-formed UTF-8 multibyte character at str: its length (2-4), its
 * width (0, 1 or 2) in *width.  Else 0.  Never reads past a NUL.
 */
int utf8_input_char(const char *str, int *width)
{
#ifdef LC_CTYPE_MASK
	const unsigned char *p = (const unsigned char *)str;
	unsigned long cp;
	locale_t loc, old;
	int len, i, w;

	if (p[0] < 0xC2 || p[0] > 0xF4 || !(loc = utf8_ctype()))
		return 0;

	if (p[0] < 0xE0)
		len = 2, cp = p[0] & 0x1F;
	else if (p[0] < 0xF0)
		len = 3, cp = p[0] & 0x0F;
	else
		len = 4, cp = p[0] & 0x07;

	for (i = 1; i < len; i++)
	{
		/* This also stops at the terminating NUL */
		if ((p[i] & 0xC0) != 0x80)
			return 0;
		cp = (cp << 6) | (p[i] & 0x3F);
	}

	if ((len == 3 && cp < 0x800) || (len == 4 && cp < 0x10000) ||
	    (cp >= 0xD800 && cp <= 0xDFFF) || cp > 0x10FFFF)
		return 0;

	old = uselocale(loc);
	w = wcwidth((wchar_t)cp);
	uselocale(old);

	*width = w < 0 ? 1 : w;
	return len;
#else
	return 0;
#endif
}

/* The line editor needs the actual cursor advance for a combining mark.
 * Keep the conservative width used for wrapping and formatting elsewhere. */
int utf8_char(const char *str, int *width)
{
	int n = utf8_input_char(str, width);

	if (n && !*width)
		*width = 1;
	return n;
}

/*
 * Walk str for at most cols columns; a character that would pass cols is
 * left out unless it is the first.  Columns walked in *width.
 */
const char *utf8_walk(const char *str, int cols, int *width)
{
	int col = 0, n, w;

	while (*str)
	{
		if (!(n = utf8_char(str, &w)))
			n = w = 1;
		if (col + w > cols && col > 0)
			break;
		col += w;
		str += n;
		if (col >= cols)
			break;
	}
	if (width)
		*width = col;
	return str;
}

/* Encode one known CP437 byte in a UTF-8 locale.  Never use this to guess
 * the encoding of user/network strings.  out needs three bytes. */
int utf8_pc(unsigned char byte, char *out)
{
#ifdef LC_CTYPE_MASK
	static const unsigned short cp437[128] = {
		0x00c7, 0x00fc, 0x00e9, 0x00e2, 0x00e4, 0x00e0, 0x00e5, 0x00e7,
		0x00ea, 0x00eb, 0x00e8, 0x00ef, 0x00ee, 0x00ec, 0x00c4, 0x00c5,
		0x00c9, 0x00e6, 0x00c6, 0x00f4, 0x00f6, 0x00f2, 0x00fb, 0x00f9,
		0x00ff, 0x00d6, 0x00dc, 0x00a2, 0x00a3, 0x00a5, 0x20a7, 0x0192,
		0x00e1, 0x00ed, 0x00f3, 0x00fa, 0x00f1, 0x00d1, 0x00aa, 0x00ba,
		0x00bf, 0x2310, 0x00ac, 0x00bd, 0x00bc, 0x00a1, 0x00ab, 0x00bb,
		0x2591, 0x2592, 0x2593, 0x2502, 0x2524, 0x2561, 0x2562, 0x2556,
		0x2555, 0x2563, 0x2551, 0x2557, 0x255d, 0x255c, 0x255b, 0x2510,
		0x2514, 0x2534, 0x252c, 0x251c, 0x2500, 0x253c, 0x255e, 0x255f,
		0x255a, 0x2554, 0x2569, 0x2566, 0x2560, 0x2550, 0x256c, 0x2567,
		0x2568, 0x2564, 0x2565, 0x2559, 0x2558, 0x2552, 0x2553, 0x256b,
		0x256a, 0x2518, 0x250c, 0x2588, 0x2584, 0x258c, 0x2590, 0x2580,
		0x03b1, 0x00df, 0x0393, 0x03c0, 0x03a3, 0x03c3, 0x00b5, 0x03c4,
		0x03a6, 0x0398, 0x03a9, 0x03b4, 0x221e, 0x03c6, 0x03b5, 0x2229,
		0x2261, 0x00b1, 0x2265, 0x2264, 0x2320, 0x2321, 0x00f7, 0x2248,
		0x00b0, 0x2219, 0x00b7, 0x221a, 0x207f, 0x00b2, 0x25a0, 0x00a0,
	};
	unsigned cp;
	int n = 0;

	if (byte < 128 || !utf8_ctype())
		return 0;
	cp = cp437[byte - 128];
	if (cp >= 0x800)
	{
		out[n++] = 0xe0 | (cp >> 12);
		out[n++] = 0x80 | ((cp >> 6) & 0x3f);
	}
	else
		out[n++] = 0xc0 | (cp >> 6);
	out[n++] = 0x80 | (cp & 0x3f);
	return n;
#else
	return 0;
#endif
}
