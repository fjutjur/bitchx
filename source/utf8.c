/*
 * utf8.c: display width of UTF-8 text.
 *
 * fjutjur patch (FJU-56), distributed under the same terms as the rest
 * of BitchX.  See the COPYRIGHT file.
 *
 * Upstream lays out lines and the status bar at one column per byte.
 * On a UTF-8 terminal a multibyte character takes one column (two if it
 * is wide), so anything containing UTF-8 came out too short.
 *
 * utf8_char() accepts only a complete, well-formed sequence: no overlong
 * forms, no surrogates, nothing past U+10FFFF, and only when the user's
 * LC_CTYPE is UTF-8.  Everything else is counted one column per byte,
 * exactly as before.  The width comes from wcwidth() in a private locale
 * object; the global locale is never changed, so nothing else in the
 * client (ctype, parsing) sees a difference.  Zero-width and combining
 * characters still count one column, so the count can only err wide and
 * hostile text cannot push a line past the edge of the screen.
 *
 * This file stands alone (no BitchX headers) because wcwidth() needs
 * _XOPEN_SOURCE, which should not leak into the rest of the client.
 */

#define _XOPEN_SOURCE 700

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
 * If 'str' starts with a well-formed UTF-8 multibyte character, return
 * its length in bytes (2-4) and store its display width (1 or 2) in
 * *width.  Otherwise return 0 and leave *width alone.  Never reads past
 * a NUL.
 */
int utf8_char(const char *str, int *width)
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

	*width = (w == 2) ? 2 : 1;
	return len;
#else
	return 0;
#endif
}

/*
 * Walk 'str' (up to its NUL) for at most 'cols' display columns, counting
 * one column per byte as upstream always has, except that a UTF-8
 * character counts as utf8_char() says.  A character that would go past
 * 'cols' is left out, unless it is the first one (so callers always make
 * progress).  Returns where the walk stopped; the number of columns
 * walked goes in *width if that is not NULL.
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
