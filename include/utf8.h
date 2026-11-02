/*
 * utf8.h: display width of UTF-8 text (fjutjur patch, FJU-56).
 * See the COPYRIGHT file.
 */

#ifndef UTF8_H_
#define UTF8_H_

int		utf8_pc(unsigned char, char *);
int		utf8_char(const char *, int *);
const char	*utf8_walk(const char *, int, int *);

#endif /* UTF8_H_ */
