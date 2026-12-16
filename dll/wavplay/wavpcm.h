#ifndef BX_WAVPCM_H
#define BX_WAVPCM_H

#include <errno.h>
#include <limits.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

struct wav_pcm {
	int bits, channels, rate;
	unsigned long length;
};

static unsigned long wav_le16(const unsigned char *p)
{
	return p[0] | ((unsigned long)p[1] << 8);
}

static unsigned long wav_le32(const unsigned char *p)
{
	return wav_le16(p) | (wav_le16(p + 2) << 16);
}

static ssize_t wav_read(int fd, unsigned char *buf, size_t count)
{
	ssize_t n;

	do {
		n = read(fd, buf, count);
	} while (n < 0 && errno == EINTR);
	return n;
}

/* The original player expects PCM with fmt and data first. Decode the
 * on-disk fields without assuming host byte order or sizeof(long). */
static int wav_header(int fd, struct wav_pcm *pcm)
{
	unsigned char h[44];
	struct stat st;
	unsigned long riff, rate, frame;
	size_t used = 0;
	ssize_t n;

	if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode) || st.st_size < 44)
		return -1;
	while (used < sizeof(h))
	{
		n = wav_read(fd, h + used, sizeof(h) - used);
		if (n <= 0)
			return -1;
		used += n;
	}
	if (memcmp(h, "RIFF", 4) || memcmp(h + 8, "WAVEfmt ", 8) ||
		wav_le32(h + 16) != 16 || wav_le16(h + 20) != 1 ||
		memcmp(h + 36, "data", 4))
		return -1;

	riff = wav_le32(h + 4);
	pcm->channels = wav_le16(h + 22);
	rate = wav_le32(h + 24);
	pcm->bits = wav_le16(h + 34);
	pcm->length = wav_le32(h + 40);
	if (riff < 36 || riff > (unsigned long long)(st.st_size - 8) ||
		!pcm->length || pcm->length > riff - 36 ||
		(pcm->channels != 1 && pcm->channels != 2) ||
		(pcm->bits != 8 && pcm->bits != 16) || !rate || rate > INT_MAX)
		return -1;
	frame = pcm->channels * (pcm->bits / 8);
	if (wav_le16(h + 32) != frame || pcm->length % frame ||
		wav_le32(h + 28) != rate * (unsigned long long)frame)
		return -1;
	pcm->rate = rate;
	return 0;
}

/* A file can shrink after validation. Stop on a short source instead
 * of touching pages beyond the new end of a mapping. */
static int wav_stream(int fd, int output, unsigned long left)
{
	unsigned char buf[4096];
	ssize_t n, sent, offset;

	while (left)
	{
		n = wav_read(fd, buf, left < sizeof(buf) ? left : sizeof(buf));
		if (n <= 0)
			return -1;
		for (offset = 0; offset < n; offset += sent)
		{
			do {
				sent = write(output, buf + offset, n - offset);
			} while (sent < 0 && errno == EINTR);
			if (sent <= 0)
				return -1;
		}
		left -= n;
	}
	return 0;
}
#endif
