#undef NDEBUG
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include "wavpcm.h"

static void check_sample(const char *name)
{
	unsigned char original[4096], copy[4096];
	struct wav_pcm pcm;
	int fd = open(name, O_RDONLY);
	FILE *sink = tmpfile();
	ssize_t n, copied;
	off_t offset;
	int rc;
	unsigned long left;

	assert(fd >= 0 && sink);
	rc = wav_header(fd, &pcm);
	assert(rc == 0);
	assert(pcm.channels == 1 && pcm.bits == 8 && pcm.rate == 11025);
	rc = wav_stream(fd, fileno(sink), pcm.length);
	assert(rc == 0);
	offset = lseek(fileno(sink), 0, SEEK_END);
	assert(offset == (off_t)pcm.length);
	offset = lseek(fileno(sink), 0, SEEK_SET);
	assert(offset == 0);
	offset = lseek(fd, 44, SEEK_SET);
	assert(offset == 44);
	for (left = pcm.length; left; left -= n)
	{
		n = read(fd, original, left < sizeof(original) ? left : sizeof(original));
		assert(n > 0);
		copied = read(fileno(sink), copy, n);
		assert(copied == n);
		assert(!memcmp(original, copy, n));
	}
	fclose(sink);
	close(fd);
}

static int read_header(int fd, struct wav_pcm *pcm)
{
	off_t offset = lseek(fd, 0, SEEK_SET);
	assert(offset == 0);
	return wav_header(fd, pcm);
}

int main(int argc, char **argv)
{
	/* A single stereo frame followed by a byte outside the RIFF chunk. */
	unsigned char sample[] = {
		'R','I','F','F',40,0,0,0,'W','A','V','E','f','m','t',' ',
		16,0,0,0,1,0,2,0,0x44,0xac,0,0,0x10,0xb1,2,0,4,0,16,0,
		'd','a','t','a',4,0,0,0,1,2,3,4,5
	};
	static const int fields[] = {0,4,8,12,16,20,22,24,28,32,34,36,40};
	FILE *file = tmpfile(), *sink = tmpfile();
	struct wav_pcm pcm;
	int fd, i, rc;
	ssize_t written;
	off_t offset;
	size_t j;

	assert(argc > 1 && file && sink);
	for (i = 1; i < argc; i++)
		check_sample(argv[i]);
	fd = fileno(file);
	written = write(fd, sample, sizeof(sample));
	assert(written == (ssize_t)sizeof(sample));
	for (j = 0; j < sizeof(fields)/sizeof(fields[0]); j++)
	{
		int pos = fields[j];
		unsigned char bad = 0xff;

		written = pwrite(fd, &bad, 1, pos);
		assert(written == 1);
		rc = read_header(fd, &pcm);
		assert(rc < 0);
		written = pwrite(fd, sample + pos, 1, pos);
		assert(written == 1);
	}
	rc = read_header(fd, &pcm);
	assert(rc == 0);
	assert(pcm.rate == 44100 && pcm.bits == 16 && pcm.channels == 2);
	rc = wav_stream(fd, fileno(sink), pcm.length);
	assert(rc == 0);
	offset = lseek(fileno(sink), 0, SEEK_END);
	assert(offset == 4);
	rc = read_header(fd, &pcm);
	assert(rc == 0);
	rc = ftruncate(fd, 47);
	assert(rc == 0);
	rc = wav_stream(fd, fileno(sink), pcm.length);
	assert(rc < 0);
	rc = read_header(fd, &pcm);
	assert(rc < 0);
	rc = ftruncate(fd, 43);
	assert(rc == 0);
	rc = read_header(fd, &pcm);
	assert(rc < 0);
	fclose(file);
	fclose(sink);
	puts("PASS wavplay PCM headers, audio bytes and file truncation");
	return 0;
}
