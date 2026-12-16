#include "irc.h"
#include "struct.h"
#include "ircaux.h"
#include "module.h"
#define INIT_MODULE
#include "modval.h"

#include <sys/ioctl.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef HAVE_MACHINE_SOUNDCARD_H
#include <machine/soundcard.h>
#elif defined(HAVE_LINUX_SOUNDCARD_H)
#include <linux/soundcard.h>
#elif defined(HAVE_SYS_SOUNDCARD_H)
#include <sys/soundcard.h>
#else
#define NO_SOUNDCARD_H
#endif
#ifndef NO_SOUNDCARD_H
#include "wavpcm.h"

static int open_dsp(struct wav_pcm *pcm)
{
	int fd, bits = pcm->bits, channels = pcm->channels, rate = pcm->rate;

	if ((fd = open("/dev/dsp", O_WRONLY)) < 0)
		return -1;
	if (ioctl(fd, SOUND_PCM_WRITE_BITS, &bits) == -1 ||
		ioctl(fd, SOUND_PCM_WRITE_CHANNELS, &channels) == -1 ||
		ioctl(fd, SOUND_PCM_WRITE_RATE, &rate) == -1)
	{
		close(fd);
		return -1;
	}
	return fd;
}

BUILT_IN_DLL(wav_play)
{
	char *filename;
	struct wav_pcm pcm;
	int fd, dsp;
	pid_t child;

	if (!(filename = next_arg(args, &args)))
		return;
	/* Opening a FIFO must not block the client before fstat. */
	if ((fd = open(filename, O_RDONLY | O_NONBLOCK | O_NOCTTY)) < 0)
	{
		put_it("errno %s", strerror(errno));
		return;
	}
	if (wav_header(fd, &pcm) < 0)
		put_it("Invalid wav file");
	else if ((dsp = open_dsp(&pcm)) >= 0)
	{
		child = fork();
		if (child == 0)
		{
			int failed = wav_stream(fd, dsp, pcm.length);

			close(dsp);
			close(fd);
			_exit(failed ? 1 : 0);
		}
		if (child < 0)
			put_it("errno %s", strerror(errno));
		close(dsp);
	}
	close(fd);
}

int Wavplay_Init(IrcCommandDll **intp, Function_ptr *global_table)
{
	initialize_module("wavplay");
	add_module_proc(COMMAND_PROC, "Wavplay", "wavplay", NULL, 0, 0, wav_play, NULL);
	bitchsay("Wavplay Module loaded. /wavplay <filename>");
	return 0;
}
#endif
