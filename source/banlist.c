/*
 * this code is Copyright Colten Edwards (c) 96
 */
 
#include "irc.h"
static char cvsrevision[] = "$Id$";
CVS_REVISION(banlist_c)
#include "struct.h"
#include "commands.h"
#include "list.h"
#include "hook.h"
#include "ignore.h"
#include "ircaux.h"
#include "output.h"
#include "screen.h"
#include "server.h"
#include "window.h"
#include "who.h"
#include "whowas.h"
#include "vars.h"
#include "userlist.h"
#include "misc.h"
#include "timer.h"
#include "hash2.h"
#include "cset.h"
#define MAIN_SOURCE
#include "modval.h"

#ifndef Server2_8hybrid
#define Server2_8hybrid 5
#endif

int defban = 2;

static char *mode_buf = NULL;
static int mode_len = 0;

static char *mode_str = NULL;
static char *user = NULL;
static int mode_str_len = 0;
static int push_len = 0;
static char plus_mode[20] = "\0";

/*
 * fjutjur (FJU-57): format the batched MODE line.  The nicks come from
 * the server and have no length limit; a line that does not fit is
 * dropped (cut, it would lose its CRLF and run into the next command).
 * So is one longer than the protocol allows: the server code would cut
 * it, and a ban mask at its end with it, and a cut mask is a different
 * one.
 */
static int mode_line(char *buffer, size_t size, const char *channel)
{
	int n = snprintf(buffer, size, "MODE %s %s%s %s\r\n", channel, plus_mode, mode_str, user);

	if (n > 0 && (size_t)n < size && n - 2 <= MAX_PROTOCOL_SIZE)
		return 1;
	say("Dropped a MODE line for %s that would not fit", channel);
	return 0;
}

void add_mode_buffer(char *buffer, int mode_str_len)
{
	malloc_strcat(&mode_buf, buffer);
	mode_len += push_len;
}

void flush_mode(ChannelList *chan)
{
	char *buf = mode_buf, *line, *next;
	int server = chan ? chan->server : from_server;

	/*
	 * One line at a time: the server code cuts what it sends at the
	 * protocol limit, and mode_buf can hold several lines.  Take the
	 * buffer first: a SEND_TO_SERVER hook can run a command that adds
	 * to mode_buf or flushes it while these lines go out.
	 */
	mode_buf = NULL;
	mode_len = 0;
	for (line = buf; line && *line; line = next)
	{
		if ((next = strstr(line, "\r\n")))
		{
			*next = 0;
			next += 2;
		}
		else
			next = line + strlen(line);
		my_send_to_server(server, "%s", line);
	}
	new_free(&buf);
}

int delay_flush_all(void *arg, char *sub)
{
	char *channel, *serv_num, *args = (char *)arg;
	int ofs = from_server;
	char buffer[BIG_BUFFER_SIZE+1];
	
	channel = next_arg(args, &args);
	if ((serv_num = next_arg(args, &args)))
		from_server = atoi(serv_num);
	if (channel && *channel && mode_str && user)
	{
		if (mode_line(buffer, sizeof buffer, channel))
		{
			push_len = strlen(buffer);
			add_mode_buffer(buffer, push_len);
		}
		mode_str_len = 0;
		new_free(&mode_str);
		new_free(&user);
		memset(plus_mode, 0, sizeof(plus_mode));
		push_len = 0;
	}
	flush_mode(NULL);
	new_free(&arg);
	from_server = ofs;
	return 0;
}

void flush_mode_all(ChannelList *chan)
{
	char buffer[BIG_BUFFER_SIZE+1];
	
	if (mode_str && user)
	{
		if (mode_line(buffer, sizeof buffer, chan->channel))
		{
			push_len = strlen(buffer);
			add_mode_buffer(buffer, push_len);
		}
		mode_str_len = 0;
		new_free(&mode_str);
		new_free(&user);
		memset(plus_mode, 0, sizeof(plus_mode));
		push_len = 0;
	}
	flush_mode(chan);
}

/* Queue the batch built so far as a MODE line, and start a new one */
static void push_batch(const char *channel)
{
	char buffer[BIG_BUFFER_SIZE+1];

	if (mode_str && user && mode_line(buffer, sizeof buffer, channel))
	{
		push_len = strlen(buffer);
		add_mode_buffer(buffer, push_len);
	}
	new_free(&mode_str);
	new_free(&user);
	memset(plus_mode, 0, sizeof(plus_mode));
	mode_str_len = push_len = 0;
}

/*
 * Returns 1 when the mode or kick is queued, 0 when it is refused.
 */
int add_mode(ChannelList *chan, char *mode, int plus, char *nick, char *reason, int max_modes)
{
	char buffer[BIG_BUFFER_SIZE+1];
	
	/*
	 * The nick or mask (as long as the server made it) must go out as one
	 * whole argument, on a line the server code sends whole.
	 */
	if (*nick == ':' || strchr(nick, ' ') || (reason && !ban_nick_ok(nick)) ||
	    strlen(chan->channel) + (mode ? strlen(mode) : 0) + strlen(nick) + 8 > MAX_PROTOCOL_SIZE)
	{
		say("Dropped a MODE change or KICK for %s that cannot be sent", chan->channel);
		return 0;
	}
	if (mode_len >= (IRCD_BUFFER_SIZE-100))
	{
		flush_mode(chan);
		push_len = 0;
	}

	if (reason)
	{
		/* fjutjur (FJU-57): drop a KICK that would not fit, as for MODE */
		int n = snprintf(buffer, sizeof buffer, "KICK %s %s :%s\r\n", chan->channel, nick, reason);

		if (n > 0 && (size_t)n < sizeof buffer)
		{
			push_len = strlen(buffer);
			add_mode_buffer(buffer, push_len);
			return 1;
		}
		return 0;
	}
	else
	{
		/* Start a new line when this one would not fit */
		if (mode_str && user && strlen(chan->channel) + strlen(plus_mode) +
		    strlen(mode_str) + strlen(mode) + strlen(user) +
		    strlen(nick) + 9 > MAX_PROTOCOL_SIZE)
			push_batch(chan->channel);
		mode_str_len++;
		/* fjutjur (FJU-57): plus_mode holds 19 signs; NUM_OPMODES can be set higher */
		if (strlen(plus_mode) < sizeof plus_mode - 1)
			strcat(plus_mode, plus ? "+" : "-");
		malloc_strcat(&mode_str, mode);
		m_s3cat(&user, space, nick);
		if (mode_str_len >= max_modes)
			push_batch(chan->channel);
	}
	return 1;
}

BUILT_IN_COMMAND(fuckem)
{
	ChannelList *chan;
	BanList *Bans;
	int server;
	char buffer[BIG_BUFFER_SIZE];
	char c;

	if (!(chan = prepare_command(&server, NULL, NEED_OP)))
		return;

	for (Bans = chan->bans; Bans; Bans = Bans->next)
		add_mode(chan, "b", 0, Bans->ban, NULL, get_int_var(NUM_BANMODES_VAR));
	for (c = 'a'; c <= 'z'; c++)
	{
		sprintf(buffer, "*!*@*%c*", c);
		add_mode(chan, "b", 1, buffer, NULL, get_int_var(NUM_BANMODES_VAR));
	}         
	flush_mode_all(chan);
}

/*
 * Lamer Kick!   Kicks All UnOpped People from Current Channel        
 */
BUILT_IN_COMMAND(LameKick)
{
	ChannelList *chan;
	NickList *tmp;
	char *channel = NULL;
	int old_server = from_server;

	if (args && *args && is_channel(args))
		channel = next_arg(args, &args);	
	if ((chan = prepare_command(&from_server, channel, NEED_OP)))
	{
		int count = 0, total = 0;
		char *targets = NULL;
		const char * const reason = args ? args : empty_string;
		const size_t cmd_len = strlen(chan->channel) + strlen("KICK   :<\002BX\002-LK> ") + strlen(reason);

		for (tmp = next_nicklist(chan, NULL); tmp; tmp = next_nicklist(chan, tmp))
		{
			int level = 0;
			if (tmp->userlist)
				level = ((tmp->userlist->flags | 0xff) & PROT_ALL);
			if (!nick_isop(tmp) && !nick_isvoice(tmp) && ban_nick_ok(tmp->nick) && ((tmp->userlist && !level) || !tmp->userlist))
			{
				m_s3cat(&targets, ",", tmp->nick);
				count++;
				total++;
				if (((get_int_var(NUM_KICKS_VAR)) && 
					(count >= get_int_var(NUM_KICKS_VAR))) || 
					(strlen(targets) + cmd_len) >= (MAX_PROTOCOL_SIZE - (BAN_NICK_MAX + 1)))
				{
					my_send_to_server(from_server, "KICK %s %s :<\002BX\002-LK> %s", chan->channel, targets, reason);
					new_free(&targets);
					count = 0;
				}
			}
		}
		if (targets)
			my_send_to_server(from_server, "KICK %s %s :<\002BX\002-LK> %s", chan->channel, targets, reason);
		new_free(&targets);
		say("Sent the Server all the Lamer Kicks, Sit back and Watch %d kicks!", total);
	}
	from_server = old_server;
}

static void shitlist_erase(ShitList **clientlist)
{
	ShitList *Client, *tmp;
	
	for (Client = *clientlist; Client;)
	{
		new_free(&Client->filter);
		new_free(&Client->reason);
		tmp = Client->next;
		new_free((char **)&Client);
		Client = tmp;
	}
	*clientlist = NULL;
}

static char *screw(char *user)
{
	char *p;
	for (p = user; p && *p;)
	{
		switch(*p)
		{
			case '.':
			case ':':
			case '*':
			case '@':
			case '!':
				p+=1;
				break;
			default:
				*p = '?';
				if (*(p+1) && *(p+2))
					p+=2;
				else
					p++;
		}
	}
	return user;
}

/*
 * A ban mask is made of the nick, user and host the server gave.  They
 * are as long as the server likes and may hold any byte but NUL, CR and
 * LF.  A mask that is cut short is a different mask: cut before its
 * host, it bans the user from every host.  A space ends a MODE argument,
 * a comma, '!' or '@' changes what the mask says, and '*' and '?' widen
 * it.  The user and host must not hold '%' or '\' either: the same mask
 * can become an ignore, and those are wildcards there.  Such a mask is
 * not made; the caller sends no ban, and the user is told.  The bytes
 * refused are BAN_NICK_RESERVED and BAN_USERHOST_RESERVED (misc.h).
 */
int ban_part_ok(const char *part, const char *reserved)
{
	for (; *part; part++)
		if ((unsigned char)*part <= ' ' || strchr(reserved, *part))
			return 0;
	return 1;
}

/*
 * A nick from the server must be one whole nick before it is the target
 * of a KICK or MODE -o, or part of a mask: a comma makes it a list of
 * targets ("KICK #c alice,bob"), and a space or a leading ':' ends the
 * arguments early.  One longer than any server allows is cut in a line.
 */
int ban_nick_ok(const char *nick)
{
	return *nick && *nick != ':' && strlen(nick) <= BAN_NICK_MAX &&
		ban_part_ok(nick, BAN_NICK_RESERVED);
}

/*
 * user@host as it goes into an ignore or a shitlist mask, with the
 * checks of a ban mask.
 */
int ban_userhost_ok(const char *userhost)
{
	char *copy = LOCAL_COPY(userhost), *host;

	if (!(host = strchr(copy, '@')))
		return 0;
	*host++ = 0;
	return *host && ban_part_ok(copy, BAN_USERHOST_RESERVED) &&
		ban_part_ok(host, BAN_USERHOST_RESERVED);
}

/*
 * Returns the mask, or NULL when none can be made.  Callers pass "*" as
 * the nick for a mask that is not about one nick.
 */
char * ban_it(char *nick, char *user, char *host, char *ip)
{
	char *t = user, *t1 = user, *tmp;
	static char banstr[BIG_BUFFER_SIZE/4+1];
	int n;
	
	if (!*host || !ban_part_ok(host, BAN_USERHOST_RESERVED) ||
	    !ban_part_ok(user, BAN_USERHOST_RESERVED) ||
	    (ip && (!*ip || !ban_part_ok(ip, BAN_USERHOST_RESERVED))) ||
	    (strcmp(nick, "*") && !ban_nick_ok(nick)))
	{
		say("The user@host of %s cannot be used in a ban mask; no ban set", nick);
		return NULL;
	}
	while (strlen(t1)>9)
		t1++;
	t1 = clear_server_flags(t1);
	switch (defban) 
	{
		case 7:
			if (ip)
			{
				if (!(tmp = cluster(ip)) || cluster_cut)
					goto too_long;
				n = snprintf(banstr, sizeof banstr, "*!*@%s",
					tmp);
				break;
			}
		case 2: /* Better 	*/
			if (!(tmp = cluster(host)) || cluster_cut)
				goto too_long;
			n = snprintf(banstr, sizeof banstr, "*!*%s@%s", t1, 
				tmp);
			break;
		case 3: /* Host 	*/
			n = snprintf(banstr, sizeof banstr, "*!*@%s", host);
			break;
		case 4: /* Domain	*/
			tmp = strrchr(host, '.');
			if (tmp) {
				n = snprintf(banstr, sizeof banstr, "*!*@*%s",
					tmp);
			} else {
				n = snprintf(banstr, sizeof banstr, "*!*@%s", 
					host);
			}
			break;	
		case 5: /* User		*/
			if (!(tmp = cluster(host)) || cluster_cut)
				goto too_long;
			n = snprintf(banstr, sizeof banstr, "*!%s@%s", t, 
				tmp);
			break;
		case 6: /* Screw 	*/
			n = snprintf(banstr, sizeof banstr, "*!*%s@%s", t1, host);
			if (n > 0 && (size_t)n < sizeof banstr)
				screw(banstr);
			break;
		case 1:	/* Normal 	*/
		default:
			n = snprintf(banstr, sizeof banstr, "%s!*%s@%s", nick, t1,
				host);
			break;
	}
	if (n > 0 && (size_t)n < sizeof banstr)
		return banstr;
too_long:
	say("The user@host of %s is too long for a ban mask; no ban set", nick);
	return NULL;
}

/*
 * "*!*" and cluster(userhost), where userhost is user@host or a host, as
 * a ban mask; NULL, with the user told, when none can be made (see
 * ban_it()).
 */
char *cluster_ban(char *nick, char *userhost)
{
	static char banstr[BIG_BUFFER_SIZE/4+1];
	char *copy = LOCAL_COPY(userhost), *host, *tmp;
	int n;

	if ((host = strchr(copy, '@')))
		*host++ = 0;
	if (!host)
		host = copy;
	else if (!ban_part_ok(copy, BAN_USERHOST_RESERVED))
		host = empty_string;
	if (!*host || !ban_part_ok(host, BAN_USERHOST_RESERVED))
	{
		say("The user@host of %s cannot be used in a ban mask; no ban set", nick);
		return NULL;
	}
	if ((tmp = cluster(userhost)) && !cluster_cut)
	{
		n = snprintf(banstr, sizeof banstr, "*!*%s%s", host == copy ? "@" : "", tmp);
		if (n > 0 && (size_t)n < sizeof banstr)
			return banstr;
	}
	say("The user@host of %s is too long for a ban mask; no ban set", nick);
	return NULL;
}

/*
 * The MODE line that sets mask, taking the op from nick first when deop
 * is set, in line (BAN_LINE_SIZE bytes).  The server code cuts a longer
 * line, and the mask at its end with it: refuse that, and tell the user.
 * With line NULL, only check, quietly.
 */
int ban_line(char *line, const char *channel, const char *nick, int deop, const char *mask)
{
	int n;

	if (deop)
		n = snprintf(line, line ? BAN_LINE_SIZE : 0, "MODE %s -o+b %s %s", channel, nick, mask);
	else
		n = snprintf(line, line ? BAN_LINE_SIZE : 0, "MODE %s +b %s", channel, mask);
	if (n > 0 && n < BAN_LINE_SIZE)
		return 1;
	if (line)
		say("The ban for %s on %s does not fit in a MODE line; no ban set", nick, channel);
	return 0;
}

/*
 * Shitlist nick!*user@host, which ban_it() has just accepted, on channel.
 * The shitlist sets that mask as a ban when the user comes back: it must
 * fit in a MODE line as well.
 */
static void auto_shit(char *channel, char *nick, char *user, char *host)
{
#ifdef WANT_USERLIST
	char line[BAN_LINE_SIZE];
	char *mask = m_sprintf("%s!*%s@%s", nick, user, host);

	if (ban_line(line, channel, nick, 1, mask))
	{
		char *str = m_sprintf("%s %s 3 Auto-Shit", mask, channel);

		add_shit(NULL, str, NULL, NULL);
		new_free(&str);
	}
	new_free(&mask);
#endif
}

/* userhost_unban()
 *
 * userhostbase() callback for /UNBAN <nick>.
 * Expected 'args' are channel and server number.  Uses userhost or cached
 * whowas information to unset all matching bans on the channel.
 */
void userhost_unban(UserhostItem *uhi, char *nick, char *args)
{
	ChannelList *chan;
	BanList *bans;
	WhowasList *whowas;
	NickList *n = NULL;
	char *channel, *ip_str = NULL, *host = NULL;
	int count = 0;
	int server = -1;
	
	channel = next_arg(args, &args);
	if (args && *args)
		server = atoi(args);

	/* Should not happen, indicates a bug in the code that setup this callback. */
	if (!channel || server == -1)
		return;

	set_display_target(channel, LOG_CRAP);

	if (!(chan = lookup_channel(channel, server, 0)) || (!chan->have_op && !chan->hop))
	{
		bitchsay("No longer opped on channel %s", channel);
		reset_display_target();
		return;
	}

	if (uhi && uhi->nick && strcmp(uhi->user, "<UNKNOWN>") && !my_stricmp(uhi->nick, nick))
	{
		host = m_sprintf("%s!%s@%s", uhi->nick, uhi->user, uhi->host); 
		n = find_nicklist_in_channellist(uhi->nick, chan, 0);
	}
	else if ((whowas = check_whowas_nick_buffer(nick, channel)))
	{
		n = whowas->nicklist;
		host = m_sprintf("%s!%s", n->nick, n->host);
		bitchsay("Using WhoWas info for unban of %s", nick);
	}
	else
	{
		bitchsay("No matching nick for the unban of %s on %s", nick, channel);
		reset_display_target();
		return;
	}

	if (n && n->ip)
	{
		char *user = m_strdup(n->host);
		char *p = strchr(user, '@');

		if (p)
			*p = 0;

		ip_str = m_sprintf("%s!%s@%s", n->nick, user, n->ip);
		new_free(&user);
	}

	for (bans = chan->bans; bans; bans = bans->next)
	{
		if (!bans->sent_unban && (wild_match(bans->ban, host) || (ip_str && wild_match(bans->ban, ip_str))) )
		{
			/* A ban refused here stays as it is, to be tried again */
			if (add_mode(chan, "b", 0, bans->ban, NULL, get_int_var(NUM_BANMODES_VAR)))
				bans->sent_unban++;
			count++;
		}			
	}	

	flush_mode_all(chan);
	if (!count)
		bitchsay("No matching bans for %s on %s", host, channel);
	new_free(&host);
	new_free(&ip_str);
	reset_display_target();
}

void userhost_ban(UserhostItem *stuff, char *nick1, char *args)
{
	ChannelList *c = NULL;
	NickList *n = NULL;
	WhowasList *whowas = NULL;
	char *channel, *nick, *user, *host, *mask;
	char line[BAN_LINE_SIZE];
	int fuck, set_ignore, on_chan = 0;
	
	channel = next_arg(args, &args);

	fuck = !my_stricmp("FUCK", args);
	set_ignore = !my_stricmp("BKI", args);
	
	if (!stuff || !stuff->nick || !strcmp(stuff->user, "<UNKNOWN>") || my_stricmp(stuff->nick, nick1))
	{
		if (channel && (whowas = check_whowas_nick_buffer(nick1, channel)) && HAS_USERHOST(whowas->nicklist->host))
		{
			nick = whowas->nicklist->nick;
			user = m_strdup(clear_server_flags(whowas->nicklist->host));
			host = strchr(user, '@');
			*host++ = 0;
			bitchsay("Using WhoWas info for ban of %s ", nick1);
			n = whowas->nicklist;
		}
		else 
		{
			bitchsay("No match for the %s of %s on %s", fuck ? "Fuck":"Ban", nick1, channel);
			return;
		}
	} 
	else
	{
		nick = stuff->nick;
		user = m_strdup(clear_server_flags(stuff->user));
		host = stuff->host;
	}

	if (!(my_stricmp(nick, get_server_nickname(from_server))))
	{
		bitchsay("Try to kick yourself again!!");
		new_free(&user);
		return;
	}

	on_chan = is_on_channel(channel, from_server, nick);
	c = lookup_channel(channel, from_server, 0);
	if (c && !n)
		n = find_nicklist_in_channellist(nick, c, 0);
	if (!(mask = ban_it(nick, user, host, n ? n->ip : NULL)) ||
	    !ban_line(line, channel, nick, on_chan, mask))
	{
		new_free(&user);
		return;
	}
	send_to_server("%s", line);
	if (fuck)
		auto_shit(channel, nick, user, host);
	else if (set_ignore && (mask = ban_it("*", user, host, NULL)))
		ignore_nickname(mask, IGNORE_ALL, 0);
	new_free(&user);
}

BUILT_IN_COMMAND(multkick)
{
	ChannelList *chan;
	char *to, *temp, *reason;
	int server;

	to = next_arg(args, &args);
	if (to && !is_channel(to))
	{
		if (args && *args)
			to[strlen(to)] = ' ';
		temp = to;
		to = NULL;
	}
	else
		temp = args;
		
	if (!(chan = prepare_command(&server, to, NEED_OP)))
		return;

	if (!temp || !*temp)
		return;

	reason = strchr(temp, ':');
	if (reason)
		*reason++ = 0;

	while (temp && *temp)
	{
		const char *nick = next_arg(temp, &temp);
		const char *this_reason = reason && *reason ? reason : 
			get_kick_reason(nick, get_server_nickname(server));

		my_send_to_server(server, "KICK %s %s :\002%s\002", chan->channel,
			nick, this_reason);
	}
}

BUILT_IN_COMMAND(massdeop)
{
	ChannelList *chan;
	NickList *nicks;
	int all = 0, count = 0, isvoice = 0, maxmodes = get_int_var(NUM_OPMODES_VAR);
	int old_server = from_server;
	char *to, *spec = NULL, *rest = NULL;
	char buffer[BIG_BUFFER_SIZE + 1];

	if (command && !my_stricmp(command, "mdvoice"))
		isvoice = 1;
	
	to = next_arg(args, &args);
	if (to && !is_channel(to))
	{
		spec = to;
		to = NULL;
	}

	if (!(chan = prepare_command(&from_server, to, NEED_OP)))
	{
		from_server = old_server;
		return;
	}

	if (!spec && !(spec = next_arg(args, &args)))
		spec = "*!*@*";
	if (*spec == '-')
	{
		rest = spec;
		spec = "*!*@*";
	}
	else
		rest = args;
	if (rest && !my_stricmp(rest, "-all"))
		all = 1;

	for (nicks = next_nicklist(chan, NULL); nicks; nicks = next_nicklist(chan, nicks))
	{
		snprintf(buffer, sizeof buffer, "%s!%s", nicks->nick, nicks->host);
		if ((all || (!isvoice && nick_isop(nicks)) || (isvoice && nick_isvoice(nicks))) &&
		    my_stricmp(nicks->nick, get_server_nickname(from_server)) &&
		    wild_match(spec, buffer))
		{
			add_mode(chan, isvoice? "v":"o", 0, nicks->nick, NULL, maxmodes);
			count++;
		}

	}
	flush_mode_all(chan);
	from_server = old_server;
	if (!count)
		say("No matches for %s of %s on %s", command?command:"massdeop", spec, chan->channel);
}

BUILT_IN_COMMAND(doop)
{
	ChannelList *chan;
	char *to, *temp = NULL;
	int count = 0, maxmodes = get_int_var(NUM_OPMODES_VAR), old_server = from_server;

	/* command is mode char to use - if none given, default to op */
	if (!command)
		command = "o";

	to = next_arg(args, &args);
	if (to && !is_channel(to))
	{
		temp = to;
		to = NULL;
	}

	if (!(chan = prepare_command(&from_server, to, NEED_OP)))
	{
		from_server = old_server;
		return;
	}

	if (!temp)
		temp = next_arg(args, &args);

	while (temp && *temp)
	{
		count++;
		add_mode(chan, command, 1, temp, NULL, maxmodes);
		temp = next_arg(args, &args);
	}
	flush_mode_all(chan);
	from_server = old_server;
}

BUILT_IN_COMMAND(dodeop)
{
	ChannelList *chan;
	char *to, *temp = NULL;
	int count = 0, maxmodes = get_int_var(NUM_OPMODES_VAR), server;

	/* command is mode char to use - if none given, default to deop */
	if (!command)
		command = "o";
	
	to = next_arg(args, &args);
	if (to && !is_channel(to))
	{
		temp = to;
		to = NULL;
	}

	if (!(chan = prepare_command(&server, to, NEED_OP)))
		return;

	if (!temp)
		temp = next_arg(args, &args);

	while (temp && *temp)
	{
		count++;
		add_mode(chan, command, 0, temp, NULL, maxmodes);
		temp = next_arg(args, &args);
	}
	flush_mode_all(chan);
}

BUILT_IN_COMMAND(massop)
{
	ChannelList *chan;
	NickList *nicks;
	char *to, *spec = NULL;
	int count = 0, massvoice = 0, maxmodes = get_int_var(NUM_OPMODES_VAR), server;
	char buffer[BIG_BUFFER_SIZE + 1];
	
	if (command)
		massvoice = 1;

	to = next_arg(args, &args);
	if (to && !is_channel(to) )
	{
		spec = to;
		to = NULL;
	}

	if (!(chan = prepare_command(&server, to, NEED_OP)))
		return;

	if (!spec && !(spec = next_arg(args, &args)))
		spec = "*!*@*";
	if (*spec == '-')
		spec = "*!*@*";

	for (nicks = next_nicklist(chan, NULL); nicks; nicks = next_nicklist(chan, nicks))
	{
		snprintf(buffer, sizeof buffer, "%s!%s", nicks->nick, nicks->host);
		if ((my_stricmp(nicks->nick, get_server_nickname(from_server)) && wild_match(spec, buffer)))
		{
			if (!(nick_isop(nicks) || (massvoice && nick_isvoice(nicks))))
			{
				add_mode(chan, massvoice?"v":"o", 1, nicks->nick, NULL, maxmodes);
				count++;
			}
		}
	}
	flush_mode_all(chan);
	if (!count)
		say("No matches for %s of %s on %s", command? command : "massop", spec, chan->channel);
}

BUILT_IN_COMMAND(masskick)
{
	ChannelList *chan;
	NickList *nicks;
	ShitList *masskick_list = NULL, *new;
	char *to, *spec = NULL, *rest, *buffer = NULL, *q;
	int all = 0, ops = 0, server;
	
	to = next_arg(args, &args);
	if (to && !is_channel(to))
	{
		spec = to;
		to = NULL;
	}

	if (!(chan = prepare_command(&server, to, NEED_OP)))
		return;

	if (spec && strbegins(spec, "-all"))
	{
		all = 1;
		spec = next_arg(args, &args);
	}
	if (spec && strbegins(spec, "-ops"))
	{
		ops = 1;
		spec = next_arg(args, &args);
	}
	if (!spec)
		return;
	rest = args;
	if (rest && !*rest)
		rest = NULL;

	for (nicks = next_nicklist(chan, NULL); nicks; nicks = next_nicklist(chan, nicks))
	{
		int doit = 0;
		q = clear_server_flags(nicks->host);
		malloc_sprintf(&buffer, "%s!*%s", nicks->nick, q);		
		if (all)
			doit = 1;
		else if (ops && nick_isop(nicks))
			doit = 1;
		else if (!nick_isop(nicks))
			doit = 1;
		else if (get_cset_int_var(chan->csets, KICK_OPS_CSET))
			doit = 1;
		if (doit && !isme(nicks->nick) && ban_nick_ok(nicks->nick) && (wild_match(spec, buffer) || wild_match(nicks->nick, spec)))
		{
			new = (ShitList *)new_malloc(sizeof(ShitList));
			malloc_sprintf(&new->filter, "%s", nicks->nick);
			add_to_list((List **)&masskick_list, (List *)new);
		}
		new_free(&buffer);
	}

	if (masskick_list)
	{
		int num = 0;
		char *targets = NULL;
		const char * const reason = rest ? rest : "MassKick";
		const size_t cmd_len = strlen(chan->channel) + strlen("KICK   :\002\002") + strlen(reason);

		bitchsay("Performing (%s) Mass Kick on %s", all ? "opz/non-opz" : ops ? "ops":"non-opz", chan->channel);

		for (new = masskick_list; new; new = new->next)
		{
			m_s3cat(&targets, ",", new->filter);
			num++;
			if ((get_int_var(NUM_KICKS_VAR) && (num == get_int_var(NUM_KICKS_VAR))) || 
			    (strlen(targets) + cmd_len) >= (MAX_PROTOCOL_SIZE - (BAN_NICK_MAX + 1)))
			{
				num = 0;
				my_send_to_server(server, "KICK %s %s :\002%s\002", chan->channel, targets, reason);
				new_free(&targets);
			}
		}
		if (targets)
			my_send_to_server(server, "KICK %s %s :\002%s\002", chan->channel, targets, reason);
		new_free(&targets);
		shitlist_erase(&masskick_list);
	}
	else
		bitchsay("No matches for mass kick of %s on %s", spec, chan->channel);
}

BUILT_IN_COMMAND(mknu)
{
	ChannelList *chan;
	NickList *nicks;
	char *to = NULL, *rest;
	int count = 0, kickops, server;
	
	if (args && (is_channel(args) || strbegins(args, "* ") || !strcmp(args, "*")))
		to = next_arg(args, &args);
	
	if (!(chan = prepare_command(&server, to, NEED_OP)))
		return;

	rest = args;
	if (rest && !*rest)
		rest = NULL;

	kickops = get_cset_int_var(chan->csets, KICK_OPS_CSET);
	for (nicks = next_nicklist(chan, NULL); nicks; nicks = next_nicklist(chan, nicks))
	{
		if (nicks->userlist || (nick_isop(nicks) && !kickops) || isme(nicks->nick) || !ban_nick_ok(nicks->nick))
			continue;
		count++;
		my_send_to_server(server, "KICK %s %s :(non-users) \002%s\002", 
			chan->channel, nicks->nick, rest ? rest : 
			get_kick_reason(nicks->nick, get_server_nickname(server)));
	}
	if (!count)
		say("No matches for masskick of non-users on %s", chan->channel);
}

BUILT_IN_COMMAND(masskickban)
{
	ChannelList *chan;
	NickList *nicks;
	char *to, *rest, *spec = NULL;
	int all = 0, count = 0, server;
	char buffer[BIG_BUFFER_SIZE + 1], tempbuf[BIG_BUFFER_SIZE + 1];
	
	to = next_arg(args, &args);
	if (to && !is_channel(to))
	{
		spec = to;
		to = NULL;
	}

	if (!(chan = prepare_command(&server, to, NEED_OP)))
		return;

	if (!spec && !(spec = next_arg(args, &args)))
		return;
	if (args && strbegins(args, "-all"))
	{
		all = 1;
		next_arg(args, &args);
	}
	rest = args;
	if (rest && !*rest)
		rest = NULL;

	if (!strchr(spec, '!'))
	{
		strcpy(tempbuf, "*!");
		if (!strchr(spec, '@'))
			strcat(tempbuf, "*@");
		strcat(tempbuf, spec);
	}
	else
		strcpy(tempbuf, spec);

	my_send_to_server(server, "MODE %s +b %s", chan->channel, tempbuf);
	for (nicks = next_nicklist(chan, NULL); nicks; nicks = next_nicklist(chan, nicks))
	{
		*buffer = '\0';
		strmopencat(buffer, IRCD_BUFFER_SIZE, nicks->nick, "!", nicks->host, NULL);
		if ((all || !nick_isop(nicks) || get_cset_int_var(chan->csets, KICK_OPS_CSET)) &&
		   !isme(nicks->nick) && ban_nick_ok(nicks->nick) && wild_match(tempbuf, buffer))
		{
			count++;
			my_send_to_server(server, "KICK %s %s :(%s) \002%s\002", chan->channel, 
				nicks->nick, spec, rest ? rest : 
				get_kick_reason(nicks->nick, get_server_nickname(server)));
		}
	}
	if (!count)
		say("No matches for masskickban of %s on %s", spec, chan->channel);
}

BUILT_IN_COMMAND(massban)
{
	ChannelList *chan;
	NickList *nicks;
	ShitList *massban_list = NULL, *tmp;
	char *to, *rest, *spec = NULL, *buffer = NULL;
	int all = 0, maxmodes = get_int_var(NUM_BANMODES_VAR), server;

	to = next_arg(args, &args);
	if (to && !is_channel(to))
	{
		spec = to;
		to = NULL;
	}

	if (!(chan = prepare_command(&server, to, NEED_OP)))
		return;

	if (!spec && !(spec = next_arg(args, &args)))
		spec = "*!*@*";
	if (*spec == '-')
	{
		rest = spec;
		spec = "*!*@*";
	}
	else
		rest = args;
	if (rest && !my_stricmp(rest, "-all"))
		all = 1;

	for (nicks = next_nicklist(chan, NULL); nicks; nicks = next_nicklist(chan, nicks))
	{
		malloc_sprintf(&buffer, "%s!%s", nicks->nick, nicks->host);
		if ((all || !nick_isop(nicks) || get_cset_int_var(chan->csets, KICK_OPS_CSET)) &&
		    !isme(nicks->nick) && wild_match(spec, buffer) && HAS_USERHOST(nicks->host))
		{
			char *temp = LOCAL_COPY(nicks->host), *q = clear_server_flags(temp), *p = strchr(temp, '@');
			ShitList *new;

			*p++ = 0;
			/* The checks of ban_it(), for this mask of its own */
			if (!*p || !ban_part_ok(q, BAN_USERHOST_RESERVED) ||
			    !ban_part_ok(p, BAN_USERHOST_RESERVED))
				say("The user@host of %s cannot be used in a ban mask; no ban set", nicks->nick);
			else if (!(p = cluster(p)) || cluster_cut ||
				 strlen(chan->channel) + strlen(q) + strlen(p) + 14 > MAX_PROTOCOL_SIZE)
				say("The user@host of %s is too long for a ban mask; no ban set", nicks->nick);
			else
			{
				new = (ShitList *)new_malloc(sizeof(ShitList));
				malloc_sprintf(&new->filter, "*!*%s@%s", q, p);
				add_to_list((List **)&massban_list, (List *)new);
			}
		}
		new_free(&buffer);
	}
	if (massban_list)
	{
		char modestr[100];
		int i = 0;
		
		bitchsay("Performing Mass Bans on %s", chan->channel);
		for (tmp = massban_list; tmp; tmp = tmp->next)
		{
			/*
			 * Send what there is first when this mask would not
			 * fit in the line: the server code cuts a longer one.
			 */
			if (buffer && strlen(chan->channel) + i + strlen(buffer) +
			    strlen(tmp->filter) + 10 > MAX_PROTOCOL_SIZE)
			{
				modestr[i] = '\0';
				my_send_to_server(server, "MODE %s +%s %s", chan->channel, modestr, buffer);
				i = 0;
				new_free(&buffer);
			}
			m_s3cat(&buffer, space, tmp->filter);
			modestr[i] = 'b';
			i++;
			if (i >= maxmodes)
			{
				modestr[i] = '\0';
				my_send_to_server(server, "MODE %s +%s %s", chan->channel, modestr, buffer);
				i = 0;
				new_free(&buffer);
			}
		}
		modestr[i] = '\0';
		if (buffer && *buffer)
		{
			my_send_to_server(server, "MODE %s +%s %s", chan->channel, modestr, buffer);
			new_free(&buffer);
		}
		shitlist_erase(&massban_list);
	} else
		say("No matches for massban of %s on %s", spec, chan->channel);
}

BUILT_IN_COMMAND(unban)
{
	ChannelList *chan;
	BanList *bans;
	char *to, *spec = NULL;
	int count = 0, server;
	
	to = new_next_arg(args, &args);
	if (to && !is_channel(to))
	{
		spec = to;
		to = NULL;
	}

	if (!(chan = prepare_command(&server, to, NEED_OP)))
		return;

	set_display_target(chan->channel, LOG_CRAP);
	if (!spec && !(spec = next_arg(args, &args)))
		spec = "*";
	if (spec && *spec == '#')
		count = atoi(spec + 1);
	else if (!strchr(spec, '*'))
	{
		userhostbase(spec, userhost_unban, 1, "%s %d", chan->channel, server);
		reset_display_target();
		return;
	}

	/*
	 * The bans are as long as the server made them.  add_mode() drops
	 * a MODE line that would be cut; a cut mask is a different one.
	 */
	if (count)
	{
		int tmp = 1;
		for (bans = chan->bans; bans; bans = bans->next)
		{
			if (tmp == count)
			{
				if (bans->sent_unban == 0)
				{
					if (add_mode(chan, "b", 0, bans->ban, NULL, 1))
						bans->sent_unban++;
					tmp = 0;
					break;
				}
			} else
				tmp++;
		}
		if (tmp != 0)
			count = 0;
	} 
	else 
	{
		for (bans = chan->bans; bans; bans = bans->next)
		{
			if (wild_match(bans->ban, spec) || wild_match(spec, bans->ban))
			{
				if (bans->sent_unban == 0)
				{
					if (add_mode(chan, "b", 0, bans->ban, NULL, get_int_var(NUM_BANMODES_VAR)))
						bans->sent_unban++;
					count++;
				}
			}
		}
	}
	flush_mode_all(chan);
	if (!count)
		bitchsay("No ban matching %s found", spec);
	reset_display_target();
}

BUILT_IN_COMMAND(dokick)
{
	ChannelList *chan;
	char *to, *reason, *spec = NULL;
	int server;

	to = next_arg(args, &args);
	if (to && !is_channel(to))
	{
		spec = to;
		to = NULL;
	}

	if (!(chan = prepare_command(&server, (to && !strcmp(to, "*"))? NULL : to, NEED_OP)))
		return;

	if (!spec && !(spec = next_arg(args, &args)))
		return;
	if (args && *args)
		reason = args;
	else
		reason = get_kick_reason(spec, get_server_nickname(server));

	set_display_target(chan->channel, LOG_KICK);
	my_send_to_server(server, "KICK %s %s :%s", chan->channel, spec, reason);
	reset_display_target();
}

BUILT_IN_COMMAND(kickban)
{
	ChannelList *chan;
	NickList *nicks;
	char *to, *tspec, *tnick, *rest, *spec = NULL;
	int count = 0, kick_first = 0, set_ignore = 0, server;
	int time = -1;
	
	to = next_arg(args, &args);
	if (to && !is_channel(to))
	{
		spec = to;
		to = NULL;
	}

	if (!(chan = prepare_command(&server, to, NEED_OP)))
		return;

	set_display_target(chan->channel, LOG_KICK);
	if (command)
	{
		if (strstr(command, "KB"))
			kick_first = 1;
		set_ignore = (command[strlen(command)-1] == 'I');
	}
	if (!spec && !(spec = new_next_arg(args, &args)))
	{
		reset_display_target();
		return;
	}

	if (command && (!my_stricmp(command, "TBK") || !my_stricmp(command, "TKB")))
	{
		char *string_time = next_arg(args, &args);
		if (string_time)
			time = atoi(string_time);
		if (time < 0)
			time = get_cset_int_var(chan->csets, BANTIME_CSET);
		rest = args;
		if (!rest || !*rest)
			rest = m_sprintf("Timed kickban for %s", convert_time(time));
	}
	else
	{
		rest = args;
		if (rest && !*rest)
			rest = NULL;
	}
	tspec = LOCAL_COPY(spec);
	while ((tnick = next_in_comma_list(tspec, &tspec)))
	{
		int exact;
		if (!tnick || !*tnick) break;
		exact = strchr(tnick, '*') ? 0 : 1;
		for (nicks = next_nicklist(chan, NULL); nicks; nicks = next_nicklist(chan, nicks))
		{
			char *p, *user, *host, *mask, *reason;
			char line[BAN_LINE_SIZE];
			if (isme(nicks->nick))
				continue;
			if (exact && my_stricmp(nicks->nick, tnick))
				continue;
			else if (!exact && !wild_match(tnick, nicks->nick))
				continue;
			if (!HAS_USERHOST(nicks->host))
				continue;
			p = LOCAL_COPY(nicks->host);
			user = clear_server_flags(p);
			host = strchr(user, '@');
			*host++ = 0;
			/*
			 * Sent as separate lines: the server code cuts one
			 * longer than the protocol allows, and with a long
			 * kick reason that cut fell in the ban mask.  Without
			 * a usable mask the kick still goes, but only to a
			 * nick that is one whole nick.
			 */
			count++;
			if (!ban_nick_ok(nicks->nick))
			{
				say("The nick %s cannot be used in a KICK; not kicked or banned", nicks->nick);
				continue;
			}
			if ((mask = ban_it(nicks->nick, user, host, nicks->ip)) &&
			    !ban_line(line, chan->channel, nicks->nick, !kick_first, mask))
				mask = NULL;
			reason = rest ? rest : get_kick_reason(nicks->nick, get_server_nickname(server));
			if (kick_first)
				my_send_to_server(server, "KICK %s %s :%s", chan->channel, nicks->nick, reason);
			if (mask)
				my_send_to_server(server, "%s", line);
			if (!kick_first)
				my_send_to_server(server, "KICK %s %s :%s", chan->channel, nicks->nick, reason);
			if (!mask)
				continue;
			if (time >= 0)
				add_timer(0, empty_string, time * 1000.0, 1, timer_unban, 
					m_sprintf("%d %s %s", from_server, chan->channel, mask),
					NULL, -1, "timed-unban");
			else if (command && !my_stricmp(command, "FUCK"))
				auto_shit(chan->channel, nicks->nick, user, host);
			else if (set_ignore && (mask = ban_it("*", user, host, NULL)))
				ignore_nickname(mask, IGNORE_ALL, 0);
		}
	}
	if (!count && !isme(spec))
		userhostbase(spec, userhost_ban, 1, "%s %s", chan->channel, command ? (!strcmp(command, "FUCK") ? "FUCK": set_ignore ? "BKI":empty_string):empty_string);
	reset_display_target();
}

BUILT_IN_COMMAND(ban)
{
	ChannelList *chan;
	NickList *nicks;
	char *to, *rest, *spec = NULL;
	int found = 0, server;
	
	to = next_arg(args, &args);
	if (to && !is_channel(to))
	{
		spec = to;
		to = NULL;
	}

	if (!(chan = prepare_command(&server, to, NEED_OP)))
		return;

	if (!spec && !(spec = new_next_arg(args, &args)))
		return;
	rest = args;
	if (rest && !*rest)
		rest = NULL;

	for (nicks = next_nicklist(chan, NULL); nicks; nicks = next_nicklist(chan, nicks))
	{
		if (!my_stricmp(spec, nicks->nick) && HAS_USERHOST(nicks->host))
		{
			char *t = LOCAL_COPY(nicks->host), *user = clear_server_flags(t), *host = strchr(user, '@');
			char line[BAN_LINE_SIZE], *mask;

			*host++ = 0;
			if ((mask = ban_it(nicks->nick, user, host, nicks->ip)) &&
			    ban_line(line, chan->channel, nicks->nick, 1, mask))
				my_send_to_server(server, "%s", line);
			found++;
		}
	}
	if (!found)
	{
		if (strchr(spec, '!') && strchr(spec, '@'))
			my_send_to_server(server, "MODE %s +b %s", chan->channel, spec);
		else
			userhostbase(spec, userhost_ban, 1, "%s", chan->channel);
	}
}

BUILT_IN_COMMAND(banstat)
{
	ChannelList *chan;
	BanList *tmpc;
	char *tmp, *channel = NULL, *check = NULL;
	int count = 1, server;
	
	if ((tmp = next_arg(args, &args)))
	{
		if (is_channel(tmp))
			malloc_strcpy(&channel, tmp);
		else
			malloc_strcpy(&check, tmp);
		if (channel && (tmp = next_arg(args, &args)))
			malloc_strcpy(&check, tmp);
	}

	if ((chan = prepare_command(&server, channel, NO_OP)))
	{
		if (!chan->bans && !chan->exemptbans)
		{
			bitchsay("No bans on %s", chan->channel);
			return;
		}
		if (chan->bans)
		{
			if ((do_hook(BANS_HEADER_LIST, "%s %s %s %s %s", "#", "Channel", "Ban", "SetBy", "Seconds")))
				put_it("%s", convert_output_format(fget_string_var(FORMAT_BANS_HEADER_FSET), NULL));
			for (tmpc = chan->bans; tmpc; tmpc = tmpc->next, count++)
			{
				if (check && (!wild_match(check, tmpc->ban) || !wild_match(tmpc->ban, check)))
					continue;
				if (do_hook(BANS_LIST, "%d %s %s %s %lu", count, chan->channel, tmpc->ban, tmpc->setby?tmpc->setby:get_server_name(from_server), (unsigned long)tmpc->time))
					put_it("%s", convert_output_format(fget_string_var(FORMAT_BANS_FSET), "%d %s %s %s %l", count, chan->channel, tmpc->ban, tmpc->setby?tmpc->setby:get_server_name(from_server), (unsigned long)tmpc->time));
			}
			if (do_hook(BANS_FOOTER_LIST, "%d %s", count, chan->channel))
				put_it("%s", convert_output_format(fget_string_var(FORMAT_BANS_FOOTER_FSET), "%d %s", count, chan->channel));
		}
		if (chan->exemptbans)
		{
			count = 1;
			if ((do_hook(EBANS_HEADER_LIST, "%s %s %s %s %s", "#", "Channel", "ExBan", "SetBy", "Seconds")))
				put_it("%s", convert_output_format(fget_string_var(FORMAT_EBANS_HEADER_FSET), NULL));
			for (tmpc = chan->exemptbans; tmpc; tmpc = tmpc->next, count++)
			{
				if (check && (!wild_match(check, tmpc->ban) || !wild_match(tmpc->ban, check)))
					continue;
				if (do_hook(EBANS_LIST, "%d %s %s %s %lu", count, chan->channel, tmpc->ban, tmpc->setby?tmpc->setby:get_server_name(from_server), (unsigned long)tmpc->time))
					put_it("%s", convert_output_format(fget_string_var(FORMAT_EBANS_FSET), "%d %s %s %s %l", count, chan->channel, tmpc->ban, tmpc->setby?tmpc->setby:get_server_name(from_server), (unsigned long)tmpc->time));
			}
			if (do_hook(EBANS_FOOTER_LIST, "%d %s", count, chan->channel))
				put_it("%s", convert_output_format(fget_string_var(FORMAT_EBANS_FOOTER_FSET), "%d %s", count, chan->channel));
		}
		new_free(&check);
		new_free(&channel);
	} 
	else if (channel)
		send_to_server("MODE %s b", channel);
}

void remove_bans(char *stuff, char *line)
{
	ChannelList *chan;
	BanList *tmpc, *next;
	int count = 1, server;
	
	if (stuff && (chan = prepare_command(&server, stuff, NEED_OP)))
	{
		int done = 0;	
		if (!chan->bans)
		{
			bitchsay("No bans on %s", stuff);
			return;
		}

		/*
		 * As in unban: add_mode() sends no cut mask.  Only a ban it
		 * takes is marked sent, and so removed from the list below;
		 * one it refuses stays, as it does on the server.
		 */
		for (tmpc = chan->bans; tmpc; tmpc = tmpc->next, count++)
			if (!tmpc->sent_unban && (matchmcommand(line, count)))
			{
				if (add_mode(chan, "b", 0, tmpc->ban, NULL, get_int_var(NUM_BANMODES_VAR)))
					tmpc->sent_unban++;
				done++;
			}
		flush_mode_all(chan);
		if (!done)
		{
			for (tmpc = chan->exemptbans; tmpc; tmpc = tmpc->next, count++)
				if (!tmpc->sent_unban && (matchmcommand(line, count)))
				{
					if (add_mode(chan, "e", 0, tmpc->ban, NULL, get_int_var(NUM_BANMODES_VAR)))
						tmpc->sent_unban++;
					done++;
				}
			flush_mode_all(chan);
		}
		for (tmpc = chan->bans; tmpc; tmpc = next)
		{
			next = tmpc->next;
			if (tmpc->sent_unban)
			{
				if ((tmpc = (BanList *)remove_from_list((List**)&chan->bans, tmpc->ban)))
				{
					new_free(&tmpc->ban);
					new_free(&tmpc->setby);
					new_free((char **)&tmpc);
					tmpc = NULL;
				}
			}
		}
		for (tmpc = chan->exemptbans; tmpc; tmpc = next)
		{
			next = tmpc->next;
			if (tmpc->sent_unban)
			{
				if ((tmpc = (BanList *)remove_from_list((List**)&chan->exemptbans, tmpc->ban)))
				{
					new_free(&tmpc->ban);
					new_free(&tmpc->setby);
					new_free((char **)&tmpc);
					tmpc = NULL;
				}
			}
		}
	}	
}

BUILT_IN_COMMAND(tban)
{
	ChannelList *chan;
	BanList *tmpc;
	int count = 1, server;
	
	if ((chan = prepare_command(&server, NULL, NEED_OP)))
	{
		if (!chan->bans)
		{
			bitchsay("No bans on %s", chan->channel);
			return;
		}
		if ((do_hook(BANS_HEADER_LIST, "%s %s %s %s %s", "#", "Channel", "Ban", "SetBy", "Seconds")))
			put_it("%s", convert_output_format(fget_string_var(FORMAT_BANS_HEADER_FSET), NULL));
		for (tmpc = chan->bans; tmpc; tmpc = tmpc->next, count++)
			if (do_hook(BANS_LIST, "%d %s %s %s %lu", count, chan->channel, tmpc->ban, tmpc->setby?tmpc->setby:get_server_name(from_server), (unsigned long)tmpc->time))
				put_it("%s", convert_output_format(fget_string_var(FORMAT_BANS_FSET), "%d %s %s %s %l", count, chan->channel, tmpc->ban, tmpc->setby?tmpc->setby:get_server_name(from_server), (unsigned long)tmpc->time));
		for (tmpc = chan->exemptbans; tmpc; tmpc = tmpc->next, count++)
			if (do_hook(BANS_LIST, "%d %s %s %s %lu", count, chan->channel, tmpc->ban, tmpc->setby?tmpc->setby:get_server_name(from_server), (unsigned long)tmpc->time))
				put_it("%s", convert_output_format(fget_string_var(FORMAT_BANS_FSET), "%d %s %s %s %l", count, chan->channel, tmpc->ban, tmpc->setby?tmpc->setby:get_server_name(from_server), (unsigned long)tmpc->time));
		add_wait_prompt("Which ban to delete (-2, 2-5, ...) ? ", remove_bans, chan->channel, WAIT_PROMPT_LINE, 1);
	} 
}

static const char *bantypes[] = { "*Unknown*", "\002N\002ormal", 
	"\002B\002etter", "\002H\002ost", "\002D\002omain", 
	"\002U\002ser", "\002S\002crew", "\002I\002P" };

static void set_default_bantype(char value, char *helparg)
{
	switch(toupper(value))
	{
		case 'B':
			defban = 2;
			break;
		case 'H':
			defban = 3;
			break;
		case 'D':
			defban = 4;
			break;
		case 'I':
			defban = 7;
			break;
		case 'S':
			defban = 6;
			break;
		case 'U':
			defban = 5;
			break;
		case 'N':
			defban = 1;
			break;
		default :
			return;
	}
	bitchsay("BanType set to %s", 
		bantypes[defban >= 1 && defban <= 7 ? defban : 0]);
}

BUILT_IN_COMMAND(bantype)
{
	if (args && *args)
		set_default_bantype(*args, helparg);
	else
		bitchsay("Current BanType is %s", 
			bantypes[defban >= 1 && defban <= 7 ? defban : 0]);
}
