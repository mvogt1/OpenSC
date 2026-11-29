/*
 * reader-pcsc-proxy.c: PC/SC proxy plugin of the PC/SC reader driver
 *
 * Copyright (C) 2026 Martin Vogt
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
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#ifdef ENABLE_PCSC /* empty file without pcsc */

#include "internal.h"
#include "reader-pcsc-ops.h"

/*
 * The proxy plugin answers SCardGetStatusChange() polls and repeated
 * SCardStatus() calls itself and forwards every other call to the native
 * plugin.
 *
 * A monitor thread waits in SCardGetStatusChange(INFINITE) on its own
 * context for changes of all readers and keeps a copy of their states.
 * A poll (timeout 0) is answered from this copy like PC/SC would do it.
 *
 * SCardStatus() goes to PC/SC once per card handle, its result is kept and
 * returned again as long as the monitor has seen no change of any reader
 * since then. The result is dropped when the handle is connected,
 * reconnected or disconnected and when a transmit on it fails. A card reset
 * by another application changes no reader state, it is noticed by the next
 * call on the card (SCARD_W_RESET_CARD).
 *
 * Every call the copy cannot answer goes to PC/SC. Like the native plugin,
 * the proxy is shared by all contexts of the process.
 */

static int proxy_init(sc_context_t *ctx, const char *provider_library);
static void proxy_finish(sc_context_t *ctx);

/* the PC/SC functions are set by proxy_init() */
struct pcsc_ops pcsc_proxy_ops = {
		.name = "proxy",
		.init = proxy_init,
		.finish = proxy_finish,
};

/* the monitor needs a thread and the PnP notification of PC/SC, older
 * macOS has none */
#if defined(HAVE_PTHREAD) && !defined(_WIN32) && !defined(__APPLE__)

#include <errno.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define MONITOR_MAX_READERS 16
#define MONITOR_NAME_LEN    256
#define MONITOR_MAX_CARDS   16
#define MONITOR_PNP_READER  "\\\\?PnP?\\Notification"

struct monitor_entry {
	char name[MONITOR_NAME_LEN];
	DWORD state;
	DWORD cbAtr;
	unsigned char rgbAtr[MAX_ATR_SIZE];
};

/* result of the last successful SCardStatus() of a card handle */
struct monitor_card {
	SCARDHANDLE hCard;
	int used;
	unsigned long generation; /* of the copy at the time of the call */
	DWORD readers_len;
	DWORD state;
	DWORD protocol;
	DWORD cbAtr;
	unsigned char rgbAtr[MAX_ATR_SIZE];
};

/* the plugin calls the native plugin */
static const struct pcsc_ops *lower = &pcsc_native_ops;

/* everything below is protected by lock */
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
/* signalled when the monitor thread exits and when a stop is done */
static pthread_cond_t cond = PTHREAD_COND_INITIALIZER;
static unsigned int refs;
/* context of the latest init() for logging, NULL if it was released */
static sc_context_t *log_ctx;

static struct {
	int started; /* the thread was started since the plugin was loaded */
	int running; /* the thread runs and has not exited */
	int stop;
	int stopping; /* proxy_finish() waits for the thread */
	int stuck;    /* a thread did not stop, it may still run in the library */
	pid_t pid;    /* of the process that started the thread */
	pthread_t thread;
	int has_ctx; /* ctx is established */
	SCARDCONTEXT ctx;

	int valid; /* the copy is the current PC/SC state */
	size_t count;
	struct monitor_entry entry[MONITOR_MAX_READERS];
	DWORD pnp_state;
	unsigned long generation; /* counts the changes the thread has seen */
	struct monitor_card card[MONITOR_MAX_CARDS];
} mon;

/* used by the thread only */
static size_t nwatch; /* readers in watch[], without PnP */
static char watch_name[MONITOR_MAX_READERS][MONITOR_NAME_LEN];
static SCARD_READERSTATE watch[MONITOR_MAX_READERS + 1];

/* log with the lock held: log_ctx stays valid while it is held */
#define PROXY_LOG(...) \
	do { \
		if (log_ctx != NULL) \
			sc_log(log_ctx, "pcsc proxy: " __VA_ARGS__); \
	} while (0)

static void
monitor_sleep_ms(long ms)
{
	struct timespec ts = {0, ms * 1000 * 1000};

	nanosleep(&ts, NULL);
}

/* the monitor serves this process: not a forked child of the one that
 * started the thread. Called with the lock held. */
static int
monitor_usable(void)
{
	return mon.running && mon.pid == getpid();
}

/* thread: watch the readers PC/SC lists now */
static void
monitor_list_readers(void)
{
	char buf[MONITOR_MAX_READERS * MONITOR_NAME_LEN + 1];
	DWORD len = sizeof buf, pnp_state;
	size_t n = 0;
	const char *p;
	LONG rv;

	/* the PnP entry follows the readers, it is unset before the first call */
	pnp_state = watch[nwatch].szReader ? watch[nwatch].dwCurrentState : SCARD_STATE_UNAWARE;

	rv = lower->SCardListReaders(mon.ctx, NULL, buf, &len);
	if (rv != SCARD_S_SUCCESS)
		len = 0; /* no readers (yet) */

	for (p = buf; len > 1 && p < buf + len && *p != '\0' && n < MONITOR_MAX_READERS;
			p += strlen(p) + 1) {
		if (strlen(p) >= MONITOR_NAME_LEN)
			continue;
		strcpy(watch_name[n], p);
		/* unaware: the next wait returns at once with the current state */
		watch[n].szReader = watch_name[n];
		watch[n].dwCurrentState = SCARD_STATE_UNAWARE;
		watch[n].dwEventState = SCARD_STATE_UNAWARE;
		n++;
	}
	watch[n].szReader = MONITOR_PNP_READER;
	watch[n].dwCurrentState = pnp_state;
	watch[n].dwEventState = SCARD_STATE_UNAWARE;
	nwatch = n;

	/* the copy is not valid until the next wait has returned */
	pthread_mutex_lock(&lock);
	mon.valid = 0;
	mon.generation++;
	PROXY_LOG("watching %zu reader%s", n, n == 1 ? "" : "s");
	pthread_mutex_unlock(&lock);
}

static void *
monitor_thread(void *arg)
{
	SCARDCONTEXT hctx;
	int idle = 0;
	LONG rv;

	(void)arg;

	/* the process has already established a context, see
	 * proxy_SCardEstablishContext() */
	rv = lower->SCardEstablishContext(SCARD_SCOPE_USER, NULL, NULL, &hctx);
	pthread_mutex_lock(&lock);
	if (rv != SCARD_S_SUCCESS) {
		PROXY_LOG("SCardEstablishContext failed: 0x%08lx", (unsigned long)rv);
		pthread_mutex_unlock(&lock);
		goto out;
	}
	mon.ctx = hctx;
	mon.has_ctx = 1;
	if (mon.stop) {
		pthread_mutex_unlock(&lock);
		goto out;
	}
	PROXY_LOG("monitor started");
	pthread_mutex_unlock(&lock);

	monitor_list_readers();

	for (;;) {
		int rebuild = 0, changed = 0;
		size_t i;

		pthread_mutex_lock(&lock);
		if (mon.stop) {
			pthread_mutex_unlock(&lock);
			break;
		}
		pthread_mutex_unlock(&lock);

		rv = lower->SCardGetStatusChange(hctx, INFINITE, watch, (DWORD)(nwatch + 1));
		if (rv == (LONG)SCARD_E_TIMEOUT)
			continue;
		if (rv == (LONG)SCARD_E_UNKNOWN_READER) {
			/* a reader went away between listing and waiting */
			if (++idle >= 3)
				monitor_sleep_ms(100);
			monitor_list_readers();
			continue;
		}
		if (rv != SCARD_S_SUCCESS) {
			pthread_mutex_lock(&lock);
			if (rv != (LONG)SCARD_E_CANCELLED)
				PROXY_LOG("SCardGetStatusChange failed: 0x%08lx", (unsigned long)rv);
			pthread_mutex_unlock(&lock);
			break;
		}

		for (i = 0; i <= nwatch; i++) {
			SCARD_READERSTATE *rs = &watch[i];
			DWORD state = rs->dwEventState & ~SCARD_STATE_CHANGED;

			if (state != (rs->dwCurrentState & ~SCARD_STATE_CHANGED))
				changed = 1;
			if (i == nwatch) {
				if (rs->dwEventState & SCARD_STATE_CHANGED)
					rebuild = 1;
			} else if (state & (SCARD_STATE_UNKNOWN | SCARD_STATE_IGNORE)) {
				rebuild = 1;
			}
			rs->dwCurrentState = state;
		}

		pthread_mutex_lock(&lock);
		mon.count = nwatch;
		for (i = 0; i < nwatch; i++) {
			struct monitor_entry *e = &mon.entry[i];
			const SCARD_READERSTATE *rs = &watch[i];

			memcpy(e->name, watch_name[i], MONITOR_NAME_LEN);
			e->state = rs->dwCurrentState;
			e->cbAtr = rs->cbAtr <= MAX_ATR_SIZE ? rs->cbAtr : 0;
			memcpy(e->rgbAtr, rs->rgbAtr, e->cbAtr);
		}
		mon.pnp_state = watch[nwatch].dwCurrentState;
		if (changed || rebuild)
			mon.generation++;
		mon.valid = !rebuild;
		pthread_mutex_unlock(&lock);

		if (rebuild)
			monitor_list_readers();

		/* do not spin if PC/SC reports changes that are none */
		if (!changed && !rebuild && ++idle >= 3)
			monitor_sleep_ms(100);
		else if (changed)
			idle = 0;
	}

out:
	pthread_mutex_lock(&lock);
	mon.valid = 0;
	mon.running = 0;
	if (mon.has_ctx) {
		/* proxy_monitor_stop() calls SCardCancel() only with the lock
		 * held and while has_ctx is set */
		mon.has_ctx = 0;
		pthread_mutex_unlock(&lock);
		lower->SCardReleaseContext(hctx);
		pthread_mutex_lock(&lock);
	}
	PROXY_LOG("monitor stopped");
	pthread_cond_broadcast(&cond);
	pthread_mutex_unlock(&lock);
	return NULL;
}

/* called with the lock held */
static void
monitor_start(void)
{
	mon.started = 1;
	mon.stop = 0;
	mon.valid = 0;
	mon.pid = getpid();
	mon.running = 1;
	nwatch = 0;
	memset(watch, 0, sizeof watch);
	if (pthread_create(&mon.thread, NULL, monitor_thread, NULL) != 0) {
		mon.running = 0;
		PROXY_LOG("cannot create the monitor thread");
	}
}

/* called with the lock held, returns with it held. Returns 0 if the thread
 * did not stop. */
static int
monitor_stop(void)
{
	struct timespec deadline;
	int i, stopped = 1;

	if (!mon.running || mon.pid != getpid())
		return 1; /* not started, exited, or a forked child */

	mon.stop = 1;
	mon.stopping = 1;
	/* SCardCancel only stops a running wait, so repeat it until the
	 * thread has noticed the stop flag */
	for (i = 0; i < 200 && mon.running; i++) {
		if (mon.has_ctx)
			lower->SCardCancel(mon.ctx);
		clock_gettime(CLOCK_REALTIME, &deadline);
		deadline.tv_nsec += 10 * 1000 * 1000;
		if (deadline.tv_nsec >= 1000000000) {
			deadline.tv_sec++;
			deadline.tv_nsec -= 1000000000;
		}
		while (mon.running && pthread_cond_timedwait(&cond, &lock, &deadline) != ETIMEDOUT)
			;
	}
	if (mon.running) {
		/* do not hang the application, leave the thread behind */
		PROXY_LOG("monitor does not stop");
		pthread_detach(mon.thread);
		mon.stuck = 1;
		stopped = 0;
	} else {
		pthread_join(mon.thread, NULL);
	}
	mon.stopping = 0;
	pthread_cond_broadcast(&cond);
	return stopped;
}

/* answer a poll from the copy, 0 if the copy cannot answer it. Called with
 * the lock held. */
static int
monitor_answer(SCARD_READERSTATE *rgReaderStates, DWORD cReaders, LONG *rv)
{
	int answered, changed = 0;
	DWORD i;
	size_t j;

	answered = monitor_usable() && mon.valid;
	/* check all readers first, the caller's states are only changed
	 * if the whole call is answered */
	for (i = 0; answered && i < cReaders; i++) {
		const SCARD_READERSTATE *rs = &rgReaderStates[i];
		DWORD cur = rs->dwCurrentState & ~SCARD_STATE_CHANGED;

		if (rs->szReader == NULL) {
			answered = 0;
		} else if (!strcmp(rs->szReader, MONITOR_PNP_READER)) {
			/* only "no new reader" is answered */
			if (cur != mon.pnp_state)
				answered = 0;
		} else {
			for (j = 0; j < mon.count; j++)
				if (!strcmp(mon.entry[j].name, rs->szReader))
					break;
			if (j == mon.count)
				answered = 0;
		}
	}
	for (i = 0; answered && i < cReaders; i++) {
		SCARD_READERSTATE *rs = &rgReaderStates[i];
		DWORD cur = rs->dwCurrentState & ~SCARD_STATE_CHANGED;

		if (!strcmp(rs->szReader, MONITOR_PNP_READER)) {
			rs->dwEventState = mon.pnp_state;
			continue;
		}
		for (j = 0; j < mon.count; j++)
			if (!strcmp(mon.entry[j].name, rs->szReader))
				break;
		rs->dwEventState = mon.entry[j].state;
		if (mon.entry[j].state != cur) {
			rs->dwEventState |= SCARD_STATE_CHANGED;
			changed = 1;
		}
		rs->cbAtr = mon.entry[j].cbAtr;
		memcpy(rs->rgbAtr, mon.entry[j].rgbAtr, rs->cbAtr);
	}

	if (answered)
		*rv = changed ? SCARD_S_SUCCESS : (LONG)SCARD_E_TIMEOUT;
	return answered;
}

/* called with the lock held */
static struct monitor_card *
monitor_card_find(SCARDHANDLE hCard)
{
	size_t i;

	for (i = 0; i < MONITOR_MAX_CARDS; i++)
		if (mon.card[i].used && mon.card[i].hCard == hCard)
			return &mon.card[i];
	return NULL;
}

/* do not answer SCardStatus() for the handle from the kept result any more */
static void
monitor_card_forget(SCARDHANDLE hCard)
{
	struct monitor_card *card;

	pthread_mutex_lock(&lock);
	card = monitor_card_find(hCard);
	if (card)
		card->used = 0;
	pthread_mutex_unlock(&lock);
}

/* answer SCardStatus() from the kept result, 0 if it cannot be used. Called
 * with the lock held. */
static int
monitor_status_answer(SCARDHANDLE hCard, LPDWORD pcchReaderLen, LPDWORD pdwState,
		LPDWORD pdwProtocol, LPBYTE pbAtr, LPDWORD pcbAtrLen)
{
	struct monitor_card *card = monitor_card_find(hCard);

	if (card == NULL)
		return 0;
	if (!mon.valid || card->generation != mon.generation) {
		card->used = 0;
		return 0;
	}
	*pcchReaderLen = card->readers_len;
	if (pdwState)
		*pdwState = card->state;
	if (pdwProtocol)
		*pdwProtocol = card->protocol;
	*pcbAtrLen = card->cbAtr;
	memcpy(pbAtr, card->rgbAtr, card->cbAtr);
	return 1;
}

/* keep a successful SCardStatus() result, generation is the one of the copy
 * before the call. Called with the lock held. */
static void
monitor_status_keep(SCARDHANDLE hCard, unsigned long generation, DWORD readers_len,
		DWORD state, DWORD protocol, const BYTE *atr, DWORD atr_len)
{
	struct monitor_card *card;
	size_t i;

	if (atr_len > MAX_ATR_SIZE)
		return;
	card = monitor_card_find(hCard);
	for (i = 0; card == NULL && i < MONITOR_MAX_CARDS; i++)
		if (!mon.card[i].used)
			card = &mon.card[i];
	if (card == NULL)
		card = &mon.card[0]; /* full, replace one */
	card->hCard = hCard;
	card->used = 1;
	card->generation = generation;
	card->readers_len = readers_len;
	card->state = state;
	card->protocol = protocol;
	card->cbAtr = atr_len;
	memcpy(card->rgbAtr, atr, atr_len);
}

static LONG PCSC_API
proxy_SCardEstablishContext(DWORD dwScope, LPCVOID pvReserved1, LPCVOID pvReserved2,
		LPSCARDCONTEXT phContext)
{
	LONG rv = lower->SCardEstablishContext(dwScope, pvReserved1, pvReserved2, phContext);

	/* Start the monitor after the first context of the process: the thread
	 * establishes its own one, and pcsc-lite (seen with 2.3.1) fails the
	 * first SCardEstablishContext() calls of a process with
	 * SCARD_F_INTERNAL_ERROR when two threads make them at the same time. */
	if (rv == SCARD_S_SUCCESS) {
		pthread_mutex_lock(&lock);
		if (!mon.started && refs > 0)
			monitor_start();
		pthread_mutex_unlock(&lock);
	}
	return rv;
}

static LONG PCSC_API
proxy_SCardConnect(SCARDCONTEXT hContext, LPCSTR szReader, DWORD dwShareMode,
		DWORD dwPreferredProtocols, LPSCARDHANDLE phCard, LPDWORD pdwActiveProtocol)
{
	LONG rv = lower->SCardConnect(hContext, szReader, dwShareMode, dwPreferredProtocols,
			phCard, pdwActiveProtocol);

	/* a new handle can have the value of a disconnected one */
	if (rv == SCARD_S_SUCCESS)
		monitor_card_forget(*phCard);
	return rv;
}

static LONG PCSC_API
proxy_SCardReconnect(SCARDHANDLE hCard, DWORD dwShareMode, DWORD dwPreferredProtocols,
		DWORD dwInitialization, LPDWORD pdwActiveProtocol)
{
	monitor_card_forget(hCard);
	return lower->SCardReconnect(hCard, dwShareMode, dwPreferredProtocols,
			dwInitialization, pdwActiveProtocol);
}

static LONG PCSC_API
proxy_SCardDisconnect(SCARDHANDLE hCard, DWORD dwDisposition)
{
	monitor_card_forget(hCard);
	return lower->SCardDisconnect(hCard, dwDisposition);
}

static LONG PCSC_API
proxy_SCardTransmit(SCARDHANDLE hCard, LPCSCARD_IO_REQUEST pioSendPci, LPCBYTE pbSendBuffer,
		DWORD cbSendLength, LPSCARD_IO_REQUEST pioRecvPci, LPBYTE pbRecvBuffer,
		LPDWORD pcbRecvLength)
{
	LONG rv = lower->SCardTransmit(hCard, pioSendPci, pbSendBuffer, cbSendLength,
			pioRecvPci, pbRecvBuffer, pcbRecvLength);

	if (rv != SCARD_S_SUCCESS)
		monitor_card_forget(hCard);
	return rv;
}

static LONG PCSC_API
proxy_SCardGetStatusChange(SCARDCONTEXT hContext, DWORD dwTimeout,
		SCARD_READERSTATE *rgReaderStates, DWORD cReaders)
{
	LONG rv;

	if (dwTimeout == 0) {
		int answered;

		pthread_mutex_lock(&lock);
		answered = monitor_answer(rgReaderStates, cReaders, &rv);
		if (answered)
			PROXY_LOG("SCardGetStatusChange answered: 0x%08lx", (unsigned long)rv);
		pthread_mutex_unlock(&lock);
		if (answered)
			return rv;
	}
	return lower->SCardGetStatusChange(hContext, dwTimeout, rgReaderStates, cReaders);
}

static LONG PCSC_API
proxy_SCardStatus(SCARDHANDLE hCard, LPSTR mszReaderNames, LPDWORD pcchReaderLen,
		LPDWORD pdwState, LPDWORD pdwProtocol, LPBYTE pbAtr, LPDWORD pcbAtrLen)
{
	DWORD state = 0, protocol = 0;
	unsigned long generation;
	int valid;
	LONG rv;

	/* only the calls of reader-pcsc.c: no reader names, ATR buffer of
	 * full size */
	if (mszReaderNames != NULL || pcchReaderLen == NULL || pbAtr == NULL || pcbAtrLen == NULL || *pcbAtrLen < MAX_ATR_SIZE)
		return lower->SCardStatus(hCard, mszReaderNames, pcchReaderLen, pdwState,
				pdwProtocol, pbAtr, pcbAtrLen);

	pthread_mutex_lock(&lock);
	if (!monitor_usable()) {
		pthread_mutex_unlock(&lock);
		return lower->SCardStatus(hCard, mszReaderNames, pcchReaderLen, pdwState,
				pdwProtocol, pbAtr, pcbAtrLen);
	}
	if (monitor_status_answer(hCard, pcchReaderLen, pdwState, pdwProtocol, pbAtr, pcbAtrLen)) {
		PROXY_LOG("SCardStatus answered");
		pthread_mutex_unlock(&lock);
		return SCARD_S_SUCCESS;
	}
	/* a change seen during the call makes the result old at once */
	valid = mon.valid;
	generation = mon.generation;
	pthread_mutex_unlock(&lock);

	rv = lower->SCardStatus(hCard, NULL, pcchReaderLen, &state, &protocol, pbAtr, pcbAtrLen);
	if (pdwState)
		*pdwState = state;
	if (pdwProtocol)
		*pdwProtocol = protocol;
	if (rv == SCARD_S_SUCCESS && valid) {
		pthread_mutex_lock(&lock);
		monitor_status_keep(hCard, generation, *pcchReaderLen, state, protocol, pbAtr,
				*pcbAtrLen);
		pthread_mutex_unlock(&lock);
	}
	return rv;
}

static int
proxy_init(sc_context_t *ctx, const char *provider_library)
{
	struct pcsc_ops *ops = &pcsc_proxy_ops;
	int r;

	pthread_mutex_lock(&lock);
	/* a last proxy_finish() is still stopping the monitor */
	while (mon.stopping)
		pthread_cond_wait(&cond, &lock);

	/* one reference of the native plugin per reference of the proxy, the
	 * native plugin checks the provider library */
	r = lower->init(ctx, provider_library);
	if (r != SC_SUCCESS) {
		pthread_mutex_unlock(&lock);
		return r;
	}

	if (refs++ == 0) {
		ops->SCardEstablishContext = proxy_SCardEstablishContext;
		ops->SCardReleaseContext = lower->SCardReleaseContext;
		ops->SCardConnect = proxy_SCardConnect;
		ops->SCardReconnect = proxy_SCardReconnect;
		ops->SCardDisconnect = proxy_SCardDisconnect;
		ops->SCardBeginTransaction = lower->SCardBeginTransaction;
		ops->SCardEndTransaction = lower->SCardEndTransaction;
		ops->SCardStatus = proxy_SCardStatus;
		ops->SCardGetStatusChange = proxy_SCardGetStatusChange;
		ops->SCardCancel = lower->SCardCancel;
		ops->SCardControlOLD = lower->SCardControlOLD;
		ops->SCardControl = lower->SCardControl;
		ops->SCardTransmit = proxy_SCardTransmit;
		ops->SCardListReaders = lower->SCardListReaders;
		ops->SCardGetAttrib = lower->SCardGetAttrib;
		/* never a second thread next to a stuck one */
		mon.started = mon.stuck;
		memset(mon.card, 0, sizeof mon.card);
	}
	log_ctx = ctx;
	pthread_mutex_unlock(&lock);

	return SC_SUCCESS;
}

static void
proxy_finish(sc_context_t *ctx)
{
	struct pcsc_ops *ops = &pcsc_proxy_ops;

	pthread_mutex_lock(&lock);
	if (refs == 0) {
		pthread_mutex_unlock(&lock);
		return;
	}
	if (--refs == 0) {
		/* process exit: PC/SC may not answer any more, and the library
		 * must stay loaded while the thread may still run in it */
		if (ctx->flags & SC_CTX_FLAG_TERMINATE && monitor_usable()) {
			log_ctx = NULL;
			pthread_mutex_unlock(&lock);
			return;
		}
		if (!monitor_stop()) {
			/* keep the native plugin loaded for the thread */
			log_ctx = NULL;
			pthread_mutex_unlock(&lock);
			return;
		}
		mon.running = 0; /* also in a forked child, the thread is the parent's */
		ops->SCardEstablishContext = NULL;
		ops->SCardReleaseContext = NULL;
		ops->SCardConnect = NULL;
		ops->SCardReconnect = NULL;
		ops->SCardDisconnect = NULL;
		ops->SCardBeginTransaction = NULL;
		ops->SCardEndTransaction = NULL;
		ops->SCardStatus = NULL;
		ops->SCardGetStatusChange = NULL;
		ops->SCardCancel = NULL;
		ops->SCardControlOLD = NULL;
		ops->SCardControl = NULL;
		ops->SCardTransmit = NULL;
		ops->SCardListReaders = NULL;
		ops->SCardGetAttrib = NULL;
	}
	if (log_ctx == ctx)
		log_ctx = NULL;
	pthread_mutex_unlock(&lock);

	lower->finish(ctx);
}

#else /* no monitor on this platform */

static int
proxy_init(sc_context_t *ctx, const char *provider_library)
{
	(void)provider_library;
	sc_log(ctx, "pcsc proxy: not supported on this platform");
	return SC_ERROR_NOT_SUPPORTED;
}

static void
proxy_finish(sc_context_t *ctx)
{
	(void)ctx;
}

#endif

#endif /* ENABLE_PCSC */
