/*
 * reader-pcsc-ops.c: PC/SC API plugins of the PC/SC reader driver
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

#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#elif defined(HAVE_PTHREAD)
#include <pthread.h>
#endif

#include "common/libscdl.h"
#include "internal.h"
#include "reader-pcsc-ops.h"

/* Native plugin: the functions of the provider library. Loaded by the first
 * init() of any context in the process, unloaded by the last finish(). */

static int native_init(sc_context_t *ctx, const char *provider_library);
static void native_finish(sc_context_t *ctx);

/* the PC/SC functions are set by native_init() */
struct pcsc_ops pcsc_native_ops = {
		.name = "native",
		.init = native_init,
		.finish = native_finish,
};

static void *native_dlhandle;
static char *native_library; /* provider library loaded into native_dlhandle */
static unsigned int native_refs;

/* init() and finish() can be called by contexts in different threads */
#ifdef _WIN32
static volatile LONG native_mutex;

static void
native_lock(void)
{
	while (InterlockedCompareExchange(&native_mutex, 1, 0) != 0)
		Sleep(0);
}

static void
native_unlock(void)
{
	InterlockedExchange(&native_mutex, 0);
}
#elif defined(HAVE_PTHREAD)
static pthread_mutex_t native_mutex = PTHREAD_MUTEX_INITIALIZER;

static void
native_lock(void)
{
	pthread_mutex_lock(&native_mutex);
}

static void
native_unlock(void)
{
	pthread_mutex_unlock(&native_mutex);
}
#else
#define native_lock()
#define native_unlock()
#endif

static void
native_unload(void)
{
	struct pcsc_ops *ops = &pcsc_native_ops;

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

	if (native_dlhandle != NULL)
		sc_dlclose(native_dlhandle);
	native_dlhandle = NULL;
	free(native_library);
	native_library = NULL;
}

static int
native_load(const char *provider_library)
{
	struct pcsc_ops *ops = &pcsc_native_ops;
	void *h;

	native_library = strdup(provider_library);
	if (native_library == NULL)
		return SC_ERROR_OUT_OF_MEMORY;

	h = native_dlhandle = sc_dlopen(provider_library);
	if (h == NULL) {
		native_unload();
		return SC_ERROR_CANNOT_LOAD_MODULE;
	}

	ops->SCardEstablishContext = (SCardEstablishContext_t)sc_dlsym(h, "SCardEstablishContext");
	ops->SCardReleaseContext = (SCardReleaseContext_t)sc_dlsym(h, "SCardReleaseContext");
	ops->SCardConnect = (SCardConnect_t)sc_dlsym(h, "SCardConnect");
	ops->SCardReconnect = (SCardReconnect_t)sc_dlsym(h, "SCardReconnect");
	ops->SCardDisconnect = (SCardDisconnect_t)sc_dlsym(h, "SCardDisconnect");
	ops->SCardBeginTransaction = (SCardBeginTransaction_t)sc_dlsym(h, "SCardBeginTransaction");
	ops->SCardEndTransaction = (SCardEndTransaction_t)sc_dlsym(h, "SCardEndTransaction");
	ops->SCardStatus = (SCardStatus_t)sc_dlsym(h, "SCardStatus");
	ops->SCardGetStatusChange = (SCardGetStatusChange_t)sc_dlsym(h, "SCardGetStatusChange");
	ops->SCardCancel = (SCardCancel_t)sc_dlsym(h, "SCardCancel");
	ops->SCardTransmit = (SCardTransmit_t)sc_dlsym(h, "SCardTransmit");
	ops->SCardListReaders = (SCardListReaders_t)sc_dlsym(h, "SCardListReaders");

	if (ops->SCardConnect == NULL)
		ops->SCardConnect = (SCardConnect_t)sc_dlsym(h, "SCardConnectA");
	if (ops->SCardStatus == NULL)
		ops->SCardStatus = (SCardStatus_t)sc_dlsym(h, "SCardStatusA");
	if (ops->SCardGetStatusChange == NULL)
		ops->SCardGetStatusChange = (SCardGetStatusChange_t)sc_dlsym(h, "SCardGetStatusChangeA");
	if (ops->SCardListReaders == NULL)
		ops->SCardListReaders = (SCardListReaders_t)sc_dlsym(h, "SCardListReadersA");

	/* If we have SCardGetAttrib it is correct API */
	ops->SCardGetAttrib = (SCardGetAttrib_t)sc_dlsym(h, "SCardGetAttrib");
	if (ops->SCardGetAttrib != NULL) {
#ifdef __APPLE__
		ops->SCardControl = (SCardControl_t)sc_dlsym(h, "SCardControl132");
#endif
		if (ops->SCardControl == NULL) {
			ops->SCardControl = (SCardControl_t)sc_dlsym(h, "SCardControl");
		}
	} else {
		ops->SCardControlOLD = (SCardControlOLD_t)sc_dlsym(h, "SCardControl");
	}

	if (
			ops->SCardReleaseContext == NULL ||
			ops->SCardConnect == NULL ||
			ops->SCardReconnect == NULL ||
			ops->SCardDisconnect == NULL ||
			ops->SCardBeginTransaction == NULL ||
			ops->SCardEndTransaction == NULL ||
			ops->SCardStatus == NULL ||
			ops->SCardGetStatusChange == NULL ||
			ops->SCardCancel == NULL ||
			(ops->SCardControl == NULL && ops->SCardControlOLD == NULL) ||
			ops->SCardTransmit == NULL ||
			ops->SCardListReaders == NULL) {
		native_unload();
		return SC_ERROR_CANNOT_LOAD_MODULE;
	}

	return SC_SUCCESS;
}

static int
native_init(sc_context_t *ctx, const char *provider_library)
{
	int r = SC_SUCCESS;

	native_lock();
	if (native_refs > 0) {
		if (strcmp(native_library, provider_library) == 0) {
			native_refs++;
		} else {
			sc_log(ctx, "PC/SC provider library '%s' is already loaded, cannot load '%s'",
					native_library, provider_library);
			r = SC_ERROR_CANNOT_LOAD_MODULE;
		}
	} else {
		r = native_load(provider_library);
		if (r == SC_SUCCESS)
			native_refs = 1;
	}
	native_unlock();

	return r;
}

static void
native_finish(sc_context_t *ctx)
{
	native_lock();
	if (native_refs > 0 && --native_refs == 0)
		native_unload();
	native_unlock();
}

#endif /* ENABLE_PCSC */
