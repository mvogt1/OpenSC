/*
 * reader-pcsc-ops.h: PC/SC API plugins of the PC/SC reader driver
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

#ifndef _OPENSC_READER_PCSC_OPS_H
#define _OPENSC_READER_PCSC_OPS_H

#include "libopensc/internal-winscard.h"
#include "libopensc/opensc.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * The PC/SC reader driver calls the PC/SC API only through a plugin. A
 * plugin is a static struct pcsc_ops shared by all contexts of the process:
 * init() and finish() are reference counted, the first init() sets the
 * function pointers and the last finish() clears them. The functions have
 * the signatures of the PC/SC API, so a plugin can call another plugin, e.g.
 * a proxy that answers some calls locally and forwards the others to the
 * native plugin.
 */
struct pcsc_ops {
	const char *name;

	int (*init)(sc_context_t *ctx, const char *provider_library);
	void (*finish)(sc_context_t *ctx);

	SCardEstablishContext_t SCardEstablishContext;
	SCardReleaseContext_t SCardReleaseContext;
	SCardConnect_t SCardConnect;
	SCardReconnect_t SCardReconnect;
	SCardDisconnect_t SCardDisconnect;
	SCardBeginTransaction_t SCardBeginTransaction;
	SCardEndTransaction_t SCardEndTransaction;
	SCardStatus_t SCardStatus;
	SCardGetStatusChange_t SCardGetStatusChange;
	SCardCancel_t SCardCancel;
	/* Only one of SCardControlOLD (pcsc-lite < 1.2.0, without control
	 * codes) and SCardControl (PC/SC v2 part 10) is set */
	SCardControlOLD_t SCardControlOLD;
	SCardControl_t SCardControl;
	SCardTransmit_t SCardTransmit;
	SCardListReaders_t SCardListReaders;
	/* NULL if not available */
	SCardGetAttrib_t SCardGetAttrib;
};

/* Loads the PC/SC provider library */
extern struct pcsc_ops pcsc_native_ops;
/* Answers SCardGetStatusChange() polls and repeated SCardStatus() calls from
 * a monitor thread, forwards the other calls to pcsc_native_ops. init()
 * fails with SC_ERROR_NOT_SUPPORTED where the monitor is not available. */
extern struct pcsc_ops pcsc_proxy_ops;

#ifdef __cplusplus
}
#endif

#endif /* _OPENSC_READER_PCSC_OPS_H */
