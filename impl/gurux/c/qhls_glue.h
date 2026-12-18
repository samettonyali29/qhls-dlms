// SPDX-License-Identifier: GPL-2.0-only
// Copyright (c) 2026 Samet Tonyalı
/* Q-HLS glue for the Gurux simple server example (spec QHLS_spec_v0 §14). Build with -DDLMS_QHLS. */
#ifndef QHLS_GLUE_H
#define QHLS_GLUE_H
#ifdef DLMS_QHLS
#include "../../development/include/dlmssettings.h"
#include "../../development/include/gxobjects.h"
/* Load the TEST key file (a path; with QHLS_BAREMETAL the key file text itself) and bind Q-HLS to the association object; its clientSAP must equal the
 * key file's hes_sap. The server system title becomes the key file's meter_st. 0 on success. */
int qhls_glue_init(dlmsServerSettings *settings, const char *keyfile, gxAssociationLogicalName *association);
#endif
#endif
