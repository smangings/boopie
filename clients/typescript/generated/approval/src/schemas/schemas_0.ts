const _AR = "ApproveRequest";
const _ARI = "ApproveRequestInput";
const _ARO = "ApproveRequestOutput";
const _BR = "BadRequest";
const _DLA = "DenyListAdd";
const _DLAI = "DenyListAddInput";
const _DLAO = "DenyListAddOutput";
const _DLR = "DenyListRemove";
const _DLRI = "DenyListRemoveInput";
const _DLRO = "DenyListRemoveOutput";
const _DLRP = "DenyListRemovePsk";
const _DLRPI = "DenyListRemovePskInput";
const _DLRPO = "DenyListRemovePskOutput";
const _DR = "DenyRequest";
const _DRI = "DenyRequestInput";
const _DRO = "DenyRequestOutput";
const _F = "Forbidden";
const _GH = "GetHealth";
const _GHI = "GetHealthInput";
const _GHO = "GetHealthOutput";
const _GI = "GetIndex";
const _GII = "GetIndexInput";
const _GIO = "GetIndexOutput";
const _GR = "GetRequest";
const _GRI = "GetRequestInput";
const _GRO = "GetRequestOutput";
const _H = "Html";
const _IE = "InternalError";
const _L = "Location";
const _NF = "NotFound";
const _RW = "RevokeWindow";
const _RWI = "RevokeWindowInput";
const _RWO = "RevokeWindowOutput";
const _b = "body";
const _c = "client";
const _e = "error";
const _f = "form";
const _h = "http";
const _hE = "httpError";
const _hH = "httpHeader";
const _i = "id";
const _l = "location";
const _m = "message";
const _mT = "mediaType";
const _s = "smithy.ts.sdk.synthetic.com.smangings.boopie";
const _se = "server";
const _tc = "text/html; charset=utf-8";
const n0 = "com.smangings.boopie";

// smithy-typescript generated code
import { TypeRegistry } from "@smithy/core/schema";
import type {
  StaticErrorSchema,
  StaticOperationSchema,
  StaticSimpleSchema,
  StaticStructureSchema,
} from "@smithy/types";

import { ApprovalServiceServiceException } from "../models/ApprovalServiceServiceException";
import { BadRequest, Forbidden, InternalError, NotFound } from "../models/errors";

/* eslint no-var: 0 */
const _s_registry = new TypeRegistry(_s);
export var ApprovalServiceServiceException$: StaticErrorSchema = [-3, _s, "ApprovalServiceServiceException", 0, [], []];
_s_registry.registerError(ApprovalServiceServiceException$, ApprovalServiceServiceException);
const n0_registry = new TypeRegistry(n0);
export var BadRequest$: StaticErrorSchema = [-3, n0, _BR,
  { [_e]: _c, [_hE]: 400 },
  [_m],
  [0], 1
];
n0_registry.registerError(BadRequest$, BadRequest);
export var Forbidden$: StaticErrorSchema = [-3, n0, _F,
  { [_e]: _c, [_hE]: 403 },
  [_m],
  [0], 1
];
n0_registry.registerError(Forbidden$, Forbidden);
export var InternalError$: StaticErrorSchema = [-3, n0, _IE,
  { [_e]: _se, [_hE]: 500 },
  [_m],
  [0], 1
];
n0_registry.registerError(InternalError$, InternalError);
export var NotFound$: StaticErrorSchema = [-3, n0, _NF,
  { [_e]: _c, [_hE]: 404 },
  [_m],
  [0], 1
];
n0_registry.registerError(NotFound$, NotFound);
/**
 * TypeRegistry instances containing modeled errors.
 * @internal
 *
 */
export const errorTypeRegistries = [
  _s_registry,
  n0_registry,
]
var Html: StaticSimpleSchema = [0, n0, _H, { [_mT]: _tc }, 21];
export var ApproveRequestInput$: StaticStructureSchema = [3, n0, _ARI,
  0,
  [_i, _f],
  [[0, 1], [21, 16]], 2
];
export var ApproveRequestOutput$: StaticStructureSchema = [3, n0, _ARO,
  0,
  [_l, _b],
  [[0, { [_hH]: _L }], [() => Html, 16]], 2
];
export var DenyListAddInput$: StaticStructureSchema = [3, n0, _DLAI,
  0,
  [_f],
  [[21, 16]], 1
];
export var DenyListAddOutput$: StaticStructureSchema = [3, n0, _DLAO,
  0,
  [_l, _b],
  [[0, { [_hH]: _L }], [() => Html, 16]], 2
];
export var DenyListRemoveInput$: StaticStructureSchema = [3, n0, _DLRI,
  0,
  [_f],
  [[21, 16]], 1
];
export var DenyListRemoveOutput$: StaticStructureSchema = [3, n0, _DLRO,
  0,
  [_l, _b],
  [[0, { [_hH]: _L }], [() => Html, 16]], 2
];
export var DenyListRemovePskInput$: StaticStructureSchema = [3, n0, _DLRPI,
  0,
  [_f],
  [[21, 16]], 1
];
export var DenyListRemovePskOutput$: StaticStructureSchema = [3, n0, _DLRPO,
  0,
  [_l, _b],
  [[0, { [_hH]: _L }], [() => Html, 16]], 2
];
export var DenyRequestInput$: StaticStructureSchema = [3, n0, _DRI,
  0,
  [_i, _f],
  [[0, 1], [21, 16]], 2
];
export var DenyRequestOutput$: StaticStructureSchema = [3, n0, _DRO,
  0,
  [_l, _b],
  [[0, { [_hH]: _L }], [() => Html, 16]], 2
];
export var GetHealthInput$: StaticStructureSchema = [3, n0, _GHI,
  0,
  [],
  []
];
export var GetHealthOutput$: StaticStructureSchema = [3, n0, _GHO,
  0,
  [_b],
  [[21, 16]], 1
];
export var GetIndexInput$: StaticStructureSchema = [3, n0, _GII,
  0,
  [],
  []
];
export var GetIndexOutput$: StaticStructureSchema = [3, n0, _GIO,
  0,
  [_b],
  [[() => Html, 16]], 1
];
export var GetRequestInput$: StaticStructureSchema = [3, n0, _GRI,
  0,
  [_i],
  [[0, 1]], 1
];
export var GetRequestOutput$: StaticStructureSchema = [3, n0, _GRO,
  0,
  [_b],
  [[() => Html, 16]], 1
];
export var RevokeWindowInput$: StaticStructureSchema = [3, n0, _RWI,
  0,
  [_f],
  [[21, 16]], 1
];
export var RevokeWindowOutput$: StaticStructureSchema = [3, n0, _RWO,
  0,
  [_l, _b],
  [[0, { [_hH]: _L }], [() => Html, 16]], 2
];
export var ApproveRequest$: StaticOperationSchema = [9, n0, _AR,
  { [_h]: ["POST", "/r/{id}/approve", 303] }, () => ApproveRequestInput$, () => ApproveRequestOutput$
];
export var DenyListAdd$: StaticOperationSchema = [9, n0, _DLA,
  { [_h]: ["POST", "/deny-list/add", 303] }, () => DenyListAddInput$, () => DenyListAddOutput$
];
export var DenyListRemove$: StaticOperationSchema = [9, n0, _DLR,
  { [_h]: ["POST", "/deny-list/remove", 303] }, () => DenyListRemoveInput$, () => DenyListRemoveOutput$
];
export var DenyListRemovePsk$: StaticOperationSchema = [9, n0, _DLRP,
  { [_h]: ["POST", "/deny-list/remove-psk", 303] }, () => DenyListRemovePskInput$, () => DenyListRemovePskOutput$
];
export var DenyRequest$: StaticOperationSchema = [9, n0, _DR,
  { [_h]: ["POST", "/r/{id}/deny", 303] }, () => DenyRequestInput$, () => DenyRequestOutput$
];
export var GetHealth$: StaticOperationSchema = [9, n0, _GH,
  { [_h]: ["GET", "/healthz", 200] }, () => GetHealthInput$, () => GetHealthOutput$
];
export var GetIndex$: StaticOperationSchema = [9, n0, _GI,
  { [_h]: ["GET", "/", 200] }, () => GetIndexInput$, () => GetIndexOutput$
];
export var GetRequest$: StaticOperationSchema = [9, n0, _GR,
  { [_h]: ["GET", "/r/{id}", 200] }, () => GetRequestInput$, () => GetRequestOutput$
];
export var RevokeWindow$: StaticOperationSchema = [9, n0, _RW,
  { [_h]: ["POST", "/windows/revoke", 303] }, () => RevokeWindowInput$, () => RevokeWindowOutput$
];
