const _APR = "ApproveProxyRequest";
const _APRI = "ApproveProxyRequestInput";
const _APRO = "ApproveProxyRequestOutput";
const _BR = "BadRequest";
const _CM = "ChangeMachine";
const _CMI = "ChangeMachineInput";
const _CMIr = "CreateMachineInput";
const _CMO = "ChangeMachineOutput";
const _CMOr = "CreateMachineOutput";
const _CMr = "CreateMachine";
const _COA = "ConnectOauthApp";
const _COAI = "ConnectOauthAppInput";
const _COAO = "ConnectOauthAppOutput";
const _CS = "ChangeSecret";
const _CSI = "ChangeSecretInput";
const _CSIr = "CreateSessionInput";
const _CSO = "ChangeSecretOutput";
const _CSOr = "CreateSessionOutput";
const _CSr = "CreateSession";
const _DC = "DecideConnection";
const _DCI = "DecideConnectionInput";
const _DCO = "DecideConnectionOutput";
const _DOA = "DisconnectOauthApp";
const _DOAI = "DisconnectOauthAppInput";
const _DOAO = "DisconnectOauthAppOutput";
const _DPR = "DenyProxyRequest";
const _DPRI = "DenyProxyRequestInput";
const _DPRO = "DenyProxyRequestOutput";
const _DSC = "DecideSecretChange";
const _DSCI = "DecideSecretChangeInput";
const _DSCO = "DecideSecretChangeOutput";
const _ES = "EndSession";
const _ESI = "EndSessionInput";
const _ESO = "EndSessionOutput";
const _F = "Forbidden";
const _FOC = "FinishOauthConsent";
const _FOCI = "FinishOauthConsentInput";
const _FOCO = "FinishOauthConsentOutput";
const _GA = "GetActivity";
const _GAI = "GetActivityInput";
const _GAIe = "GetApprovalInput";
const _GAO = "GetActivityOutput";
const _GAOe = "GetApprovalOutput";
const _GAe = "GetApproval";
const _GC = "GetConnection";
const _GCI = "GetConnectionInput";
const _GCO = "GetConnectionOutput";
const _GO = "GetOverview";
const _GOI = "GetOverviewInput";
const _GOO = "GetOverviewOutput";
const _GPH = "GetProxyHealth";
const _GPHI = "GetProxyHealthInput";
const _GPHO = "GetProxyHealthOutput";
const _GS = "GetSession";
const _GSI = "GetSessionInput";
const _GSIr = "GrantSessionInput";
const _GSO = "GetSessionOutput";
const _GSOr = "GrantSessionOutput";
const _GST = "GetSessionToken";
const _GSTI = "GetSessionTokenInput";
const _GSTO = "GetSessionTokenOutput";
const _GSr = "GrantSession";
const _H = "Html";
const _IE = "InternalError";
const _L = "Location";
const _LM = "ListMachines";
const _LMI = "ListMachinesInput";
const _LMO = "ListMachinesOutput";
const _LOA = "ListOauthApps";
const _LOAI = "ListOauthAppsInput";
const _LOAO = "ListOauthAppsOutput";
const _LS = "ListSessions";
const _LSI = "ListSessionsInput";
const _LSO = "ListSessionsOutput";
const _NF = "NotFound";
const _NS = "NewSession";
const _NSI = "NewSessionInput";
const _NSO = "NewSessionOutput";
const _RAW = "RevokeApprovalWindow";
const _RAWI = "RevokeApprovalWindowInput";
const _RAWO = "RevokeApprovalWindowOutput";
const _RSG = "RevokeSessionGrant";
const _RSGI = "RevokeSessionGrantInput";
const _RSGO = "RevokeSessionGrantOutput";
const _SKS = "SetKillSwitch";
const _SKSI = "SetKillSwitchInput";
const _SKSO = "SetKillSwitchOutput";
const _SSE = "SetSessionExpiry";
const _SSEI = "SetSessionExpiryInput";
const _SSEO = "SetSessionExpiryOutput";
const _SSS = "SetSessionServices";
const _SSSI = "SetSessionServicesInput";
const _SSSO = "SetSessionServicesOutput";
const _a = "action";
const _b = "body";
const _c = "client";
const _co = "code";
const _e = "error";
const _f = "form";
const _h = "http";
const _hE = "httpError";
const _hH = "httpHeader";
const _hQ = "httpQuery";
const _i = "id";
const _is = "iss";
const _l = "location";
const _m = "message";
const _mT = "mediaType";
const _n = "name";
const _o = "outcome";
const _s = "smithy.ts.sdk.synthetic.com.smangings.boopie.console";
const _se = "server";
const _ser = "service";
const _ses = "session";
const _si = "since";
const _st = "state";
const _tc = "text/html; charset=utf-8";
const _u = "until";
const n0 = "com.smangings.boopie.console";

// smithy-typescript generated code
import { TypeRegistry } from "@smithy/core/schema";
import type {
  StaticErrorSchema,
  StaticOperationSchema,
  StaticSimpleSchema,
  StaticStructureSchema,
} from "@smithy/types";

import { ConsoleServiceServiceException } from "../models/ConsoleServiceServiceException";
import { BadRequest, Forbidden, InternalError, NotFound } from "../models/errors";

/* eslint no-var: 0 */
const _s_registry = new TypeRegistry(_s);
export var ConsoleServiceServiceException$: StaticErrorSchema = [-3, _s, "ConsoleServiceServiceException", 0, [], []];
_s_registry.registerError(ConsoleServiceServiceException$, ConsoleServiceServiceException);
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
export var ApproveProxyRequestInput$: StaticStructureSchema = [3, n0, _APRI,
  0,
  [_i, _f],
  [[0, 1], [21, 16]], 2
];
export var ApproveProxyRequestOutput$: StaticStructureSchema = [3, n0, _APRO,
  0,
  [_l, _b],
  [[0, { [_hH]: _L }], [() => Html, 16]], 2
];
export var ChangeMachineInput$: StaticStructureSchema = [3, n0, _CMI,
  0,
  [_i, _f, _a],
  [[0, 1], [21, 16], [0, 1]], 3
];
export var ChangeMachineOutput$: StaticStructureSchema = [3, n0, _CMO,
  0,
  [_l, _b],
  [[0, { [_hH]: _L }], [() => Html, 16]], 2
];
export var ChangeSecretInput$: StaticStructureSchema = [3, n0, _CSI,
  8,
  [_f],
  [[21, 16]], 1
];
export var ChangeSecretOutput$: StaticStructureSchema = [3, n0, _CSO,
  0,
  [_l, _b],
  [[0, { [_hH]: _L }], [() => Html, 16]], 2
];
export var ConnectOauthAppInput$: StaticStructureSchema = [3, n0, _COAI,
  0,
  [_i, _f],
  [[0, 1], [21, 16]], 2
];
export var ConnectOauthAppOutput$: StaticStructureSchema = [3, n0, _COAO,
  0,
  [_b],
  [[() => Html, 16]], 1
];
export var CreateMachineInput$: StaticStructureSchema = [3, n0, _CMIr,
  0,
  [_f],
  [[21, 16]], 1
];
export var CreateMachineOutput$: StaticStructureSchema = [3, n0, _CMOr,
  0,
  [_b],
  [[() => Html, 16]], 1
];
export var CreateSessionInput$: StaticStructureSchema = [3, n0, _CSIr,
  0,
  [_f],
  [[21, 16]], 1
];
export var CreateSessionOutput$: StaticStructureSchema = [3, n0, _CSOr,
  0,
  [_l, _b],
  [[0, { [_hH]: _L }], [() => Html, 16]], 2
];
export var DecideConnectionInput$: StaticStructureSchema = [3, n0, _DCI,
  0,
  [_i, _f, _a],
  [[0, 1], [21, 16], [0, 1]], 3
];
export var DecideConnectionOutput$: StaticStructureSchema = [3, n0, _DCO,
  0,
  [_l, _b],
  [[0, { [_hH]: _L }], [() => Html, 16]], 2
];
export var DecideSecretChangeInput$: StaticStructureSchema = [3, n0, _DSCI,
  0,
  [_i, _f],
  [[0, 1], [21, 16]], 2
];
export var DecideSecretChangeOutput$: StaticStructureSchema = [3, n0, _DSCO,
  0,
  [_l, _b],
  [[0, { [_hH]: _L }], [() => Html, 16]], 2
];
export var DenyProxyRequestInput$: StaticStructureSchema = [3, n0, _DPRI,
  0,
  [_i, _f],
  [[0, 1], [21, 16]], 2
];
export var DenyProxyRequestOutput$: StaticStructureSchema = [3, n0, _DPRO,
  0,
  [_l, _b],
  [[0, { [_hH]: _L }], [() => Html, 16]], 2
];
export var DisconnectOauthAppInput$: StaticStructureSchema = [3, n0, _DOAI,
  0,
  [_i, _f],
  [[0, 1], [21, 16]], 2
];
export var DisconnectOauthAppOutput$: StaticStructureSchema = [3, n0, _DOAO,
  0,
  [_l, _b],
  [[0, { [_hH]: _L }], [() => Html, 16]], 2
];
export var EndSessionInput$: StaticStructureSchema = [3, n0, _ESI,
  0,
  [_i, _f],
  [[0, 1], [21, 16]], 2
];
export var EndSessionOutput$: StaticStructureSchema = [3, n0, _ESO,
  0,
  [_l, _b],
  [[0, { [_hH]: _L }], [() => Html, 16]], 2
];
export var FinishOauthConsentInput$: StaticStructureSchema = [3, n0, _FOCI,
  0,
  [_n, _is, _st, _co, _e],
  [[0, 1], [0, { [_hQ]: _is }], [0, { [_hQ]: _st }], [0, { [_hQ]: _co }], [0, { [_hQ]: _e }]], 1
];
export var FinishOauthConsentOutput$: StaticStructureSchema = [3, n0, _FOCO,
  0,
  [_l, _b],
  [[0, { [_hH]: _L }], [() => Html, 16]], 2
];
export var GetActivityInput$: StaticStructureSchema = [3, n0, _GAI,
  0,
  [_ses, _ser, _o, _si, _u],
  [[0, { [_hQ]: _ses }], [0, { [_hQ]: _ser }], [0, { [_hQ]: _o }], [0, { [_hQ]: _si }], [0, { [_hQ]: _u }]]
];
export var GetActivityOutput$: StaticStructureSchema = [3, n0, _GAO,
  0,
  [_b],
  [[() => Html, 16]], 1
];
export var GetApprovalInput$: StaticStructureSchema = [3, n0, _GAIe,
  0,
  [_i],
  [[0, 1]], 1
];
export var GetApprovalOutput$: StaticStructureSchema = [3, n0, _GAOe,
  0,
  [_b],
  [[() => Html, 16]], 1
];
export var GetConnectionInput$: StaticStructureSchema = [3, n0, _GCI,
  0,
  [_i],
  [[0, 1]], 1
];
export var GetConnectionOutput$: StaticStructureSchema = [3, n0, _GCO,
  0,
  [_b],
  [[() => Html, 16]], 1
];
export var GetOverviewInput$: StaticStructureSchema = [3, n0, _GOI,
  0,
  [],
  []
];
export var GetOverviewOutput$: StaticStructureSchema = [3, n0, _GOO,
  0,
  [_b],
  [[() => Html, 16]], 1
];
export var GetProxyHealthInput$: StaticStructureSchema = [3, n0, _GPHI,
  0,
  [],
  []
];
export var GetProxyHealthOutput$: StaticStructureSchema = [3, n0, _GPHO,
  0,
  [_b],
  [[21, 16]], 1
];
export var GetSessionInput$: StaticStructureSchema = [3, n0, _GSI,
  0,
  [_i],
  [[0, 1]], 1
];
export var GetSessionOutput$: StaticStructureSchema = [3, n0, _GSO,
  0,
  [_b],
  [[() => Html, 16]], 1
];
export var GetSessionTokenInput$: StaticStructureSchema = [3, n0, _GSTI,
  0,
  [_i],
  [[0, 1]], 1
];
export var GetSessionTokenOutput$: StaticStructureSchema = [3, n0, _GSTO,
  0,
  [_b],
  [[() => Html, 16]], 1
];
export var GrantSessionInput$: StaticStructureSchema = [3, n0, _GSIr,
  0,
  [_i, _f],
  [[0, 1], [21, 16]], 2
];
export var GrantSessionOutput$: StaticStructureSchema = [3, n0, _GSOr,
  0,
  [_l, _b],
  [[0, { [_hH]: _L }], [() => Html, 16]], 2
];
export var ListMachinesInput$: StaticStructureSchema = [3, n0, _LMI,
  0,
  [],
  []
];
export var ListMachinesOutput$: StaticStructureSchema = [3, n0, _LMO,
  0,
  [_b],
  [[() => Html, 16]], 1
];
export var ListOauthAppsInput$: StaticStructureSchema = [3, n0, _LOAI,
  0,
  [],
  []
];
export var ListOauthAppsOutput$: StaticStructureSchema = [3, n0, _LOAO,
  0,
  [_b],
  [[() => Html, 16]], 1
];
export var ListSessionsInput$: StaticStructureSchema = [3, n0, _LSI,
  0,
  [],
  []
];
export var ListSessionsOutput$: StaticStructureSchema = [3, n0, _LSO,
  0,
  [_b],
  [[() => Html, 16]], 1
];
export var NewSessionInput$: StaticStructureSchema = [3, n0, _NSI,
  0,
  [],
  []
];
export var NewSessionOutput$: StaticStructureSchema = [3, n0, _NSO,
  0,
  [_b],
  [[() => Html, 16]], 1
];
export var RevokeApprovalWindowInput$: StaticStructureSchema = [3, n0, _RAWI,
  0,
  [_i, _f],
  [[0, 1], [21, 16]], 2
];
export var RevokeApprovalWindowOutput$: StaticStructureSchema = [3, n0, _RAWO,
  0,
  [_l, _b],
  [[0, { [_hH]: _L }], [() => Html, 16]], 2
];
export var RevokeSessionGrantInput$: StaticStructureSchema = [3, n0, _RSGI,
  0,
  [_i, _f],
  [[0, 1], [21, 16]], 2
];
export var RevokeSessionGrantOutput$: StaticStructureSchema = [3, n0, _RSGO,
  0,
  [_l, _b],
  [[0, { [_hH]: _L }], [() => Html, 16]], 2
];
export var SetKillSwitchInput$: StaticStructureSchema = [3, n0, _SKSI,
  0,
  [_f],
  [[21, 16]], 1
];
export var SetKillSwitchOutput$: StaticStructureSchema = [3, n0, _SKSO,
  0,
  [_l, _b],
  [[0, { [_hH]: _L }], [() => Html, 16]], 2
];
export var SetSessionExpiryInput$: StaticStructureSchema = [3, n0, _SSEI,
  0,
  [_i, _f],
  [[0, 1], [21, 16]], 2
];
export var SetSessionExpiryOutput$: StaticStructureSchema = [3, n0, _SSEO,
  0,
  [_l, _b],
  [[0, { [_hH]: _L }], [() => Html, 16]], 2
];
export var SetSessionServicesInput$: StaticStructureSchema = [3, n0, _SSSI,
  0,
  [_i, _f],
  [[0, 1], [21, 16]], 2
];
export var SetSessionServicesOutput$: StaticStructureSchema = [3, n0, _SSSO,
  0,
  [_l, _b],
  [[0, { [_hH]: _L }], [() => Html, 16]], 2
];
export var ApproveProxyRequest$: StaticOperationSchema = [9, n0, _APR,
  { [_h]: ["POST", "/approvals/{id}/approve", 303] }, () => ApproveProxyRequestInput$, () => ApproveProxyRequestOutput$
];
export var ChangeMachine$: StaticOperationSchema = [9, n0, _CM,
  { [_h]: ["POST", "/machines/{id}/{action}", 303] }, () => ChangeMachineInput$, () => ChangeMachineOutput$
];
export var ChangeSecret$: StaticOperationSchema = [9, n0, _CS,
  { [_h]: ["POST", "/secret-changes", 303] }, () => ChangeSecretInput$, () => ChangeSecretOutput$
];
export var ConnectOauthApp$: StaticOperationSchema = [9, n0, _COA,
  { [_h]: ["POST", "/oauth/{id}/connect", 200] }, () => ConnectOauthAppInput$, () => ConnectOauthAppOutput$
];
export var CreateMachine$: StaticOperationSchema = [9, n0, _CMr,
  { [_h]: ["POST", "/machines", 200] }, () => CreateMachineInput$, () => CreateMachineOutput$
];
export var CreateSession$: StaticOperationSchema = [9, n0, _CSr,
  { [_h]: ["POST", "/sessions", 303] }, () => CreateSessionInput$, () => CreateSessionOutput$
];
export var DecideConnection$: StaticOperationSchema = [9, n0, _DC,
  { [_h]: ["POST", "/connect/{id}/{action}", 303] }, () => DecideConnectionInput$, () => DecideConnectionOutput$
];
export var DecideSecretChange$: StaticOperationSchema = [9, n0, _DSC,
  { [_h]: ["POST", "/secret-changes/{id}/decision", 303] }, () => DecideSecretChangeInput$, () => DecideSecretChangeOutput$
];
export var DenyProxyRequest$: StaticOperationSchema = [9, n0, _DPR,
  { [_h]: ["POST", "/approvals/{id}/deny", 303] }, () => DenyProxyRequestInput$, () => DenyProxyRequestOutput$
];
export var DisconnectOauthApp$: StaticOperationSchema = [9, n0, _DOA,
  { [_h]: ["POST", "/oauth/{id}/disconnect", 303] }, () => DisconnectOauthAppInput$, () => DisconnectOauthAppOutput$
];
export var EndSession$: StaticOperationSchema = [9, n0, _ES,
  { [_h]: ["POST", "/sessions/{id}/end", 303] }, () => EndSessionInput$, () => EndSessionOutput$
];
export var FinishOauthConsent$: StaticOperationSchema = [9, n0, _FOC,
  { [_h]: ["GET", "/oauth/{name}/callback", 303] }, () => FinishOauthConsentInput$, () => FinishOauthConsentOutput$
];
export var GetActivity$: StaticOperationSchema = [9, n0, _GA,
  { [_h]: ["GET", "/activity", 200] }, () => GetActivityInput$, () => GetActivityOutput$
];
export var GetApproval$: StaticOperationSchema = [9, n0, _GAe,
  { [_h]: ["GET", "/approvals/{id}", 200] }, () => GetApprovalInput$, () => GetApprovalOutput$
];
export var GetConnection$: StaticOperationSchema = [9, n0, _GC,
  { [_h]: ["GET", "/connect/{id}", 200] }, () => GetConnectionInput$, () => GetConnectionOutput$
];
export var GetOverview$: StaticOperationSchema = [9, n0, _GO,
  { [_h]: ["GET", "/", 200] }, () => GetOverviewInput$, () => GetOverviewOutput$
];
export var GetProxyHealth$: StaticOperationSchema = [9, n0, _GPH,
  { [_h]: ["GET", "/healthz", 200] }, () => GetProxyHealthInput$, () => GetProxyHealthOutput$
];
export var GetSession$: StaticOperationSchema = [9, n0, _GS,
  { [_h]: ["GET", "/sessions/{id}", 200] }, () => GetSessionInput$, () => GetSessionOutput$
];
export var GetSessionToken$: StaticOperationSchema = [9, n0, _GST,
  { [_h]: ["GET", "/sessions/{id}/token", 200] }, () => GetSessionTokenInput$, () => GetSessionTokenOutput$
];
export var GrantSession$: StaticOperationSchema = [9, n0, _GSr,
  { [_h]: ["POST", "/sessions/{id}/grant", 303] }, () => GrantSessionInput$, () => GrantSessionOutput$
];
export var ListMachines$: StaticOperationSchema = [9, n0, _LM,
  { [_h]: ["GET", "/machines", 200] }, () => ListMachinesInput$, () => ListMachinesOutput$
];
export var ListOauthApps$: StaticOperationSchema = [9, n0, _LOA,
  { [_h]: ["GET", "/oauth", 200] }, () => ListOauthAppsInput$, () => ListOauthAppsOutput$
];
export var ListSessions$: StaticOperationSchema = [9, n0, _LS,
  { [_h]: ["GET", "/sessions", 200] }, () => ListSessionsInput$, () => ListSessionsOutput$
];
export var NewSession$: StaticOperationSchema = [9, n0, _NS,
  { [_h]: ["GET", "/session/new", 200] }, () => NewSessionInput$, () => NewSessionOutput$
];
export var RevokeApprovalWindow$: StaticOperationSchema = [9, n0, _RAW,
  { [_h]: ["POST", "/sessions/{id}/windows/revoke", 303] }, () => RevokeApprovalWindowInput$, () => RevokeApprovalWindowOutput$
];
export var RevokeSessionGrant$: StaticOperationSchema = [9, n0, _RSG,
  { [_h]: ["POST", "/sessions/{id}/revoke", 303] }, () => RevokeSessionGrantInput$, () => RevokeSessionGrantOutput$
];
export var SetKillSwitch$: StaticOperationSchema = [9, n0, _SKS,
  { [_h]: ["POST", "/kill-switch", 303] }, () => SetKillSwitchInput$, () => SetKillSwitchOutput$
];
export var SetSessionExpiry$: StaticOperationSchema = [9, n0, _SSE,
  { [_h]: ["POST", "/sessions/{id}/expiry", 303] }, () => SetSessionExpiryInput$, () => SetSessionExpiryOutput$
];
export var SetSessionServices$: StaticOperationSchema = [9, n0, _SSS,
  { [_h]: ["POST", "/sessions/{id}/services", 303] }, () => SetSessionServicesInput$, () => SetSessionServicesOutput$
];
