/**
 * boopie clients. The service clients are the subpaths `boopie-client/approval`
 * (the phone page) and `boopie-client/console` (the admin page); this entry
 * point holds what both share.
 */

export { forms, formFields, Payload, ServiceError, TransportError, VERSION } from "./runtime.ts";
export type { CallOptions, ClientOptions, FormInput, HeaderSource, PageForm } from "./runtime.ts";
