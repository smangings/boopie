// smithy-typescript generated code
/**
 * @public
 */
export interface ApproveProxyRequestInput {
  id: string | undefined;
  /**
   * No @mediaType. restJson1 then accepts any request Content-Type, including
   * application/x-www-form-urlencoded;charset=UTF-8. The handler still requires
   * the essence application/x-www-form-urlencoded.
   * @public
   */
  form: Uint8Array | undefined;
}

/**
 * @public
 */
export interface ApproveProxyRequestOutput {
  location: string | undefined;
  /**
   * A second service, not more operations on ApprovalService.
   *
   * The phone page and the console are different processes, and both serve
   * `GET /` and `GET /healthz`. One Smithy service cannot bind two operations
   * to the same method and URI, and its generated builder requires every
   * operation to be registered. A second service keeps each binary from
   * stubbing the other's routes.
   * @public
   */
  body: Uint8Array | undefined;
}

/**
 * @public
 */
export interface ChangeMachineInput {
  id: string | undefined;
  /**
   * No @mediaType. restJson1 then accepts any request Content-Type, including
   * application/x-www-form-urlencoded;charset=UTF-8. The handler still requires
   * the essence application/x-www-form-urlencoded.
   * @public
   */
  form: Uint8Array | undefined;

  action: string | undefined;
}

/**
 * @public
 */
export interface ChangeMachineOutput {
  location: string | undefined;
  /**
   * A second service, not more operations on ApprovalService.
   *
   * The phone page and the console are different processes, and both serve
   * `GET /` and `GET /healthz`. One Smithy service cannot bind two operations
   * to the same method and URI, and its generated builder requires every
   * operation to be registered. A second service keeps each binary from
   * stubbing the other's routes.
   * @public
   */
  body: Uint8Array | undefined;
}

/**
 * @public
 */
export interface ChangeSecretInput {
  /**
   * No @mediaType. restJson1 then accepts any request Content-Type, including
   * application/x-www-form-urlencoded;charset=UTF-8. The handler still requires
   * the essence application/x-www-form-urlencoded.
   * @public
   */
  form: Uint8Array | undefined;
}

/**
 * @public
 */
export interface ChangeSecretOutput {
  location: string | undefined;
  /**
   * A second service, not more operations on ApprovalService.
   *
   * The phone page and the console are different processes, and both serve
   * `GET /` and `GET /healthz`. One Smithy service cannot bind two operations
   * to the same method and URI, and its generated builder requires every
   * operation to be registered. A second service keeps each binary from
   * stubbing the other's routes.
   * @public
   */
  body: Uint8Array | undefined;
}

/**
 * @public
 */
export interface ConnectOauthAppInput {
  id: string | undefined;
  /**
   * No @mediaType. restJson1 then accepts any request Content-Type, including
   * application/x-www-form-urlencoded;charset=UTF-8. The handler still requires
   * the essence application/x-www-form-urlencoded.
   * @public
   */
  form: Uint8Array | undefined;
}

/**
 * @public
 */
export interface ConnectOauthAppOutput {
  /**
   * A second service, not more operations on ApprovalService.
   *
   * The phone page and the console are different processes, and both serve
   * `GET /` and `GET /healthz`. One Smithy service cannot bind two operations
   * to the same method and URI, and its generated builder requires every
   * operation to be registered. A second service keeps each binary from
   * stubbing the other's routes.
   * @public
   */
  body: Uint8Array | undefined;
}

/**
 * @public
 */
export interface CreateMachineInput {
  /**
   * No @mediaType. restJson1 then accepts any request Content-Type, including
   * application/x-www-form-urlencoded;charset=UTF-8. The handler still requires
   * the essence application/x-www-form-urlencoded.
   * @public
   */
  form: Uint8Array | undefined;
}

/**
 * @public
 */
export interface CreateMachineOutput {
  /**
   * A second service, not more operations on ApprovalService.
   *
   * The phone page and the console are different processes, and both serve
   * `GET /` and `GET /healthz`. One Smithy service cannot bind two operations
   * to the same method and URI, and its generated builder requires every
   * operation to be registered. A second service keeps each binary from
   * stubbing the other's routes.
   * @public
   */
  body: Uint8Array | undefined;
}

/**
 * @public
 */
export interface CreateSessionInput {
  /**
   * No @mediaType. restJson1 then accepts any request Content-Type, including
   * application/x-www-form-urlencoded;charset=UTF-8. The handler still requires
   * the essence application/x-www-form-urlencoded.
   * @public
   */
  form: Uint8Array | undefined;
}

/**
 * @public
 */
export interface CreateSessionOutput {
  location: string | undefined;
  /**
   * A second service, not more operations on ApprovalService.
   *
   * The phone page and the console are different processes, and both serve
   * `GET /` and `GET /healthz`. One Smithy service cannot bind two operations
   * to the same method and URI, and its generated builder requires every
   * operation to be registered. A second service keeps each binary from
   * stubbing the other's routes.
   * @public
   */
  body: Uint8Array | undefined;
}

/**
 * @public
 */
export interface DecideConnectionInput {
  id: string | undefined;
  /**
   * No @mediaType. restJson1 then accepts any request Content-Type, including
   * application/x-www-form-urlencoded;charset=UTF-8. The handler still requires
   * the essence application/x-www-form-urlencoded.
   * @public
   */
  form: Uint8Array | undefined;

  action: string | undefined;
}

/**
 * @public
 */
export interface DecideConnectionOutput {
  location: string | undefined;
  /**
   * A second service, not more operations on ApprovalService.
   *
   * The phone page and the console are different processes, and both serve
   * `GET /` and `GET /healthz`. One Smithy service cannot bind two operations
   * to the same method and URI, and its generated builder requires every
   * operation to be registered. A second service keeps each binary from
   * stubbing the other's routes.
   * @public
   */
  body: Uint8Array | undefined;
}

/**
 * @public
 */
export interface DecideSecretChangeInput {
  id: string | undefined;
  /**
   * No @mediaType. restJson1 then accepts any request Content-Type, including
   * application/x-www-form-urlencoded;charset=UTF-8. The handler still requires
   * the essence application/x-www-form-urlencoded.
   * @public
   */
  form: Uint8Array | undefined;
}

/**
 * @public
 */
export interface DecideSecretChangeOutput {
  location: string | undefined;
  /**
   * A second service, not more operations on ApprovalService.
   *
   * The phone page and the console are different processes, and both serve
   * `GET /` and `GET /healthz`. One Smithy service cannot bind two operations
   * to the same method and URI, and its generated builder requires every
   * operation to be registered. A second service keeps each binary from
   * stubbing the other's routes.
   * @public
   */
  body: Uint8Array | undefined;
}

/**
 * @public
 */
export interface DenyProxyRequestInput {
  id: string | undefined;
  /**
   * No @mediaType. restJson1 then accepts any request Content-Type, including
   * application/x-www-form-urlencoded;charset=UTF-8. The handler still requires
   * the essence application/x-www-form-urlencoded.
   * @public
   */
  form: Uint8Array | undefined;
}

/**
 * @public
 */
export interface DenyProxyRequestOutput {
  location: string | undefined;
  /**
   * A second service, not more operations on ApprovalService.
   *
   * The phone page and the console are different processes, and both serve
   * `GET /` and `GET /healthz`. One Smithy service cannot bind two operations
   * to the same method and URI, and its generated builder requires every
   * operation to be registered. A second service keeps each binary from
   * stubbing the other's routes.
   * @public
   */
  body: Uint8Array | undefined;
}

/**
 * @public
 */
export interface DisconnectOauthAppInput {
  id: string | undefined;
  /**
   * No @mediaType. restJson1 then accepts any request Content-Type, including
   * application/x-www-form-urlencoded;charset=UTF-8. The handler still requires
   * the essence application/x-www-form-urlencoded.
   * @public
   */
  form: Uint8Array | undefined;
}

/**
 * @public
 */
export interface DisconnectOauthAppOutput {
  location: string | undefined;
  /**
   * A second service, not more operations on ApprovalService.
   *
   * The phone page and the console are different processes, and both serve
   * `GET /` and `GET /healthz`. One Smithy service cannot bind two operations
   * to the same method and URI, and its generated builder requires every
   * operation to be registered. A second service keeps each binary from
   * stubbing the other's routes.
   * @public
   */
  body: Uint8Array | undefined;
}

/**
 * @public
 */
export interface EndSessionInput {
  id: string | undefined;
  /**
   * No @mediaType. restJson1 then accepts any request Content-Type, including
   * application/x-www-form-urlencoded;charset=UTF-8. The handler still requires
   * the essence application/x-www-form-urlencoded.
   * @public
   */
  form: Uint8Array | undefined;
}

/**
 * @public
 */
export interface EndSessionOutput {
  location: string | undefined;
  /**
   * A second service, not more operations on ApprovalService.
   *
   * The phone page and the console are different processes, and both serve
   * `GET /` and `GET /healthz`. One Smithy service cannot bind two operations
   * to the same method and URI, and its generated builder requires every
   * operation to be registered. A second service keeps each binary from
   * stubbing the other's routes.
   * @public
   */
  body: Uint8Array | undefined;
}

/**
 * @public
 */
export interface FinishOauthConsentInput {
  name: string | undefined;
  iss?: string | undefined;
  state?: string | undefined;
  code?: string | undefined;
  error?: string | undefined;
}

/**
 * @public
 */
export interface FinishOauthConsentOutput {
  location: string | undefined;
  /**
   * A second service, not more operations on ApprovalService.
   *
   * The phone page and the console are different processes, and both serve
   * `GET /` and `GET /healthz`. One Smithy service cannot bind two operations
   * to the same method and URI, and its generated builder requires every
   * operation to be registered. A second service keeps each binary from
   * stubbing the other's routes.
   * @public
   */
  body: Uint8Array | undefined;
}

/**
 * @public
 */
export interface GetActivityInput {
  session?: string | undefined;
  service?: string | undefined;
  outcome?: string | undefined;
  since?: string | undefined;
  until?: string | undefined;
}

/**
 * @public
 */
export interface GetActivityOutput {
  /**
   * A second service, not more operations on ApprovalService.
   *
   * The phone page and the console are different processes, and both serve
   * `GET /` and `GET /healthz`. One Smithy service cannot bind two operations
   * to the same method and URI, and its generated builder requires every
   * operation to be registered. A second service keeps each binary from
   * stubbing the other's routes.
   * @public
   */
  body: Uint8Array | undefined;
}

/**
 * @public
 */
export interface GetApprovalInput {
  id: string | undefined;
}

/**
 * @public
 */
export interface GetApprovalOutput {
  /**
   * A second service, not more operations on ApprovalService.
   *
   * The phone page and the console are different processes, and both serve
   * `GET /` and `GET /healthz`. One Smithy service cannot bind two operations
   * to the same method and URI, and its generated builder requires every
   * operation to be registered. A second service keeps each binary from
   * stubbing the other's routes.
   * @public
   */
  body: Uint8Array | undefined;
}

/**
 * @public
 */
export interface GetConnectionInput {
  id: string | undefined;
}

/**
 * @public
 */
export interface GetConnectionOutput {
  /**
   * A second service, not more operations on ApprovalService.
   *
   * The phone page and the console are different processes, and both serve
   * `GET /` and `GET /healthz`. One Smithy service cannot bind two operations
   * to the same method and URI, and its generated builder requires every
   * operation to be registered. A second service keeps each binary from
   * stubbing the other's routes.
   * @public
   */
  body: Uint8Array | undefined;
}

/**
 * @public
 */
export interface GetOverviewInput {}

/**
 * @public
 */
export interface GetOverviewOutput {
  /**
   * A second service, not more operations on ApprovalService.
   *
   * The phone page and the console are different processes, and both serve
   * `GET /` and `GET /healthz`. One Smithy service cannot bind two operations
   * to the same method and URI, and its generated builder requires every
   * operation to be registered. A second service keeps each binary from
   * stubbing the other's routes.
   * @public
   */
  body: Uint8Array | undefined;
}

/**
 * @public
 */
export interface GetProxyHealthInput {}

/**
 * @public
 */
export interface GetProxyHealthOutput {
  /**
   * No @mediaType, so Accept is not checked. Middleware sets text/plain.
   * @public
   */
  body: Uint8Array | undefined;
}

/**
 * @public
 */
export interface GetSessionInput {
  id: string | undefined;
}

/**
 * @public
 */
export interface GetSessionOutput {
  /**
   * A second service, not more operations on ApprovalService.
   *
   * The phone page and the console are different processes, and both serve
   * `GET /` and `GET /healthz`. One Smithy service cannot bind two operations
   * to the same method and URI, and its generated builder requires every
   * operation to be registered. A second service keeps each binary from
   * stubbing the other's routes.
   * @public
   */
  body: Uint8Array | undefined;
}

/**
 * @public
 */
export interface GetSessionTokenInput {
  id: string | undefined;
}

/**
 * @public
 */
export interface GetSessionTokenOutput {
  /**
   * A second service, not more operations on ApprovalService.
   *
   * The phone page and the console are different processes, and both serve
   * `GET /` and `GET /healthz`. One Smithy service cannot bind two operations
   * to the same method and URI, and its generated builder requires every
   * operation to be registered. A second service keeps each binary from
   * stubbing the other's routes.
   * @public
   */
  body: Uint8Array | undefined;
}

/**
 * @public
 */
export interface GrantSessionInput {
  id: string | undefined;
  /**
   * No @mediaType. restJson1 then accepts any request Content-Type, including
   * application/x-www-form-urlencoded;charset=UTF-8. The handler still requires
   * the essence application/x-www-form-urlencoded.
   * @public
   */
  form: Uint8Array | undefined;
}

/**
 * @public
 */
export interface GrantSessionOutput {
  location: string | undefined;
  /**
   * A second service, not more operations on ApprovalService.
   *
   * The phone page and the console are different processes, and both serve
   * `GET /` and `GET /healthz`. One Smithy service cannot bind two operations
   * to the same method and URI, and its generated builder requires every
   * operation to be registered. A second service keeps each binary from
   * stubbing the other's routes.
   * @public
   */
  body: Uint8Array | undefined;
}

/**
 * @public
 */
export interface ListMachinesInput {}

/**
 * @public
 */
export interface ListMachinesOutput {
  /**
   * A second service, not more operations on ApprovalService.
   *
   * The phone page and the console are different processes, and both serve
   * `GET /` and `GET /healthz`. One Smithy service cannot bind two operations
   * to the same method and URI, and its generated builder requires every
   * operation to be registered. A second service keeps each binary from
   * stubbing the other's routes.
   * @public
   */
  body: Uint8Array | undefined;
}

/**
 * @public
 */
export interface ListOauthAppsInput {}

/**
 * @public
 */
export interface ListOauthAppsOutput {
  /**
   * A second service, not more operations on ApprovalService.
   *
   * The phone page and the console are different processes, and both serve
   * `GET /` and `GET /healthz`. One Smithy service cannot bind two operations
   * to the same method and URI, and its generated builder requires every
   * operation to be registered. A second service keeps each binary from
   * stubbing the other's routes.
   * @public
   */
  body: Uint8Array | undefined;
}

/**
 * @public
 */
export interface ListSessionsInput {}

/**
 * @public
 */
export interface ListSessionsOutput {
  /**
   * A second service, not more operations on ApprovalService.
   *
   * The phone page and the console are different processes, and both serve
   * `GET /` and `GET /healthz`. One Smithy service cannot bind two operations
   * to the same method and URI, and its generated builder requires every
   * operation to be registered. A second service keeps each binary from
   * stubbing the other's routes.
   * @public
   */
  body: Uint8Array | undefined;
}

/**
 * @public
 */
export interface NewSessionInput {}

/**
 * @public
 */
export interface NewSessionOutput {
  /**
   * A second service, not more operations on ApprovalService.
   *
   * The phone page and the console are different processes, and both serve
   * `GET /` and `GET /healthz`. One Smithy service cannot bind two operations
   * to the same method and URI, and its generated builder requires every
   * operation to be registered. A second service keeps each binary from
   * stubbing the other's routes.
   * @public
   */
  body: Uint8Array | undefined;
}

/**
 * @public
 */
export interface RevokeApprovalWindowInput {
  id: string | undefined;
  /**
   * No @mediaType. restJson1 then accepts any request Content-Type, including
   * application/x-www-form-urlencoded;charset=UTF-8. The handler still requires
   * the essence application/x-www-form-urlencoded.
   * @public
   */
  form: Uint8Array | undefined;
}

/**
 * @public
 */
export interface RevokeApprovalWindowOutput {
  location: string | undefined;
  /**
   * A second service, not more operations on ApprovalService.
   *
   * The phone page and the console are different processes, and both serve
   * `GET /` and `GET /healthz`. One Smithy service cannot bind two operations
   * to the same method and URI, and its generated builder requires every
   * operation to be registered. A second service keeps each binary from
   * stubbing the other's routes.
   * @public
   */
  body: Uint8Array | undefined;
}

/**
 * @public
 */
export interface RevokeSessionGrantInput {
  id: string | undefined;
  /**
   * No @mediaType. restJson1 then accepts any request Content-Type, including
   * application/x-www-form-urlencoded;charset=UTF-8. The handler still requires
   * the essence application/x-www-form-urlencoded.
   * @public
   */
  form: Uint8Array | undefined;
}

/**
 * @public
 */
export interface RevokeSessionGrantOutput {
  location: string | undefined;
  /**
   * A second service, not more operations on ApprovalService.
   *
   * The phone page and the console are different processes, and both serve
   * `GET /` and `GET /healthz`. One Smithy service cannot bind two operations
   * to the same method and URI, and its generated builder requires every
   * operation to be registered. A second service keeps each binary from
   * stubbing the other's routes.
   * @public
   */
  body: Uint8Array | undefined;
}

/**
 * @public
 */
export interface SetKillSwitchInput {
  /**
   * No @mediaType. restJson1 then accepts any request Content-Type, including
   * application/x-www-form-urlencoded;charset=UTF-8. The handler still requires
   * the essence application/x-www-form-urlencoded.
   * @public
   */
  form: Uint8Array | undefined;
}

/**
 * @public
 */
export interface SetKillSwitchOutput {
  location: string | undefined;
  /**
   * A second service, not more operations on ApprovalService.
   *
   * The phone page and the console are different processes, and both serve
   * `GET /` and `GET /healthz`. One Smithy service cannot bind two operations
   * to the same method and URI, and its generated builder requires every
   * operation to be registered. A second service keeps each binary from
   * stubbing the other's routes.
   * @public
   */
  body: Uint8Array | undefined;
}

/**
 * @public
 */
export interface SetSessionExpiryInput {
  id: string | undefined;
  /**
   * No @mediaType. restJson1 then accepts any request Content-Type, including
   * application/x-www-form-urlencoded;charset=UTF-8. The handler still requires
   * the essence application/x-www-form-urlencoded.
   * @public
   */
  form: Uint8Array | undefined;
}

/**
 * @public
 */
export interface SetSessionExpiryOutput {
  location: string | undefined;
  /**
   * A second service, not more operations on ApprovalService.
   *
   * The phone page and the console are different processes, and both serve
   * `GET /` and `GET /healthz`. One Smithy service cannot bind two operations
   * to the same method and URI, and its generated builder requires every
   * operation to be registered. A second service keeps each binary from
   * stubbing the other's routes.
   * @public
   */
  body: Uint8Array | undefined;
}

/**
 * @public
 */
export interface SetSessionServicesInput {
  id: string | undefined;
  /**
   * No @mediaType. restJson1 then accepts any request Content-Type, including
   * application/x-www-form-urlencoded;charset=UTF-8. The handler still requires
   * the essence application/x-www-form-urlencoded.
   * @public
   */
  form: Uint8Array | undefined;
}

/**
 * @public
 */
export interface SetSessionServicesOutput {
  location: string | undefined;
  /**
   * A second service, not more operations on ApprovalService.
   *
   * The phone page and the console are different processes, and both serve
   * `GET /` and `GET /healthz`. One Smithy service cannot bind two operations
   * to the same method and URI, and its generated builder requires every
   * operation to be registered. A second service keeps each binary from
   * stubbing the other's routes.
   * @public
   */
  body: Uint8Array | undefined;
}
