// smithy-typescript generated code
/**
 * @public
 */
export interface ApproveRequestInput {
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
export interface ApproveRequestOutput {
  location: string | undefined;
  body: Uint8Array | undefined;
}

/**
 * @public
 */
export interface DenyListAddInput {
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
export interface DenyListAddOutput {
  location: string | undefined;
  body: Uint8Array | undefined;
}

/**
 * @public
 */
export interface DenyListRemoveInput {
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
export interface DenyListRemoveOutput {
  location: string | undefined;
  body: Uint8Array | undefined;
}

/**
 * @public
 */
export interface DenyListRemovePskInput {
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
export interface DenyListRemovePskOutput {
  location: string | undefined;
  body: Uint8Array | undefined;
}

/**
 * @public
 */
export interface DenyRequestInput {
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
export interface DenyRequestOutput {
  location: string | undefined;
  body: Uint8Array | undefined;
}

/**
 * @public
 */
export interface GetHealthInput {}

/**
 * @public
 */
export interface GetHealthOutput {
  /**
   * No @mediaType, so Accept is not checked. Middleware sets text/plain.
   * @public
   */
  body: Uint8Array | undefined;
}

/**
 * @public
 */
export interface GetIndexInput {}

/**
 * @public
 */
export interface GetIndexOutput {
  body: Uint8Array | undefined;
}

/**
 * @public
 */
export interface GetRequestInput {
  id: string | undefined;
}

/**
 * @public
 */
export interface GetRequestOutput {
  body: Uint8Array | undefined;
}

/**
 * @public
 */
export interface RevokeWindowInput {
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
export interface RevokeWindowOutput {
  location: string | undefined;
  body: Uint8Array | undefined;
}
