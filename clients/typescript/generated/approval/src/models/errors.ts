// smithy-typescript generated code
import type { ExceptionOptionType as __ExceptionOptionType } from "@smithy/core/client";

import { ApprovalServiceServiceException as __BaseException } from "./ApprovalServiceServiceException";

/**
 * @public
 */
export class BadRequest extends __BaseException {
  public static readonly shapeId: string = "com.smangings.boopie#BadRequest";
  readonly name = "BadRequest" as const;
  readonly $fault = "client" as const;
  /**
   * @internal
   */
  constructor(opts: __ExceptionOptionType<BadRequest, __BaseException>) {
    super({
      name: "BadRequest",
      $fault: "client",
      ...opts,
    });
    Object.setPrototypeOf(this, BadRequest.prototype);
  }
}

/**
 * @public
 */
export class Forbidden extends __BaseException {
  public static readonly shapeId: string = "com.smangings.boopie#Forbidden";
  readonly name = "Forbidden" as const;
  readonly $fault = "client" as const;
  /**
   * @internal
   */
  constructor(opts: __ExceptionOptionType<Forbidden, __BaseException>) {
    super({
      name: "Forbidden",
      $fault: "client",
      ...opts,
    });
    Object.setPrototypeOf(this, Forbidden.prototype);
  }
}

/**
 * @public
 */
export class InternalError extends __BaseException {
  public static readonly shapeId: string = "com.smangings.boopie#InternalError";
  readonly name = "InternalError" as const;
  readonly $fault = "server" as const;
  /**
   * @internal
   */
  constructor(opts: __ExceptionOptionType<InternalError, __BaseException>) {
    super({
      name: "InternalError",
      $fault: "server",
      ...opts,
    });
    Object.setPrototypeOf(this, InternalError.prototype);
  }
}

/**
 * @public
 */
export class NotFound extends __BaseException {
  public static readonly shapeId: string = "com.smangings.boopie#NotFound";
  readonly name = "NotFound" as const;
  readonly $fault = "client" as const;
  /**
   * @internal
   */
  constructor(opts: __ExceptionOptionType<NotFound, __BaseException>) {
    super({
      name: "NotFound",
      $fault: "client",
      ...opts,
    });
    Object.setPrototypeOf(this, NotFound.prototype);
  }
}
