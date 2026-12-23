// smithy-typescript generated code
import { makeBuilder } from "@smithy/core/client";
import { getEndpointPlugin } from "@smithy/core/endpoints";
import type { EndpointParameterInstructions } from "@smithy/types";

import type {
  ApprovalServiceClientResolvedConfig,
  ServiceInputTypes,
  ServiceOutputTypes,
} from "./ApprovalServiceClient";
import { commonParams } from "./endpoint/EndpointParameters";


/**
 * @internal
 */
export const command = makeBuilder<ApprovalServiceClientResolvedConfig, ServiceInputTypes, ServiceOutputTypes>(commonParams, "ApprovalService", "ApprovalServiceClient", getEndpointPlugin);

/**
 * @internal
 */
export const _ep0: EndpointParameterInstructions = {};

/**
 * @internal
 */
export const _mw0 = (Command: any, cs: any, config: any, o: any) => [
];
