// smithy-typescript generated code
import { Uint8ArrayBlobAdapter } from "@smithy/core/serde";
import type { MetadataBearer as __MetadataBearer } from "@smithy/types";

import { _ep0, _mw0, command } from "../commandBuilder";
import type { GetRequestInput, GetRequestOutput } from "../models/models_0";
import { GetRequest$ } from "../schemas/schemas_0";

/**
 * @public
 */
export type { __MetadataBearer };
/**
 * @public
 *
 * The input for {@link GetRequestCommand}.
 */
export interface GetRequestCommandInput extends GetRequestInput {}
/**
 * @public
 */
export type GetRequestCommandOutputType = Omit<GetRequestOutput, "body"> & {
  body: Uint8ArrayBlobAdapter;
};

/**
 * @public
 *
 * The output of {@link GetRequestCommand}.
 */
export interface GetRequestCommandOutput extends GetRequestCommandOutputType, __MetadataBearer {}

/**
 * @public
 *
 * @example
 * Use a bare-bones client and the command you need to make an API call.
 * ```javascript
 * import { ApprovalServiceClient, GetRequestCommand } from "@boopie/approval"; // ES Modules import
 * // const { ApprovalServiceClient, GetRequestCommand } = require("@boopie/approval"); // CommonJS import
 * // import type { ApprovalServiceClientConfig } from "@boopie/approval";
 * const config = {}; // type is ApprovalServiceClientConfig
 * const client = new ApprovalServiceClient(config);
 * const input = { // GetRequestInput
 *   id: "STRING_VALUE", // required
 * };
 * const command = new GetRequestCommand(input);
 * const response = await client.send(command);
 * // { // GetRequestOutput
 * //   body: new Uint8Array(), // required
 * // };
 *
 * ```
 *
 * @param GetRequestCommandInput - {@link GetRequestCommandInput}
 * @returns {@link GetRequestCommandOutput}
 * @see {@link GetRequestCommandInput} for command's `input` shape.
 * @see {@link GetRequestCommandOutput} for command's `response` shape.
 * @see {@link ApprovalServiceClientResolvedConfig | config} for ApprovalServiceClient's `config` shape.
 *
 * @throws {@link NotFound} (client fault)
 *
 * @throws {@link ApprovalServiceServiceException}
 * <p>Base exception class for all service exceptions from ApprovalService service.</p>
 *
 *
 */
export class GetRequestCommand extends command<GetRequestCommandInput, GetRequestCommandOutput>(
  _ep0,
  _mw0,
  "GetRequest",
  GetRequest$
) {
  /** @internal type navigation helper, not in runtime. */
  protected declare static __types: {
    api: {
      input: GetRequestInput;
      output: GetRequestOutput;
    };
    sdk: {
      input: GetRequestCommandInput;
      output: GetRequestCommandOutput;
    };
  };
}
