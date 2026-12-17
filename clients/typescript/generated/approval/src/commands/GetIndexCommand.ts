// smithy-typescript generated code
import { Uint8ArrayBlobAdapter } from "@smithy/core/serde";
import type { MetadataBearer as __MetadataBearer } from "@smithy/types";

import { _ep0, _mw0, command } from "../commandBuilder";
import type { GetIndexInput, GetIndexOutput } from "../models/models_0";
import { GetIndex$ } from "../schemas/schemas_0";

/**
 * @public
 */
export type { __MetadataBearer };
/**
 * @public
 *
 * The input for {@link GetIndexCommand}.
 */
export interface GetIndexCommandInput extends GetIndexInput {}
/**
 * @public
 */
export type GetIndexCommandOutputType = Omit<GetIndexOutput, "body"> & {
  body: Uint8ArrayBlobAdapter;
};

/**
 * @public
 *
 * The output of {@link GetIndexCommand}.
 */
export interface GetIndexCommandOutput extends GetIndexCommandOutputType, __MetadataBearer {}

/**
 * @public
 *
 * @example
 * Use a bare-bones client and the command you need to make an API call.
 * ```javascript
 * import { ApprovalServiceClient, GetIndexCommand } from "@boopie/approval"; // ES Modules import
 * // const { ApprovalServiceClient, GetIndexCommand } = require("@boopie/approval"); // CommonJS import
 * // import type { ApprovalServiceClientConfig } from "@boopie/approval";
 * const config = {}; // type is ApprovalServiceClientConfig
 * const client = new ApprovalServiceClient(config);
 * const input = {};
 * const command = new GetIndexCommand(input);
 * const response = await client.send(command);
 * // { // GetIndexOutput
 * //   body: new Uint8Array(), // required
 * // };
 *
 * ```
 *
 * @param GetIndexCommandInput - {@link GetIndexCommandInput}
 * @returns {@link GetIndexCommandOutput}
 * @see {@link GetIndexCommandInput} for command's `input` shape.
 * @see {@link GetIndexCommandOutput} for command's `response` shape.
 * @see {@link ApprovalServiceClientResolvedConfig | config} for ApprovalServiceClient's `config` shape.
 *
 * @throws {@link ApprovalServiceServiceException}
 * <p>Base exception class for all service exceptions from ApprovalService service.</p>
 *
 *
 */
export class GetIndexCommand extends command<GetIndexCommandInput, GetIndexCommandOutput>(
  _ep0,
  _mw0,
  "GetIndex",
  GetIndex$
) {
  /** @internal type navigation helper, not in runtime. */
  protected declare static __types: {
    api: {
      input: {};
      output: GetIndexOutput;
    };
    sdk: {
      input: GetIndexCommandInput;
      output: GetIndexCommandOutput;
    };
  };
}
