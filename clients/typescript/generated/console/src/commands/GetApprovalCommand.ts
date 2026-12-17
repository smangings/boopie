// smithy-typescript generated code
import { Uint8ArrayBlobAdapter } from "@smithy/core/serde";
import type { MetadataBearer as __MetadataBearer } from "@smithy/types";

import { _ep0, _mw0, command } from "../commandBuilder";
import type { GetApprovalInput, GetApprovalOutput } from "../models/models_0";
import { GetApproval$ } from "../schemas/schemas_0";

/**
 * @public
 */
export type { __MetadataBearer };
/**
 * @public
 *
 * The input for {@link GetApprovalCommand}.
 */
export interface GetApprovalCommandInput extends GetApprovalInput {}
/**
 * @public
 */
export type GetApprovalCommandOutputType = Omit<GetApprovalOutput, "body"> & {
  body: Uint8ArrayBlobAdapter;
};

/**
 * @public
 *
 * The output of {@link GetApprovalCommand}.
 */
export interface GetApprovalCommandOutput extends GetApprovalCommandOutputType, __MetadataBearer {}

/**
 * @public
 *
 * @example
 * Use a bare-bones client and the command you need to make an API call.
 * ```javascript
 * import { ConsoleServiceClient, GetApprovalCommand } from "@boopie/console"; // ES Modules import
 * // const { ConsoleServiceClient, GetApprovalCommand } = require("@boopie/console"); // CommonJS import
 * // import type { ConsoleServiceClientConfig } from "@boopie/console";
 * const config = {}; // type is ConsoleServiceClientConfig
 * const client = new ConsoleServiceClient(config);
 * const input = { // GetApprovalInput
 *   id: "STRING_VALUE", // required
 * };
 * const command = new GetApprovalCommand(input);
 * const response = await client.send(command);
 * // { // GetApprovalOutput
 * //   body: new Uint8Array(), // required
 * // };
 *
 * ```
 *
 * @param GetApprovalCommandInput - {@link GetApprovalCommandInput}
 * @returns {@link GetApprovalCommandOutput}
 * @see {@link GetApprovalCommandInput} for command's `input` shape.
 * @see {@link GetApprovalCommandOutput} for command's `response` shape.
 * @see {@link ConsoleServiceClientResolvedConfig | config} for ConsoleServiceClient's `config` shape.
 *
 * @throws {@link NotFound} (client fault)
 *
 * @throws {@link ConsoleServiceServiceException}
 * <p>Base exception class for all service exceptions from ConsoleService service.</p>
 *
 *
 */
export class GetApprovalCommand extends command<GetApprovalCommandInput, GetApprovalCommandOutput>(
  _ep0,
  _mw0,
  "GetApproval",
  GetApproval$
) {
  /** @internal type navigation helper, not in runtime. */
  protected declare static __types: {
    api: {
      input: GetApprovalInput;
      output: GetApprovalOutput;
    };
    sdk: {
      input: GetApprovalCommandInput;
      output: GetApprovalCommandOutput;
    };
  };
}
