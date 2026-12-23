// smithy-typescript generated code
import { Uint8ArrayBlobAdapter } from "@smithy/core/serde";
import type { MetadataBearer as __MetadataBearer } from "@smithy/types";

import { _ep0, _mw0, command } from "../commandBuilder";
import type { GetConnectionInput, GetConnectionOutput } from "../models/models_0";
import { GetConnection$ } from "../schemas/schemas_0";

/**
 * @public
 */
export type { __MetadataBearer };
/**
 * @public
 *
 * The input for {@link GetConnectionCommand}.
 */
export interface GetConnectionCommandInput extends GetConnectionInput {}
/**
 * @public
 */
export type GetConnectionCommandOutputType = Omit<GetConnectionOutput, "body"> & {
  body: Uint8ArrayBlobAdapter;
};

/**
 * @public
 *
 * The output of {@link GetConnectionCommand}.
 */
export interface GetConnectionCommandOutput extends GetConnectionCommandOutputType, __MetadataBearer {}

/**
 * @public
 *
 * @example
 * Use a bare-bones client and the command you need to make an API call.
 * ```javascript
 * import { ConsoleServiceClient, GetConnectionCommand } from "@boopie/console"; // ES Modules import
 * // const { ConsoleServiceClient, GetConnectionCommand } = require("@boopie/console"); // CommonJS import
 * // import type { ConsoleServiceClientConfig } from "@boopie/console";
 * const config = {}; // type is ConsoleServiceClientConfig
 * const client = new ConsoleServiceClient(config);
 * const input = { // GetConnectionInput
 *   id: "STRING_VALUE", // required
 * };
 * const command = new GetConnectionCommand(input);
 * const response = await client.send(command);
 * // { // GetConnectionOutput
 * //   body: new Uint8Array(), // required
 * // };
 *
 * ```
 *
 * @param GetConnectionCommandInput - {@link GetConnectionCommandInput}
 * @returns {@link GetConnectionCommandOutput}
 * @see {@link GetConnectionCommandInput} for command's `input` shape.
 * @see {@link GetConnectionCommandOutput} for command's `response` shape.
 * @see {@link ConsoleServiceClientResolvedConfig | config} for ConsoleServiceClient's `config` shape.
 *
 * @throws {@link NotFound} (client fault)
 *
 * @throws {@link ConsoleServiceServiceException}
 * <p>Base exception class for all service exceptions from ConsoleService service.</p>
 *
 *
 */
export class GetConnectionCommand extends command<GetConnectionCommandInput, GetConnectionCommandOutput>(
  _ep0,
  _mw0,
  "GetConnection",
  GetConnection$
) {
  /** @internal type navigation helper, not in runtime. */
  protected declare static __types: {
    api: {
      input: GetConnectionInput;
      output: GetConnectionOutput;
    };
    sdk: {
      input: GetConnectionCommandInput;
      output: GetConnectionCommandOutput;
    };
  };
}
