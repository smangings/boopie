// smithy-typescript generated code
import { Uint8ArrayBlobAdapter } from "@smithy/core/serde";
import type { MetadataBearer as __MetadataBearer } from "@smithy/types";

import { _ep0, _mw0, command } from "../commandBuilder";
import type { GetProxyHealthInput, GetProxyHealthOutput } from "../models/models_0";
import { GetProxyHealth$ } from "../schemas/schemas_0";

/**
 * @public
 */
export type { __MetadataBearer };
/**
 * @public
 *
 * The input for {@link GetProxyHealthCommand}.
 */
export interface GetProxyHealthCommandInput extends GetProxyHealthInput {}
/**
 * @public
 */
export type GetProxyHealthCommandOutputType = Omit<GetProxyHealthOutput, "body"> & {
  body: Uint8ArrayBlobAdapter;
};

/**
 * @public
 *
 * The output of {@link GetProxyHealthCommand}.
 */
export interface GetProxyHealthCommandOutput extends GetProxyHealthCommandOutputType, __MetadataBearer {}

/**
 * @public
 *
 * @example
 * Use a bare-bones client and the command you need to make an API call.
 * ```javascript
 * import { ConsoleServiceClient, GetProxyHealthCommand } from "@boopie/console"; // ES Modules import
 * // const { ConsoleServiceClient, GetProxyHealthCommand } = require("@boopie/console"); // CommonJS import
 * // import type { ConsoleServiceClientConfig } from "@boopie/console";
 * const config = {}; // type is ConsoleServiceClientConfig
 * const client = new ConsoleServiceClient(config);
 * const input = {};
 * const command = new GetProxyHealthCommand(input);
 * const response = await client.send(command);
 * // { // GetProxyHealthOutput
 * //   body: new Uint8Array(), // required
 * // };
 *
 * ```
 *
 * @param GetProxyHealthCommandInput - {@link GetProxyHealthCommandInput}
 * @returns {@link GetProxyHealthCommandOutput}
 * @see {@link GetProxyHealthCommandInput} for command's `input` shape.
 * @see {@link GetProxyHealthCommandOutput} for command's `response` shape.
 * @see {@link ConsoleServiceClientResolvedConfig | config} for ConsoleServiceClient's `config` shape.
 *
 * @throws {@link ConsoleServiceServiceException}
 * <p>Base exception class for all service exceptions from ConsoleService service.</p>
 *
 *
 */
export class GetProxyHealthCommand extends command<GetProxyHealthCommandInput, GetProxyHealthCommandOutput>(
  _ep0,
  _mw0,
  "GetProxyHealth",
  GetProxyHealth$
) {
  /** @internal type navigation helper, not in runtime. */
  protected declare static __types: {
    api: {
      input: {};
      output: GetProxyHealthOutput;
    };
    sdk: {
      input: GetProxyHealthCommandInput;
      output: GetProxyHealthCommandOutput;
    };
  };
}
