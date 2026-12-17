// smithy-typescript generated code
import { Uint8ArrayBlobAdapter } from "@smithy/core/serde";
import type { MetadataBearer as __MetadataBearer } from "@smithy/types";

import { _ep0, _mw0, command } from "../commandBuilder";
import type { GetOverviewInput, GetOverviewOutput } from "../models/models_0";
import { GetOverview$ } from "../schemas/schemas_0";

/**
 * @public
 */
export type { __MetadataBearer };
/**
 * @public
 *
 * The input for {@link GetOverviewCommand}.
 */
export interface GetOverviewCommandInput extends GetOverviewInput {}
/**
 * @public
 */
export type GetOverviewCommandOutputType = Omit<GetOverviewOutput, "body"> & {
  body: Uint8ArrayBlobAdapter;
};

/**
 * @public
 *
 * The output of {@link GetOverviewCommand}.
 */
export interface GetOverviewCommandOutput extends GetOverviewCommandOutputType, __MetadataBearer {}

/**
 * @public
 *
 * @example
 * Use a bare-bones client and the command you need to make an API call.
 * ```javascript
 * import { ConsoleServiceClient, GetOverviewCommand } from "@boopie/console"; // ES Modules import
 * // const { ConsoleServiceClient, GetOverviewCommand } = require("@boopie/console"); // CommonJS import
 * // import type { ConsoleServiceClientConfig } from "@boopie/console";
 * const config = {}; // type is ConsoleServiceClientConfig
 * const client = new ConsoleServiceClient(config);
 * const input = {};
 * const command = new GetOverviewCommand(input);
 * const response = await client.send(command);
 * // { // GetOverviewOutput
 * //   body: new Uint8Array(), // required
 * // };
 *
 * ```
 *
 * @param GetOverviewCommandInput - {@link GetOverviewCommandInput}
 * @returns {@link GetOverviewCommandOutput}
 * @see {@link GetOverviewCommandInput} for command's `input` shape.
 * @see {@link GetOverviewCommandOutput} for command's `response` shape.
 * @see {@link ConsoleServiceClientResolvedConfig | config} for ConsoleServiceClient's `config` shape.
 *
 * @throws {@link ConsoleServiceServiceException}
 * <p>Base exception class for all service exceptions from ConsoleService service.</p>
 *
 *
 */
export class GetOverviewCommand extends command<GetOverviewCommandInput, GetOverviewCommandOutput>(
  _ep0,
  _mw0,
  "GetOverview",
  GetOverview$
) {
  /** @internal type navigation helper, not in runtime. */
  protected declare static __types: {
    api: {
      input: {};
      output: GetOverviewOutput;
    };
    sdk: {
      input: GetOverviewCommandInput;
      output: GetOverviewCommandOutput;
    };
  };
}
