// smithy-typescript generated code
import { Uint8ArrayBlobAdapter } from "@smithy/core/serde";
import type { MetadataBearer as __MetadataBearer } from "@smithy/types";

import { _ep0, _mw0, command } from "../commandBuilder";
import type { GetActivityInput, GetActivityOutput } from "../models/models_0";
import { GetActivity$ } from "../schemas/schemas_0";

/**
 * @public
 */
export type { __MetadataBearer };
/**
 * @public
 *
 * The input for {@link GetActivityCommand}.
 */
export interface GetActivityCommandInput extends GetActivityInput {}
/**
 * @public
 */
export type GetActivityCommandOutputType = Omit<GetActivityOutput, "body"> & {
  body: Uint8ArrayBlobAdapter;
};

/**
 * @public
 *
 * The output of {@link GetActivityCommand}.
 */
export interface GetActivityCommandOutput extends GetActivityCommandOutputType, __MetadataBearer {}

/**
 * Recorded proxy decisions, newest first. UTC range is [since, until).
 * @example
 * Use a bare-bones client and the command you need to make an API call.
 * ```javascript
 * import { ConsoleServiceClient, GetActivityCommand } from "@boopie/console"; // ES Modules import
 * // const { ConsoleServiceClient, GetActivityCommand } = require("@boopie/console"); // CommonJS import
 * // import type { ConsoleServiceClientConfig } from "@boopie/console";
 * const config = {}; // type is ConsoleServiceClientConfig
 * const client = new ConsoleServiceClient(config);
 * const input = { // GetActivityInput
 *   session: "STRING_VALUE",
 *   service: "STRING_VALUE",
 *   outcome: "STRING_VALUE",
 *   since: "STRING_VALUE",
 *   until: "STRING_VALUE",
 * };
 * const command = new GetActivityCommand(input);
 * const response = await client.send(command);
 * // { // GetActivityOutput
 * //   body: new Uint8Array(), // required
 * // };
 *
 * ```
 *
 * @param GetActivityCommandInput - {@link GetActivityCommandInput}
 * @returns {@link GetActivityCommandOutput}
 * @see {@link GetActivityCommandInput} for command's `input` shape.
 * @see {@link GetActivityCommandOutput} for command's `response` shape.
 * @see {@link ConsoleServiceClientResolvedConfig | config} for ConsoleServiceClient's `config` shape.
 *
 * @throws {@link BadRequest} (client fault)
 *
 * @throws {@link InternalError} (server fault)
 *
 * @throws {@link ConsoleServiceServiceException}
 * <p>Base exception class for all service exceptions from ConsoleService service.</p>
 *
 *
 * @public
 */
export class GetActivityCommand extends command<GetActivityCommandInput, GetActivityCommandOutput>(
  _ep0,
  _mw0,
  "GetActivity",
  GetActivity$
) {
  /** @internal type navigation helper, not in runtime. */
  protected declare static __types: {
    api: {
      input: GetActivityInput;
      output: GetActivityOutput;
    };
    sdk: {
      input: GetActivityCommandInput;
      output: GetActivityCommandOutput;
    };
  };
}
