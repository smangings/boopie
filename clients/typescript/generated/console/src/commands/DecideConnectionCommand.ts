// smithy-typescript generated code
import { Uint8ArrayBlobAdapter } from "@smithy/core/serde";
import type { BlobPayloadInputTypes, MetadataBearer as __MetadataBearer } from "@smithy/types";

import { _ep0, _mw0, command } from "../commandBuilder";
import type { DecideConnectionInput, DecideConnectionOutput } from "../models/models_0";
import { DecideConnection$ } from "../schemas/schemas_0";

/**
 * @public
 */
export type { __MetadataBearer };
/**
 * @public
 */
export type DecideConnectionCommandInputType = Omit<DecideConnectionInput, "form"> & {
  form: BlobPayloadInputTypes;
};

/**
 * @public
 *
 * The input for {@link DecideConnectionCommand}.
 */
export interface DecideConnectionCommandInput extends DecideConnectionCommandInputType {}
/**
 * @public
 */
export type DecideConnectionCommandOutputType = Omit<DecideConnectionOutput, "body"> & {
  body: Uint8ArrayBlobAdapter;
};

/**
 * @public
 *
 * The output of {@link DecideConnectionCommand}.
 */
export interface DecideConnectionCommandOutput extends DecideConnectionCommandOutputType, __MetadataBearer {}

/**
 * @public
 *
 * @example
 * Use a bare-bones client and the command you need to make an API call.
 * ```javascript
 * import { ConsoleServiceClient, DecideConnectionCommand } from "@boopie/console"; // ES Modules import
 * // const { ConsoleServiceClient, DecideConnectionCommand } = require("@boopie/console"); // CommonJS import
 * // import type { ConsoleServiceClientConfig } from "@boopie/console";
 * const config = {}; // type is ConsoleServiceClientConfig
 * const client = new ConsoleServiceClient(config);
 * const input = { // DecideConnectionInput
 *   id: "STRING_VALUE", // required
 *   form: new Uint8Array(), // e.g. Buffer.from("") or new TextEncoder().encode("")   // required
 *   action: "STRING_VALUE", // required
 * };
 * const command = new DecideConnectionCommand(input);
 * const response = await client.send(command);
 * // { // DecideConnectionOutput
 * //   location: "STRING_VALUE", // required
 * //   body: new Uint8Array(), // required
 * // };
 *
 * ```
 *
 * @param DecideConnectionCommandInput - {@link DecideConnectionCommandInput}
 * @returns {@link DecideConnectionCommandOutput}
 * @see {@link DecideConnectionCommandInput} for command's `input` shape.
 * @see {@link DecideConnectionCommandOutput} for command's `response` shape.
 * @see {@link ConsoleServiceClientResolvedConfig | config} for ConsoleServiceClient's `config` shape.
 *
 * @throws {@link Forbidden} (client fault)
 *
 * @throws {@link BadRequest} (client fault)
 *
 * @throws {@link InternalError} (server fault)
 *
 * @throws {@link ConsoleServiceServiceException}
 * <p>Base exception class for all service exceptions from ConsoleService service.</p>
 *
 *
 */
export class DecideConnectionCommand extends command<DecideConnectionCommandInput, DecideConnectionCommandOutput>(
  _ep0,
  _mw0,
  "DecideConnection",
  DecideConnection$
) {
  /** @internal type navigation helper, not in runtime. */
  protected declare static __types: {
    api: {
      input: DecideConnectionInput;
      output: DecideConnectionOutput;
    };
    sdk: {
      input: DecideConnectionCommandInput;
      output: DecideConnectionCommandOutput;
    };
  };
}
