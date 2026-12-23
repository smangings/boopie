// smithy-typescript generated code
import { Uint8ArrayBlobAdapter } from "@smithy/core/serde";
import type { BlobPayloadInputTypes, MetadataBearer as __MetadataBearer } from "@smithy/types";

import { _ep0, _mw0, command } from "../commandBuilder";
import type { ChangeMachineInput, ChangeMachineOutput } from "../models/models_0";
import { ChangeMachine$ } from "../schemas/schemas_0";

/**
 * @public
 */
export type { __MetadataBearer };
/**
 * @public
 */
export type ChangeMachineCommandInputType = Omit<ChangeMachineInput, "form"> & {
  form: BlobPayloadInputTypes;
};

/**
 * @public
 *
 * The input for {@link ChangeMachineCommand}.
 */
export interface ChangeMachineCommandInput extends ChangeMachineCommandInputType {}
/**
 * @public
 */
export type ChangeMachineCommandOutputType = Omit<ChangeMachineOutput, "body"> & {
  body: Uint8ArrayBlobAdapter;
};

/**
 * @public
 *
 * The output of {@link ChangeMachineCommand}.
 */
export interface ChangeMachineCommandOutput extends ChangeMachineCommandOutputType, __MetadataBearer {}

/**
 * @public
 *
 * @example
 * Use a bare-bones client and the command you need to make an API call.
 * ```javascript
 * import { ConsoleServiceClient, ChangeMachineCommand } from "@boopie/console"; // ES Modules import
 * // const { ConsoleServiceClient, ChangeMachineCommand } = require("@boopie/console"); // CommonJS import
 * // import type { ConsoleServiceClientConfig } from "@boopie/console";
 * const config = {}; // type is ConsoleServiceClientConfig
 * const client = new ConsoleServiceClient(config);
 * const input = { // ChangeMachineInput
 *   id: "STRING_VALUE", // required
 *   form: new Uint8Array(), // e.g. Buffer.from("") or new TextEncoder().encode("")   // required
 *   action: "STRING_VALUE", // required
 * };
 * const command = new ChangeMachineCommand(input);
 * const response = await client.send(command);
 * // { // ChangeMachineOutput
 * //   location: "STRING_VALUE", // required
 * //   body: new Uint8Array(), // required
 * // };
 *
 * ```
 *
 * @param ChangeMachineCommandInput - {@link ChangeMachineCommandInput}
 * @returns {@link ChangeMachineCommandOutput}
 * @see {@link ChangeMachineCommandInput} for command's `input` shape.
 * @see {@link ChangeMachineCommandOutput} for command's `response` shape.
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
export class ChangeMachineCommand extends command<ChangeMachineCommandInput, ChangeMachineCommandOutput>(
  _ep0,
  _mw0,
  "ChangeMachine",
  ChangeMachine$
) {
  /** @internal type navigation helper, not in runtime. */
  protected declare static __types: {
    api: {
      input: ChangeMachineInput;
      output: ChangeMachineOutput;
    };
    sdk: {
      input: ChangeMachineCommandInput;
      output: ChangeMachineCommandOutput;
    };
  };
}
