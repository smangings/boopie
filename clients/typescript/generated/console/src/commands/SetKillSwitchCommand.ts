// smithy-typescript generated code
import { Uint8ArrayBlobAdapter } from "@smithy/core/serde";
import type { BlobPayloadInputTypes, MetadataBearer as __MetadataBearer } from "@smithy/types";

import { _ep0, _mw0, command } from "../commandBuilder";
import type { SetKillSwitchInput, SetKillSwitchOutput } from "../models/models_0";
import { SetKillSwitch$ } from "../schemas/schemas_0";

/**
 * @public
 */
export type { __MetadataBearer };
/**
 * @public
 */
export type SetKillSwitchCommandInputType = Omit<SetKillSwitchInput, "form"> & {
  form: BlobPayloadInputTypes;
};

/**
 * @public
 *
 * The input for {@link SetKillSwitchCommand}.
 */
export interface SetKillSwitchCommandInput extends SetKillSwitchCommandInputType {}
/**
 * @public
 */
export type SetKillSwitchCommandOutputType = Omit<SetKillSwitchOutput, "body"> & {
  body: Uint8ArrayBlobAdapter;
};

/**
 * @public
 *
 * The output of {@link SetKillSwitchCommand}.
 */
export interface SetKillSwitchCommandOutput extends SetKillSwitchCommandOutputType, __MetadataBearer {}

/**
 * Pause at the overview's switch revision. Resume requires the operator socket.
 * @example
 * Use a bare-bones client and the command you need to make an API call.
 * ```javascript
 * import { ConsoleServiceClient, SetKillSwitchCommand } from "@boopie/console"; // ES Modules import
 * // const { ConsoleServiceClient, SetKillSwitchCommand } = require("@boopie/console"); // CommonJS import
 * // import type { ConsoleServiceClientConfig } from "@boopie/console";
 * const config = {}; // type is ConsoleServiceClientConfig
 * const client = new ConsoleServiceClient(config);
 * const input = { // SetKillSwitchInput
 *   form: new Uint8Array(), // e.g. Buffer.from("") or new TextEncoder().encode("")   // required
 * };
 * const command = new SetKillSwitchCommand(input);
 * const response = await client.send(command);
 * // { // SetKillSwitchOutput
 * //   location: "STRING_VALUE", // required
 * //   body: new Uint8Array(), // required
 * // };
 *
 * ```
 *
 * @param SetKillSwitchCommandInput - {@link SetKillSwitchCommandInput}
 * @returns {@link SetKillSwitchCommandOutput}
 * @see {@link SetKillSwitchCommandInput} for command's `input` shape.
 * @see {@link SetKillSwitchCommandOutput} for command's `response` shape.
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
 * @public
 */
export class SetKillSwitchCommand extends command<SetKillSwitchCommandInput, SetKillSwitchCommandOutput>(
  _ep0,
  _mw0,
  "SetKillSwitch",
  SetKillSwitch$
) {
  /** @internal type navigation helper, not in runtime. */
  protected declare static __types: {
    api: {
      input: SetKillSwitchInput;
      output: SetKillSwitchOutput;
    };
    sdk: {
      input: SetKillSwitchCommandInput;
      output: SetKillSwitchCommandOutput;
    };
  };
}
