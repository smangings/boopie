// smithy-typescript generated code
import { Uint8ArrayBlobAdapter } from "@smithy/core/serde";
import type { BlobPayloadInputTypes, MetadataBearer as __MetadataBearer } from "@smithy/types";

import { _ep0, _mw0, command } from "../commandBuilder";
import type { SetSessionExpiryInput, SetSessionExpiryOutput } from "../models/models_0";
import { SetSessionExpiry$ } from "../schemas/schemas_0";

/**
 * @public
 */
export type { __MetadataBearer };
/**
 * @public
 */
export type SetSessionExpiryCommandInputType = Omit<SetSessionExpiryInput, "form"> & {
  form: BlobPayloadInputTypes;
};

/**
 * @public
 *
 * The input for {@link SetSessionExpiryCommand}.
 */
export interface SetSessionExpiryCommandInput extends SetSessionExpiryCommandInputType {}
/**
 * @public
 */
export type SetSessionExpiryCommandOutputType = Omit<SetSessionExpiryOutput, "body"> & {
  body: Uint8ArrayBlobAdapter;
};

/**
 * @public
 *
 * The output of {@link SetSessionExpiryCommand}.
 */
export interface SetSessionExpiryCommandOutput extends SetSessionExpiryCommandOutputType, __MetadataBearer {}

/**
 * @public
 *
 * @example
 * Use a bare-bones client and the command you need to make an API call.
 * ```javascript
 * import { ConsoleServiceClient, SetSessionExpiryCommand } from "@boopie/console"; // ES Modules import
 * // const { ConsoleServiceClient, SetSessionExpiryCommand } = require("@boopie/console"); // CommonJS import
 * // import type { ConsoleServiceClientConfig } from "@boopie/console";
 * const config = {}; // type is ConsoleServiceClientConfig
 * const client = new ConsoleServiceClient(config);
 * const input = { // SetSessionExpiryInput
 *   id: "STRING_VALUE", // required
 *   form: new Uint8Array(), // e.g. Buffer.from("") or new TextEncoder().encode("")   // required
 * };
 * const command = new SetSessionExpiryCommand(input);
 * const response = await client.send(command);
 * // { // SetSessionExpiryOutput
 * //   location: "STRING_VALUE", // required
 * //   body: new Uint8Array(), // required
 * // };
 *
 * ```
 *
 * @param SetSessionExpiryCommandInput - {@link SetSessionExpiryCommandInput}
 * @returns {@link SetSessionExpiryCommandOutput}
 * @see {@link SetSessionExpiryCommandInput} for command's `input` shape.
 * @see {@link SetSessionExpiryCommandOutput} for command's `response` shape.
 * @see {@link ConsoleServiceClientResolvedConfig | config} for ConsoleServiceClient's `config` shape.
 *
 * @throws {@link Forbidden} (client fault)
 *
 * @throws {@link NotFound} (client fault)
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
export class SetSessionExpiryCommand extends command<SetSessionExpiryCommandInput, SetSessionExpiryCommandOutput>(
  _ep0,
  _mw0,
  "SetSessionExpiry",
  SetSessionExpiry$
) {
  /** @internal type navigation helper, not in runtime. */
  protected declare static __types: {
    api: {
      input: SetSessionExpiryInput;
      output: SetSessionExpiryOutput;
    };
    sdk: {
      input: SetSessionExpiryCommandInput;
      output: SetSessionExpiryCommandOutput;
    };
  };
}
