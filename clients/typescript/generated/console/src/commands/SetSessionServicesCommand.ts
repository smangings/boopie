// smithy-typescript generated code
import { Uint8ArrayBlobAdapter } from "@smithy/core/serde";
import type { BlobPayloadInputTypes, MetadataBearer as __MetadataBearer } from "@smithy/types";

import { _ep0, _mw0, command } from "../commandBuilder";
import type { SetSessionServicesInput, SetSessionServicesOutput } from "../models/models_0";
import { SetSessionServices$ } from "../schemas/schemas_0";

/**
 * @public
 */
export type { __MetadataBearer };
/**
 * @public
 */
export type SetSessionServicesCommandInputType = Omit<SetSessionServicesInput, "form"> & {
  form: BlobPayloadInputTypes;
};

/**
 * @public
 *
 * The input for {@link SetSessionServicesCommand}.
 */
export interface SetSessionServicesCommandInput extends SetSessionServicesCommandInputType {}
/**
 * @public
 */
export type SetSessionServicesCommandOutputType = Omit<SetSessionServicesOutput, "body"> & {
  body: Uint8ArrayBlobAdapter;
};

/**
 * @public
 *
 * The output of {@link SetSessionServicesCommand}.
 */
export interface SetSessionServicesCommandOutput extends SetSessionServicesCommandOutputType, __MetadataBearer {}

/**
 * @public
 *
 * @example
 * Use a bare-bones client and the command you need to make an API call.
 * ```javascript
 * import { ConsoleServiceClient, SetSessionServicesCommand } from "@boopie/console"; // ES Modules import
 * // const { ConsoleServiceClient, SetSessionServicesCommand } = require("@boopie/console"); // CommonJS import
 * // import type { ConsoleServiceClientConfig } from "@boopie/console";
 * const config = {}; // type is ConsoleServiceClientConfig
 * const client = new ConsoleServiceClient(config);
 * const input = { // SetSessionServicesInput
 *   id: "STRING_VALUE", // required
 *   form: new Uint8Array(), // e.g. Buffer.from("") or new TextEncoder().encode("")   // required
 * };
 * const command = new SetSessionServicesCommand(input);
 * const response = await client.send(command);
 * // { // SetSessionServicesOutput
 * //   location: "STRING_VALUE", // required
 * //   body: new Uint8Array(), // required
 * // };
 *
 * ```
 *
 * @param SetSessionServicesCommandInput - {@link SetSessionServicesCommandInput}
 * @returns {@link SetSessionServicesCommandOutput}
 * @see {@link SetSessionServicesCommandInput} for command's `input` shape.
 * @see {@link SetSessionServicesCommandOutput} for command's `response` shape.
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
export class SetSessionServicesCommand extends command<SetSessionServicesCommandInput, SetSessionServicesCommandOutput>(
  _ep0,
  _mw0,
  "SetSessionServices",
  SetSessionServices$
) {
  /** @internal type navigation helper, not in runtime. */
  protected declare static __types: {
    api: {
      input: SetSessionServicesInput;
      output: SetSessionServicesOutput;
    };
    sdk: {
      input: SetSessionServicesCommandInput;
      output: SetSessionServicesCommandOutput;
    };
  };
}
