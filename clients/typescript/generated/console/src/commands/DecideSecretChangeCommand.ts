// smithy-typescript generated code
import { Uint8ArrayBlobAdapter } from "@smithy/core/serde";
import type { BlobPayloadInputTypes, MetadataBearer as __MetadataBearer } from "@smithy/types";

import { _ep0, _mw0, command } from "../commandBuilder";
import type { DecideSecretChangeInput, DecideSecretChangeOutput } from "../models/models_0";
import { DecideSecretChange$ } from "../schemas/schemas_0";

/**
 * @public
 */
export type { __MetadataBearer };
/**
 * @public
 */
export type DecideSecretChangeCommandInputType = Omit<DecideSecretChangeInput, "form"> & {
  form: BlobPayloadInputTypes;
};

/**
 * @public
 *
 * The input for {@link DecideSecretChangeCommand}.
 */
export interface DecideSecretChangeCommandInput extends DecideSecretChangeCommandInputType {}
/**
 * @public
 */
export type DecideSecretChangeCommandOutputType = Omit<DecideSecretChangeOutput, "body"> & {
  body: Uint8ArrayBlobAdapter;
};

/**
 * @public
 *
 * The output of {@link DecideSecretChangeCommand}.
 */
export interface DecideSecretChangeCommandOutput extends DecideSecretChangeCommandOutputType, __MetadataBearer {}

/**
 * @public
 *
 * @example
 * Use a bare-bones client and the command you need to make an API call.
 * ```javascript
 * import { ConsoleServiceClient, DecideSecretChangeCommand } from "@boopie/console"; // ES Modules import
 * // const { ConsoleServiceClient, DecideSecretChangeCommand } = require("@boopie/console"); // CommonJS import
 * // import type { ConsoleServiceClientConfig } from "@boopie/console";
 * const config = {}; // type is ConsoleServiceClientConfig
 * const client = new ConsoleServiceClient(config);
 * const input = { // DecideSecretChangeInput
 *   id: "STRING_VALUE", // required
 *   form: new Uint8Array(), // e.g. Buffer.from("") or new TextEncoder().encode("")   // required
 * };
 * const command = new DecideSecretChangeCommand(input);
 * const response = await client.send(command);
 * // { // DecideSecretChangeOutput
 * //   location: "STRING_VALUE", // required
 * //   body: new Uint8Array(), // required
 * // };
 *
 * ```
 *
 * @param DecideSecretChangeCommandInput - {@link DecideSecretChangeCommandInput}
 * @returns {@link DecideSecretChangeCommandOutput}
 * @see {@link DecideSecretChangeCommandInput} for command's `input` shape.
 * @see {@link DecideSecretChangeCommandOutput} for command's `response` shape.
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
export class DecideSecretChangeCommand extends command<DecideSecretChangeCommandInput, DecideSecretChangeCommandOutput>(
  _ep0,
  _mw0,
  "DecideSecretChange",
  DecideSecretChange$
) {
  /** @internal type navigation helper, not in runtime. */
  protected declare static __types: {
    api: {
      input: DecideSecretChangeInput;
      output: DecideSecretChangeOutput;
    };
    sdk: {
      input: DecideSecretChangeCommandInput;
      output: DecideSecretChangeCommandOutput;
    };
  };
}
