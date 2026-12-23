// smithy-typescript generated code
import { Uint8ArrayBlobAdapter } from "@smithy/core/serde";
import type { BlobPayloadInputTypes, MetadataBearer as __MetadataBearer } from "@smithy/types";

import { _ep0, _mw0, command } from "../commandBuilder";
import type { DisconnectOauthAppInput, DisconnectOauthAppOutput } from "../models/models_0";
import { DisconnectOauthApp$ } from "../schemas/schemas_0";

/**
 * @public
 */
export type { __MetadataBearer };
/**
 * @public
 */
export type DisconnectOauthAppCommandInputType = Omit<DisconnectOauthAppInput, "form"> & {
  form: BlobPayloadInputTypes;
};

/**
 * @public
 *
 * The input for {@link DisconnectOauthAppCommand}.
 */
export interface DisconnectOauthAppCommandInput extends DisconnectOauthAppCommandInputType {}
/**
 * @public
 */
export type DisconnectOauthAppCommandOutputType = Omit<DisconnectOauthAppOutput, "body"> & {
  body: Uint8ArrayBlobAdapter;
};

/**
 * @public
 *
 * The output of {@link DisconnectOauthAppCommand}.
 */
export interface DisconnectOauthAppCommandOutput extends DisconnectOauthAppCommandOutputType, __MetadataBearer {}

/**
 * @public
 *
 * @example
 * Use a bare-bones client and the command you need to make an API call.
 * ```javascript
 * import { ConsoleServiceClient, DisconnectOauthAppCommand } from "@boopie/console"; // ES Modules import
 * // const { ConsoleServiceClient, DisconnectOauthAppCommand } = require("@boopie/console"); // CommonJS import
 * // import type { ConsoleServiceClientConfig } from "@boopie/console";
 * const config = {}; // type is ConsoleServiceClientConfig
 * const client = new ConsoleServiceClient(config);
 * const input = { // DisconnectOauthAppInput
 *   id: "STRING_VALUE", // required
 *   form: new Uint8Array(), // e.g. Buffer.from("") or new TextEncoder().encode("")   // required
 * };
 * const command = new DisconnectOauthAppCommand(input);
 * const response = await client.send(command);
 * // { // DisconnectOauthAppOutput
 * //   location: "STRING_VALUE", // required
 * //   body: new Uint8Array(), // required
 * // };
 *
 * ```
 *
 * @param DisconnectOauthAppCommandInput - {@link DisconnectOauthAppCommandInput}
 * @returns {@link DisconnectOauthAppCommandOutput}
 * @see {@link DisconnectOauthAppCommandInput} for command's `input` shape.
 * @see {@link DisconnectOauthAppCommandOutput} for command's `response` shape.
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
export class DisconnectOauthAppCommand extends command<DisconnectOauthAppCommandInput, DisconnectOauthAppCommandOutput>(
  _ep0,
  _mw0,
  "DisconnectOauthApp",
  DisconnectOauthApp$
) {
  /** @internal type navigation helper, not in runtime. */
  protected declare static __types: {
    api: {
      input: DisconnectOauthAppInput;
      output: DisconnectOauthAppOutput;
    };
    sdk: {
      input: DisconnectOauthAppCommandInput;
      output: DisconnectOauthAppCommandOutput;
    };
  };
}
