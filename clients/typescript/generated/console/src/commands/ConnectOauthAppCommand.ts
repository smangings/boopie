// smithy-typescript generated code
import { Uint8ArrayBlobAdapter } from "@smithy/core/serde";
import type { BlobPayloadInputTypes, MetadataBearer as __MetadataBearer } from "@smithy/types";

import { _ep0, _mw0, command } from "../commandBuilder";
import type { ConnectOauthAppInput, ConnectOauthAppOutput } from "../models/models_0";
import { ConnectOauthApp$ } from "../schemas/schemas_0";

/**
 * @public
 */
export type { __MetadataBearer };
/**
 * @public
 */
export type ConnectOauthAppCommandInputType = Omit<ConnectOauthAppInput, "form"> & {
  form: BlobPayloadInputTypes;
};

/**
 * @public
 *
 * The input for {@link ConnectOauthAppCommand}.
 */
export interface ConnectOauthAppCommandInput extends ConnectOauthAppCommandInputType {}
/**
 * @public
 */
export type ConnectOauthAppCommandOutputType = Omit<ConnectOauthAppOutput, "body"> & {
  body: Uint8ArrayBlobAdapter;
};

/**
 * @public
 *
 * The output of {@link ConnectOauthAppCommand}.
 */
export interface ConnectOauthAppCommandOutput extends ConnectOauthAppCommandOutputType, __MetadataBearer {}

/**
 * Answers with a page that links to the provider, not a redirect: the
 * page's `form-action 'self'` would block a redirect to another origin
 * after a form post.
 * @example
 * Use a bare-bones client and the command you need to make an API call.
 * ```javascript
 * import { ConsoleServiceClient, ConnectOauthAppCommand } from "@boopie/console"; // ES Modules import
 * // const { ConsoleServiceClient, ConnectOauthAppCommand } = require("@boopie/console"); // CommonJS import
 * // import type { ConsoleServiceClientConfig } from "@boopie/console";
 * const config = {}; // type is ConsoleServiceClientConfig
 * const client = new ConsoleServiceClient(config);
 * const input = { // ConnectOauthAppInput
 *   id: "STRING_VALUE", // required
 *   form: new Uint8Array(), // e.g. Buffer.from("") or new TextEncoder().encode("")   // required
 * };
 * const command = new ConnectOauthAppCommand(input);
 * const response = await client.send(command);
 * // { // ConnectOauthAppOutput
 * //   body: new Uint8Array(), // required
 * // };
 *
 * ```
 *
 * @param ConnectOauthAppCommandInput - {@link ConnectOauthAppCommandInput}
 * @returns {@link ConnectOauthAppCommandOutput}
 * @see {@link ConnectOauthAppCommandInput} for command's `input` shape.
 * @see {@link ConnectOauthAppCommandOutput} for command's `response` shape.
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
 * @public
 */
export class ConnectOauthAppCommand extends command<ConnectOauthAppCommandInput, ConnectOauthAppCommandOutput>(
  _ep0,
  _mw0,
  "ConnectOauthApp",
  ConnectOauthApp$
) {
  /** @internal type navigation helper, not in runtime. */
  protected declare static __types: {
    api: {
      input: ConnectOauthAppInput;
      output: ConnectOauthAppOutput;
    };
    sdk: {
      input: ConnectOauthAppCommandInput;
      output: ConnectOauthAppCommandOutput;
    };
  };
}
