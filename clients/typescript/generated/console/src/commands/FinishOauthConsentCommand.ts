// smithy-typescript generated code
import { Uint8ArrayBlobAdapter } from "@smithy/core/serde";
import type { MetadataBearer as __MetadataBearer } from "@smithy/types";

import { _ep0, _mw0, command } from "../commandBuilder";
import type { FinishOauthConsentInput, FinishOauthConsentOutput } from "../models/models_0";
import { FinishOauthConsent$ } from "../schemas/schemas_0";

/**
 * @public
 */
export type { __MetadataBearer };
/**
 * @public
 *
 * The input for {@link FinishOauthConsentCommand}.
 */
export interface FinishOauthConsentCommandInput extends FinishOauthConsentInput {}
/**
 * @public
 */
export type FinishOauthConsentCommandOutputType = Omit<FinishOauthConsentOutput, "body"> & {
  body: Uint8ArrayBlobAdapter;
};

/**
 * @public
 *
 * The output of {@link FinishOauthConsentCommand}.
 */
export interface FinishOauthConsentCommandOutput extends FinishOauthConsentCommandOutputType, __MetadataBearer {}

/**
 * The provider sends the approver's browser here after consent. A GET that
 * changes state: it redeems a single-use state bound to the approver who
 * started the consent, so a forged link does nothing.
 * @example
 * Use a bare-bones client and the command you need to make an API call.
 * ```javascript
 * import { ConsoleServiceClient, FinishOauthConsentCommand } from "@boopie/console"; // ES Modules import
 * // const { ConsoleServiceClient, FinishOauthConsentCommand } = require("@boopie/console"); // CommonJS import
 * // import type { ConsoleServiceClientConfig } from "@boopie/console";
 * const config = {}; // type is ConsoleServiceClientConfig
 * const client = new ConsoleServiceClient(config);
 * const input = { // FinishOauthConsentInput
 *   name: "STRING_VALUE", // required
 *   iss: "STRING_VALUE",
 *   state: "STRING_VALUE",
 *   code: "STRING_VALUE",
 *   error: "STRING_VALUE",
 * };
 * const command = new FinishOauthConsentCommand(input);
 * const response = await client.send(command);
 * // { // FinishOauthConsentOutput
 * //   location: "STRING_VALUE", // required
 * //   body: new Uint8Array(), // required
 * // };
 *
 * ```
 *
 * @param FinishOauthConsentCommandInput - {@link FinishOauthConsentCommandInput}
 * @returns {@link FinishOauthConsentCommandOutput}
 * @see {@link FinishOauthConsentCommandInput} for command's `input` shape.
 * @see {@link FinishOauthConsentCommandOutput} for command's `response` shape.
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
export class FinishOauthConsentCommand extends command<FinishOauthConsentCommandInput, FinishOauthConsentCommandOutput>(
  _ep0,
  _mw0,
  "FinishOauthConsent",
  FinishOauthConsent$
) {
  /** @internal type navigation helper, not in runtime. */
  protected declare static __types: {
    api: {
      input: FinishOauthConsentInput;
      output: FinishOauthConsentOutput;
    };
    sdk: {
      input: FinishOauthConsentCommandInput;
      output: FinishOauthConsentCommandOutput;
    };
  };
}
