// smithy-typescript generated code
import { Uint8ArrayBlobAdapter } from "@smithy/core/serde";
import type { MetadataBearer as __MetadataBearer } from "@smithy/types";

import { _ep0, _mw0, command } from "../commandBuilder";
import type { ListOauthAppsInput, ListOauthAppsOutput } from "../models/models_0";
import { ListOauthApps$ } from "../schemas/schemas_0";

/**
 * @public
 */
export type { __MetadataBearer };
/**
 * @public
 *
 * The input for {@link ListOauthAppsCommand}.
 */
export interface ListOauthAppsCommandInput extends ListOauthAppsInput {}
/**
 * @public
 */
export type ListOauthAppsCommandOutputType = Omit<ListOauthAppsOutput, "body"> & {
  body: Uint8ArrayBlobAdapter;
};

/**
 * @public
 *
 * The output of {@link ListOauthAppsCommand}.
 */
export interface ListOauthAppsCommandOutput extends ListOauthAppsCommandOutputType, __MetadataBearer {}

/**
 * @public
 *
 * @example
 * Use a bare-bones client and the command you need to make an API call.
 * ```javascript
 * import { ConsoleServiceClient, ListOauthAppsCommand } from "@boopie/console"; // ES Modules import
 * // const { ConsoleServiceClient, ListOauthAppsCommand } = require("@boopie/console"); // CommonJS import
 * // import type { ConsoleServiceClientConfig } from "@boopie/console";
 * const config = {}; // type is ConsoleServiceClientConfig
 * const client = new ConsoleServiceClient(config);
 * const input = {};
 * const command = new ListOauthAppsCommand(input);
 * const response = await client.send(command);
 * // { // ListOauthAppsOutput
 * //   body: new Uint8Array(), // required
 * // };
 *
 * ```
 *
 * @param ListOauthAppsCommandInput - {@link ListOauthAppsCommandInput}
 * @returns {@link ListOauthAppsCommandOutput}
 * @see {@link ListOauthAppsCommandInput} for command's `input` shape.
 * @see {@link ListOauthAppsCommandOutput} for command's `response` shape.
 * @see {@link ConsoleServiceClientResolvedConfig | config} for ConsoleServiceClient's `config` shape.
 *
 * @throws {@link ConsoleServiceServiceException}
 * <p>Base exception class for all service exceptions from ConsoleService service.</p>
 *
 *
 */
export class ListOauthAppsCommand extends command<ListOauthAppsCommandInput, ListOauthAppsCommandOutput>(
  _ep0,
  _mw0,
  "ListOauthApps",
  ListOauthApps$
) {
  /** @internal type navigation helper, not in runtime. */
  protected declare static __types: {
    api: {
      input: {};
      output: ListOauthAppsOutput;
    };
    sdk: {
      input: ListOauthAppsCommandInput;
      output: ListOauthAppsCommandOutput;
    };
  };
}
