// smithy-typescript generated code
import { Uint8ArrayBlobAdapter } from "@smithy/core/serde";
import type { BlobPayloadInputTypes, MetadataBearer as __MetadataBearer } from "@smithy/types";

import { _ep0, _mw0, command } from "../commandBuilder";
import type { RevokeSessionGrantInput, RevokeSessionGrantOutput } from "../models/models_0";
import { RevokeSessionGrant$ } from "../schemas/schemas_0";

/**
 * @public
 */
export type { __MetadataBearer };
/**
 * @public
 */
export type RevokeSessionGrantCommandInputType = Omit<RevokeSessionGrantInput, "form"> & {
  form: BlobPayloadInputTypes;
};

/**
 * @public
 *
 * The input for {@link RevokeSessionGrantCommand}.
 */
export interface RevokeSessionGrantCommandInput extends RevokeSessionGrantCommandInputType {}
/**
 * @public
 */
export type RevokeSessionGrantCommandOutputType = Omit<RevokeSessionGrantOutput, "body"> & {
  body: Uint8ArrayBlobAdapter;
};

/**
 * @public
 *
 * The output of {@link RevokeSessionGrantCommand}.
 */
export interface RevokeSessionGrantCommandOutput extends RevokeSessionGrantCommandOutputType, __MetadataBearer {}

/**
 * @public
 *
 * @example
 * Use a bare-bones client and the command you need to make an API call.
 * ```javascript
 * import { ConsoleServiceClient, RevokeSessionGrantCommand } from "@boopie/console"; // ES Modules import
 * // const { ConsoleServiceClient, RevokeSessionGrantCommand } = require("@boopie/console"); // CommonJS import
 * // import type { ConsoleServiceClientConfig } from "@boopie/console";
 * const config = {}; // type is ConsoleServiceClientConfig
 * const client = new ConsoleServiceClient(config);
 * const input = { // RevokeSessionGrantInput
 *   id: "STRING_VALUE", // required
 *   form: new Uint8Array(), // e.g. Buffer.from("") or new TextEncoder().encode("")   // required
 * };
 * const command = new RevokeSessionGrantCommand(input);
 * const response = await client.send(command);
 * // { // RevokeSessionGrantOutput
 * //   location: "STRING_VALUE", // required
 * //   body: new Uint8Array(), // required
 * // };
 *
 * ```
 *
 * @param RevokeSessionGrantCommandInput - {@link RevokeSessionGrantCommandInput}
 * @returns {@link RevokeSessionGrantCommandOutput}
 * @see {@link RevokeSessionGrantCommandInput} for command's `input` shape.
 * @see {@link RevokeSessionGrantCommandOutput} for command's `response` shape.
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
export class RevokeSessionGrantCommand extends command<RevokeSessionGrantCommandInput, RevokeSessionGrantCommandOutput>(
  _ep0,
  _mw0,
  "RevokeSessionGrant",
  RevokeSessionGrant$
) {
  /** @internal type navigation helper, not in runtime. */
  protected declare static __types: {
    api: {
      input: RevokeSessionGrantInput;
      output: RevokeSessionGrantOutput;
    };
    sdk: {
      input: RevokeSessionGrantCommandInput;
      output: RevokeSessionGrantCommandOutput;
    };
  };
}
