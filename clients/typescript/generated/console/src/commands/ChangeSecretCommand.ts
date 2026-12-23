// smithy-typescript generated code
import { Uint8ArrayBlobAdapter } from "@smithy/core/serde";
import type { BlobPayloadInputTypes, MetadataBearer as __MetadataBearer } from "@smithy/types";

import { _ep0, _mw0, command } from "../commandBuilder";
import type { ChangeSecretInput, ChangeSecretOutput } from "../models/models_0";
import { ChangeSecret$ } from "../schemas/schemas_0";

/**
 * @public
 */
export type { __MetadataBearer };
/**
 * @public
 */
export type ChangeSecretCommandInputType = Omit<ChangeSecretInput, "form"> & {
  form: BlobPayloadInputTypes;
};

/**
 * @public
 *
 * The input for {@link ChangeSecretCommand}.
 */
export interface ChangeSecretCommandInput extends ChangeSecretCommandInputType {}
/**
 * @public
 */
export type ChangeSecretCommandOutputType = Omit<ChangeSecretOutput, "body"> & {
  body: Uint8ArrayBlobAdapter;
};

/**
 * @public
 *
 * The output of {@link ChangeSecretCommand}.
 */
export interface ChangeSecretCommandOutput extends ChangeSecretCommandOutputType, __MetadataBearer {}

/**
 * Submit a write-only change. The payload may contain a new secret value.
 * @example
 * Use a bare-bones client and the command you need to make an API call.
 * ```javascript
 * import { ConsoleServiceClient, ChangeSecretCommand } from "@boopie/console"; // ES Modules import
 * // const { ConsoleServiceClient, ChangeSecretCommand } = require("@boopie/console"); // CommonJS import
 * // import type { ConsoleServiceClientConfig } from "@boopie/console";
 * const config = {}; // type is ConsoleServiceClientConfig
 * const client = new ConsoleServiceClient(config);
 * const input = { // ChangeSecretInput
 *   form: new Uint8Array(), // e.g. Buffer.from("") or new TextEncoder().encode("")   // required
 * };
 * const command = new ChangeSecretCommand(input);
 * const response = await client.send(command);
 * // { // ChangeSecretOutput
 * //   location: "STRING_VALUE", // required
 * //   body: new Uint8Array(), // required
 * // };
 *
 * ```
 *
 * @param ChangeSecretCommandInput - {@link ChangeSecretCommandInput}
 * @returns {@link ChangeSecretCommandOutput}
 * @see {@link ChangeSecretCommandInput} for command's `input` shape.
 * @see {@link ChangeSecretCommandOutput} for command's `response` shape.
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
export class ChangeSecretCommand extends command<ChangeSecretCommandInput, ChangeSecretCommandOutput>(
  _ep0,
  _mw0,
  "ChangeSecret",
  ChangeSecret$
) {
  /** @internal type navigation helper, not in runtime. */
  protected declare static __types: {
    api: {
      input: ChangeSecretInput;
      output: ChangeSecretOutput;
    };
    sdk: {
      input: ChangeSecretCommandInput;
      output: ChangeSecretCommandOutput;
    };
  };
}
