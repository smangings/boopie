// smithy-typescript generated code
import { Uint8ArrayBlobAdapter } from "@smithy/core/serde";
import type { BlobPayloadInputTypes, MetadataBearer as __MetadataBearer } from "@smithy/types";

import { _ep0, _mw0, command } from "../commandBuilder";
import type { GrantSessionInput, GrantSessionOutput } from "../models/models_0";
import { GrantSession$ } from "../schemas/schemas_0";

/**
 * @public
 */
export type { __MetadataBearer };
/**
 * @public
 */
export type GrantSessionCommandInputType = Omit<GrantSessionInput, "form"> & {
  form: BlobPayloadInputTypes;
};

/**
 * @public
 *
 * The input for {@link GrantSessionCommand}.
 */
export interface GrantSessionCommandInput extends GrantSessionCommandInputType {}
/**
 * @public
 */
export type GrantSessionCommandOutputType = Omit<GrantSessionOutput, "body"> & {
  body: Uint8ArrayBlobAdapter;
};

/**
 * @public
 *
 * The output of {@link GrantSessionCommand}.
 */
export interface GrantSessionCommandOutput extends GrantSessionCommandOutputType, __MetadataBearer {}

/**
 * @public
 *
 * @example
 * Use a bare-bones client and the command you need to make an API call.
 * ```javascript
 * import { ConsoleServiceClient, GrantSessionCommand } from "@boopie/console"; // ES Modules import
 * // const { ConsoleServiceClient, GrantSessionCommand } = require("@boopie/console"); // CommonJS import
 * // import type { ConsoleServiceClientConfig } from "@boopie/console";
 * const config = {}; // type is ConsoleServiceClientConfig
 * const client = new ConsoleServiceClient(config);
 * const input = { // GrantSessionInput
 *   id: "STRING_VALUE", // required
 *   form: new Uint8Array(), // e.g. Buffer.from("") or new TextEncoder().encode("")   // required
 * };
 * const command = new GrantSessionCommand(input);
 * const response = await client.send(command);
 * // { // GrantSessionOutput
 * //   location: "STRING_VALUE", // required
 * //   body: new Uint8Array(), // required
 * // };
 *
 * ```
 *
 * @param GrantSessionCommandInput - {@link GrantSessionCommandInput}
 * @returns {@link GrantSessionCommandOutput}
 * @see {@link GrantSessionCommandInput} for command's `input` shape.
 * @see {@link GrantSessionCommandOutput} for command's `response` shape.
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
export class GrantSessionCommand extends command<GrantSessionCommandInput, GrantSessionCommandOutput>(
  _ep0,
  _mw0,
  "GrantSession",
  GrantSession$
) {
  /** @internal type navigation helper, not in runtime. */
  protected declare static __types: {
    api: {
      input: GrantSessionInput;
      output: GrantSessionOutput;
    };
    sdk: {
      input: GrantSessionCommandInput;
      output: GrantSessionCommandOutput;
    };
  };
}
