// smithy-typescript generated code
import { Uint8ArrayBlobAdapter } from "@smithy/core/serde";
import type { BlobPayloadInputTypes, MetadataBearer as __MetadataBearer } from "@smithy/types";

import { _ep0, _mw0, command } from "../commandBuilder";
import type { EndSessionInput, EndSessionOutput } from "../models/models_0";
import { EndSession$ } from "../schemas/schemas_0";

/**
 * @public
 */
export type { __MetadataBearer };
/**
 * @public
 */
export type EndSessionCommandInputType = Omit<EndSessionInput, "form"> & {
  form: BlobPayloadInputTypes;
};

/**
 * @public
 *
 * The input for {@link EndSessionCommand}.
 */
export interface EndSessionCommandInput extends EndSessionCommandInputType {}
/**
 * @public
 */
export type EndSessionCommandOutputType = Omit<EndSessionOutput, "body"> & {
  body: Uint8ArrayBlobAdapter;
};

/**
 * @public
 *
 * The output of {@link EndSessionCommand}.
 */
export interface EndSessionCommandOutput extends EndSessionCommandOutputType, __MetadataBearer {}

/**
 * @public
 *
 * @example
 * Use a bare-bones client and the command you need to make an API call.
 * ```javascript
 * import { ConsoleServiceClient, EndSessionCommand } from "@boopie/console"; // ES Modules import
 * // const { ConsoleServiceClient, EndSessionCommand } = require("@boopie/console"); // CommonJS import
 * // import type { ConsoleServiceClientConfig } from "@boopie/console";
 * const config = {}; // type is ConsoleServiceClientConfig
 * const client = new ConsoleServiceClient(config);
 * const input = { // EndSessionInput
 *   id: "STRING_VALUE", // required
 *   form: new Uint8Array(), // e.g. Buffer.from("") or new TextEncoder().encode("")   // required
 * };
 * const command = new EndSessionCommand(input);
 * const response = await client.send(command);
 * // { // EndSessionOutput
 * //   location: "STRING_VALUE", // required
 * //   body: new Uint8Array(), // required
 * // };
 *
 * ```
 *
 * @param EndSessionCommandInput - {@link EndSessionCommandInput}
 * @returns {@link EndSessionCommandOutput}
 * @see {@link EndSessionCommandInput} for command's `input` shape.
 * @see {@link EndSessionCommandOutput} for command's `response` shape.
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
export class EndSessionCommand extends command<EndSessionCommandInput, EndSessionCommandOutput>(
  _ep0,
  _mw0,
  "EndSession",
  EndSession$
) {
  /** @internal type navigation helper, not in runtime. */
  protected declare static __types: {
    api: {
      input: EndSessionInput;
      output: EndSessionOutput;
    };
    sdk: {
      input: EndSessionCommandInput;
      output: EndSessionCommandOutput;
    };
  };
}
