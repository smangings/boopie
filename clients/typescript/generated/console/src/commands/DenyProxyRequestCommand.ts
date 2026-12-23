// smithy-typescript generated code
import { Uint8ArrayBlobAdapter } from "@smithy/core/serde";
import type { BlobPayloadInputTypes, MetadataBearer as __MetadataBearer } from "@smithy/types";

import { _ep0, _mw0, command } from "../commandBuilder";
import type { DenyProxyRequestInput, DenyProxyRequestOutput } from "../models/models_0";
import { DenyProxyRequest$ } from "../schemas/schemas_0";

/**
 * @public
 */
export type { __MetadataBearer };
/**
 * @public
 */
export type DenyProxyRequestCommandInputType = Omit<DenyProxyRequestInput, "form"> & {
  form: BlobPayloadInputTypes;
};

/**
 * @public
 *
 * The input for {@link DenyProxyRequestCommand}.
 */
export interface DenyProxyRequestCommandInput extends DenyProxyRequestCommandInputType {}
/**
 * @public
 */
export type DenyProxyRequestCommandOutputType = Omit<DenyProxyRequestOutput, "body"> & {
  body: Uint8ArrayBlobAdapter;
};

/**
 * @public
 *
 * The output of {@link DenyProxyRequestCommand}.
 */
export interface DenyProxyRequestCommandOutput extends DenyProxyRequestCommandOutputType, __MetadataBearer {}

/**
 * @public
 *
 * @example
 * Use a bare-bones client and the command you need to make an API call.
 * ```javascript
 * import { ConsoleServiceClient, DenyProxyRequestCommand } from "@boopie/console"; // ES Modules import
 * // const { ConsoleServiceClient, DenyProxyRequestCommand } = require("@boopie/console"); // CommonJS import
 * // import type { ConsoleServiceClientConfig } from "@boopie/console";
 * const config = {}; // type is ConsoleServiceClientConfig
 * const client = new ConsoleServiceClient(config);
 * const input = { // DenyProxyRequestInput
 *   id: "STRING_VALUE", // required
 *   form: new Uint8Array(), // e.g. Buffer.from("") or new TextEncoder().encode("")   // required
 * };
 * const command = new DenyProxyRequestCommand(input);
 * const response = await client.send(command);
 * // { // DenyProxyRequestOutput
 * //   location: "STRING_VALUE", // required
 * //   body: new Uint8Array(), // required
 * // };
 *
 * ```
 *
 * @param DenyProxyRequestCommandInput - {@link DenyProxyRequestCommandInput}
 * @returns {@link DenyProxyRequestCommandOutput}
 * @see {@link DenyProxyRequestCommandInput} for command's `input` shape.
 * @see {@link DenyProxyRequestCommandOutput} for command's `response` shape.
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
export class DenyProxyRequestCommand extends command<DenyProxyRequestCommandInput, DenyProxyRequestCommandOutput>(
  _ep0,
  _mw0,
  "DenyProxyRequest",
  DenyProxyRequest$
) {
  /** @internal type navigation helper, not in runtime. */
  protected declare static __types: {
    api: {
      input: DenyProxyRequestInput;
      output: DenyProxyRequestOutput;
    };
    sdk: {
      input: DenyProxyRequestCommandInput;
      output: DenyProxyRequestCommandOutput;
    };
  };
}
