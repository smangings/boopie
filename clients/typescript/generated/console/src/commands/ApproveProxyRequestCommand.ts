// smithy-typescript generated code
import { Uint8ArrayBlobAdapter } from "@smithy/core/serde";
import type { BlobPayloadInputTypes, MetadataBearer as __MetadataBearer } from "@smithy/types";

import { _ep0, _mw0, command } from "../commandBuilder";
import type { ApproveProxyRequestInput, ApproveProxyRequestOutput } from "../models/models_0";
import { ApproveProxyRequest$ } from "../schemas/schemas_0";

/**
 * @public
 */
export type { __MetadataBearer };
/**
 * @public
 */
export type ApproveProxyRequestCommandInputType = Omit<ApproveProxyRequestInput, "form"> & {
  form: BlobPayloadInputTypes;
};

/**
 * @public
 *
 * The input for {@link ApproveProxyRequestCommand}.
 */
export interface ApproveProxyRequestCommandInput extends ApproveProxyRequestCommandInputType {}
/**
 * @public
 */
export type ApproveProxyRequestCommandOutputType = Omit<ApproveProxyRequestOutput, "body"> & {
  body: Uint8ArrayBlobAdapter;
};

/**
 * @public
 *
 * The output of {@link ApproveProxyRequestCommand}.
 */
export interface ApproveProxyRequestCommandOutput extends ApproveProxyRequestCommandOutputType, __MetadataBearer {}

/**
 * @public
 *
 * @example
 * Use a bare-bones client and the command you need to make an API call.
 * ```javascript
 * import { ConsoleServiceClient, ApproveProxyRequestCommand } from "@boopie/console"; // ES Modules import
 * // const { ConsoleServiceClient, ApproveProxyRequestCommand } = require("@boopie/console"); // CommonJS import
 * // import type { ConsoleServiceClientConfig } from "@boopie/console";
 * const config = {}; // type is ConsoleServiceClientConfig
 * const client = new ConsoleServiceClient(config);
 * const input = { // ApproveProxyRequestInput
 *   id: "STRING_VALUE", // required
 *   form: new Uint8Array(), // e.g. Buffer.from("") or new TextEncoder().encode("")   // required
 * };
 * const command = new ApproveProxyRequestCommand(input);
 * const response = await client.send(command);
 * // { // ApproveProxyRequestOutput
 * //   location: "STRING_VALUE", // required
 * //   body: new Uint8Array(), // required
 * // };
 *
 * ```
 *
 * @param ApproveProxyRequestCommandInput - {@link ApproveProxyRequestCommandInput}
 * @returns {@link ApproveProxyRequestCommandOutput}
 * @see {@link ApproveProxyRequestCommandInput} for command's `input` shape.
 * @see {@link ApproveProxyRequestCommandOutput} for command's `response` shape.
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
export class ApproveProxyRequestCommand extends command<ApproveProxyRequestCommandInput, ApproveProxyRequestCommandOutput>(
  _ep0,
  _mw0,
  "ApproveProxyRequest",
  ApproveProxyRequest$
) {
  /** @internal type navigation helper, not in runtime. */
  protected declare static __types: {
    api: {
      input: ApproveProxyRequestInput;
      output: ApproveProxyRequestOutput;
    };
    sdk: {
      input: ApproveProxyRequestCommandInput;
      output: ApproveProxyRequestCommandOutput;
    };
  };
}
