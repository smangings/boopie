// smithy-typescript generated code
import { Uint8ArrayBlobAdapter } from "@smithy/core/serde";
import type { BlobPayloadInputTypes, MetadataBearer as __MetadataBearer } from "@smithy/types";

import { _ep0, _mw0, command } from "../commandBuilder";
import type { RevokeWindowInput, RevokeWindowOutput } from "../models/models_0";
import { RevokeWindow$ } from "../schemas/schemas_0";

/**
 * @public
 */
export type { __MetadataBearer };
/**
 * @public
 */
export type RevokeWindowCommandInputType = Omit<RevokeWindowInput, "form"> & {
  form: BlobPayloadInputTypes;
};

/**
 * @public
 *
 * The input for {@link RevokeWindowCommand}.
 */
export interface RevokeWindowCommandInput extends RevokeWindowCommandInputType {}
/**
 * @public
 */
export type RevokeWindowCommandOutputType = Omit<RevokeWindowOutput, "body"> & {
  body: Uint8ArrayBlobAdapter;
};

/**
 * @public
 *
 * The output of {@link RevokeWindowCommand}.
 */
export interface RevokeWindowCommandOutput extends RevokeWindowCommandOutputType, __MetadataBearer {}

/**
 * @public
 *
 * @example
 * Use a bare-bones client and the command you need to make an API call.
 * ```javascript
 * import { ApprovalServiceClient, RevokeWindowCommand } from "@boopie/approval"; // ES Modules import
 * // const { ApprovalServiceClient, RevokeWindowCommand } = require("@boopie/approval"); // CommonJS import
 * // import type { ApprovalServiceClientConfig } from "@boopie/approval";
 * const config = {}; // type is ApprovalServiceClientConfig
 * const client = new ApprovalServiceClient(config);
 * const input = { // RevokeWindowInput
 *   form: new Uint8Array(), // e.g. Buffer.from("") or new TextEncoder().encode("")   // required
 * };
 * const command = new RevokeWindowCommand(input);
 * const response = await client.send(command);
 * // { // RevokeWindowOutput
 * //   location: "STRING_VALUE", // required
 * //   body: new Uint8Array(), // required
 * // };
 *
 * ```
 *
 * @param RevokeWindowCommandInput - {@link RevokeWindowCommandInput}
 * @returns {@link RevokeWindowCommandOutput}
 * @see {@link RevokeWindowCommandInput} for command's `input` shape.
 * @see {@link RevokeWindowCommandOutput} for command's `response` shape.
 * @see {@link ApprovalServiceClientResolvedConfig | config} for ApprovalServiceClient's `config` shape.
 *
 * @throws {@link Forbidden} (client fault)
 *
 * @throws {@link BadRequest} (client fault)
 *
 * @throws {@link ApprovalServiceServiceException}
 * <p>Base exception class for all service exceptions from ApprovalService service.</p>
 *
 *
 */
export class RevokeWindowCommand extends command<RevokeWindowCommandInput, RevokeWindowCommandOutput>(
  _ep0,
  _mw0,
  "RevokeWindow",
  RevokeWindow$
) {
  /** @internal type navigation helper, not in runtime. */
  protected declare static __types: {
    api: {
      input: RevokeWindowInput;
      output: RevokeWindowOutput;
    };
    sdk: {
      input: RevokeWindowCommandInput;
      output: RevokeWindowCommandOutput;
    };
  };
}
