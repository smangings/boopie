// smithy-typescript generated code
import { Uint8ArrayBlobAdapter } from "@smithy/core/serde";
import type { BlobPayloadInputTypes, MetadataBearer as __MetadataBearer } from "@smithy/types";

import { _ep0, _mw0, command } from "../commandBuilder";
import type { ApproveRequestInput, ApproveRequestOutput } from "../models/models_0";
import { ApproveRequest$ } from "../schemas/schemas_0";

/**
 * @public
 */
export type { __MetadataBearer };
/**
 * @public
 */
export type ApproveRequestCommandInputType = Omit<ApproveRequestInput, "form"> & {
  form: BlobPayloadInputTypes;
};

/**
 * @public
 *
 * The input for {@link ApproveRequestCommand}.
 */
export interface ApproveRequestCommandInput extends ApproveRequestCommandInputType {}
/**
 * @public
 */
export type ApproveRequestCommandOutputType = Omit<ApproveRequestOutput, "body"> & {
  body: Uint8ArrayBlobAdapter;
};

/**
 * @public
 *
 * The output of {@link ApproveRequestCommand}.
 */
export interface ApproveRequestCommandOutput extends ApproveRequestCommandOutputType, __MetadataBearer {}

/**
 * @public
 *
 * @example
 * Use a bare-bones client and the command you need to make an API call.
 * ```javascript
 * import { ApprovalServiceClient, ApproveRequestCommand } from "@boopie/approval"; // ES Modules import
 * // const { ApprovalServiceClient, ApproveRequestCommand } = require("@boopie/approval"); // CommonJS import
 * // import type { ApprovalServiceClientConfig } from "@boopie/approval";
 * const config = {}; // type is ApprovalServiceClientConfig
 * const client = new ApprovalServiceClient(config);
 * const input = { // ApproveRequestInput
 *   id: "STRING_VALUE", // required
 *   form: new Uint8Array(), // e.g. Buffer.from("") or new TextEncoder().encode("")   // required
 * };
 * const command = new ApproveRequestCommand(input);
 * const response = await client.send(command);
 * // { // ApproveRequestOutput
 * //   location: "STRING_VALUE", // required
 * //   body: new Uint8Array(), // required
 * // };
 *
 * ```
 *
 * @param ApproveRequestCommandInput - {@link ApproveRequestCommandInput}
 * @returns {@link ApproveRequestCommandOutput}
 * @see {@link ApproveRequestCommandInput} for command's `input` shape.
 * @see {@link ApproveRequestCommandOutput} for command's `response` shape.
 * @see {@link ApprovalServiceClientResolvedConfig | config} for ApprovalServiceClient's `config` shape.
 *
 * @throws {@link Forbidden} (client fault)
 *
 * @throws {@link NotFound} (client fault)
 *
 * @throws {@link BadRequest} (client fault)
 *
 * @throws {@link InternalError} (server fault)
 *
 * @throws {@link ApprovalServiceServiceException}
 * <p>Base exception class for all service exceptions from ApprovalService service.</p>
 *
 *
 */
export class ApproveRequestCommand extends command<ApproveRequestCommandInput, ApproveRequestCommandOutput>(
  _ep0,
  _mw0,
  "ApproveRequest",
  ApproveRequest$
) {
  /** @internal type navigation helper, not in runtime. */
  protected declare static __types: {
    api: {
      input: ApproveRequestInput;
      output: ApproveRequestOutput;
    };
    sdk: {
      input: ApproveRequestCommandInput;
      output: ApproveRequestCommandOutput;
    };
  };
}
