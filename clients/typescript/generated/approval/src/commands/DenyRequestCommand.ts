// smithy-typescript generated code
import { Uint8ArrayBlobAdapter } from "@smithy/core/serde";
import type { BlobPayloadInputTypes, MetadataBearer as __MetadataBearer } from "@smithy/types";

import { _ep0, _mw0, command } from "../commandBuilder";
import type { DenyRequestInput, DenyRequestOutput } from "../models/models_0";
import { DenyRequest$ } from "../schemas/schemas_0";

/**
 * @public
 */
export type { __MetadataBearer };
/**
 * @public
 */
export type DenyRequestCommandInputType = Omit<DenyRequestInput, "form"> & {
  form: BlobPayloadInputTypes;
};

/**
 * @public
 *
 * The input for {@link DenyRequestCommand}.
 */
export interface DenyRequestCommandInput extends DenyRequestCommandInputType {}
/**
 * @public
 */
export type DenyRequestCommandOutputType = Omit<DenyRequestOutput, "body"> & {
  body: Uint8ArrayBlobAdapter;
};

/**
 * @public
 *
 * The output of {@link DenyRequestCommand}.
 */
export interface DenyRequestCommandOutput extends DenyRequestCommandOutputType, __MetadataBearer {}

/**
 * @public
 *
 * @example
 * Use a bare-bones client and the command you need to make an API call.
 * ```javascript
 * import { ApprovalServiceClient, DenyRequestCommand } from "@boopie/approval"; // ES Modules import
 * // const { ApprovalServiceClient, DenyRequestCommand } = require("@boopie/approval"); // CommonJS import
 * // import type { ApprovalServiceClientConfig } from "@boopie/approval";
 * const config = {}; // type is ApprovalServiceClientConfig
 * const client = new ApprovalServiceClient(config);
 * const input = { // DenyRequestInput
 *   id: "STRING_VALUE", // required
 *   form: new Uint8Array(), // e.g. Buffer.from("") or new TextEncoder().encode("")   // required
 * };
 * const command = new DenyRequestCommand(input);
 * const response = await client.send(command);
 * // { // DenyRequestOutput
 * //   location: "STRING_VALUE", // required
 * //   body: new Uint8Array(), // required
 * // };
 *
 * ```
 *
 * @param DenyRequestCommandInput - {@link DenyRequestCommandInput}
 * @returns {@link DenyRequestCommandOutput}
 * @see {@link DenyRequestCommandInput} for command's `input` shape.
 * @see {@link DenyRequestCommandOutput} for command's `response` shape.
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
export class DenyRequestCommand extends command<DenyRequestCommandInput, DenyRequestCommandOutput>(
  _ep0,
  _mw0,
  "DenyRequest",
  DenyRequest$
) {
  /** @internal type navigation helper, not in runtime. */
  protected declare static __types: {
    api: {
      input: DenyRequestInput;
      output: DenyRequestOutput;
    };
    sdk: {
      input: DenyRequestCommandInput;
      output: DenyRequestCommandOutput;
    };
  };
}
