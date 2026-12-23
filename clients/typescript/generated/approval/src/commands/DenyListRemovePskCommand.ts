// smithy-typescript generated code
import { Uint8ArrayBlobAdapter } from "@smithy/core/serde";
import type { BlobPayloadInputTypes, MetadataBearer as __MetadataBearer } from "@smithy/types";

import { _ep0, _mw0, command } from "../commandBuilder";
import type { DenyListRemovePskInput, DenyListRemovePskOutput } from "../models/models_0";
import { DenyListRemovePsk$ } from "../schemas/schemas_0";

/**
 * @public
 */
export type { __MetadataBearer };
/**
 * @public
 */
export type DenyListRemovePskCommandInputType = Omit<DenyListRemovePskInput, "form"> & {
  form: BlobPayloadInputTypes;
};

/**
 * @public
 *
 * The input for {@link DenyListRemovePskCommand}.
 */
export interface DenyListRemovePskCommandInput extends DenyListRemovePskCommandInputType {}
/**
 * @public
 */
export type DenyListRemovePskCommandOutputType = Omit<DenyListRemovePskOutput, "body"> & {
  body: Uint8ArrayBlobAdapter;
};

/**
 * @public
 *
 * The output of {@link DenyListRemovePskCommand}.
 */
export interface DenyListRemovePskCommandOutput extends DenyListRemovePskCommandOutputType, __MetadataBearer {}

/**
 * @public
 *
 * @example
 * Use a bare-bones client and the command you need to make an API call.
 * ```javascript
 * import { ApprovalServiceClient, DenyListRemovePskCommand } from "@boopie/approval"; // ES Modules import
 * // const { ApprovalServiceClient, DenyListRemovePskCommand } = require("@boopie/approval"); // CommonJS import
 * // import type { ApprovalServiceClientConfig } from "@boopie/approval";
 * const config = {}; // type is ApprovalServiceClientConfig
 * const client = new ApprovalServiceClient(config);
 * const input = { // DenyListRemovePskInput
 *   form: new Uint8Array(), // e.g. Buffer.from("") or new TextEncoder().encode("")   // required
 * };
 * const command = new DenyListRemovePskCommand(input);
 * const response = await client.send(command);
 * // { // DenyListRemovePskOutput
 * //   location: "STRING_VALUE", // required
 * //   body: new Uint8Array(), // required
 * // };
 *
 * ```
 *
 * @param DenyListRemovePskCommandInput - {@link DenyListRemovePskCommandInput}
 * @returns {@link DenyListRemovePskCommandOutput}
 * @see {@link DenyListRemovePskCommandInput} for command's `input` shape.
 * @see {@link DenyListRemovePskCommandOutput} for command's `response` shape.
 * @see {@link ApprovalServiceClientResolvedConfig | config} for ApprovalServiceClient's `config` shape.
 *
 * @throws {@link Forbidden} (client fault)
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
export class DenyListRemovePskCommand extends command<DenyListRemovePskCommandInput, DenyListRemovePskCommandOutput>(
  _ep0,
  _mw0,
  "DenyListRemovePsk",
  DenyListRemovePsk$
) {
  /** @internal type navigation helper, not in runtime. */
  protected declare static __types: {
    api: {
      input: DenyListRemovePskInput;
      output: DenyListRemovePskOutput;
    };
    sdk: {
      input: DenyListRemovePskCommandInput;
      output: DenyListRemovePskCommandOutput;
    };
  };
}
